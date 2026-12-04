## Per-fd deadline registry for the idle-connection reaper, the count of
## open connections and its limit, and the process-wide count of
## buffered-but-unconsumed bytes the acceptor gates on.
##
## The acceptor counts every connection it admits (`connOpened`,
## `connClosed`) and holds the count at `connectionLimit`. At the limit it
## makes room by ending early the connections nearest their deadline
## (`evictSoonest`): those are waiting on a read, between requests or part
## way through a header section, and the reaper would end them next. A
## connection whose handler is running, or one that is a WebSocket, has no
## deadline armed and is never taken. Only when nothing is waiting is a new
## connection refused.
##
## The connection driver arms a deadline on an fd immediately before it blocks
## on a read and disarms it the instant the read returns, so a connection is
## watched only while blocked with no inbound bytes — never while a handler
## runs, and any inbound byte resets it. A recurring reaper sweep calls
## `reapExpired`, which `shutdown()`s any fd still armed past its deadline;
## that routes through the normal completion path, so the parked read returns
## <=0 and the driver's existing unwind closes the fd. A read that returns
## bytes takes its deadline back with `claimDeadline` before the request is
## used: if the reaper got there first the bytes are discarded, so a request
## is never run on a connection the reaper is shutting. Two exceptions arm a
## deadline around a write rather than a read, both in the WebSocket
## keepalive: the idle close arms one as a backstop for its own CLOSE and
## leaves it armed for teardown's `clearConn`, and with `userTimeoutMs` at 0
## the reader arms one while its own PING, PONG or CLOSE waits behind
## another writer, disarming it when the write returns.
##
## The byte count is the aggregate bound the per-connection caps cannot give:
## every read adds (`addInflight`), every consumed or dropped byte subtracts
## (`subInflight`), so many part-buffered requests cannot outgrow the
## machine. At `ServerConfig.maxInflightBytes` the acceptor refuses new
## connections, and a connection that reads more while it already holds
## more than its share is ended (`overBudget`): its request is answered
## 503, or its WebSocket closed with 1013. The connections that hold bytes
## and receive no more are left to finish. It covers the bytes a connection holds unparsed (an
## HTTP connection's read buffer, a WebSocket's inbound frame buffer) and
## the payload of a fragmented WebSocket message while it is assembled, up
## to `maxWsMessage` per connection, until the message is delivered,
## refused or the connection ends. Transient copies made while those bytes
## are still counted (a request body, a delivered message) are not.
##
## Writes are intentionally not timed. A write blocks under TCP flow control
## until the peer's window reopens, which for a slow-but-alive reader can be
## much slower than its read cadence, so an app-layer write deadline cannot
## tell "slow but alive" from "stalled". Write-stall / dead-peer detection is
## the kernel's job (`TCP_USER_TIMEOUT`); see `hashi/http/server`. The
## WebSocket exceptions above apply only once the idle timeout has passed.
##
## Lingering closes are bounded globally: a rejected connection lingers only
## while fewer than `lingerCap` others are (`tryEnterLinger`), else it closes
## at once. `lingeringNow` and `lingerClosedTotal` report them.
##
## Lock-free: the connection worker writes its slot's deadline and the reaper
## reads it, both via aligned 64-bit atomics. fd reuse needs no generation
## counter because deadlines are monotonic-nanosecond values (effectively
## unique): the reaper commits a reap with a compare-and-swap of the exact
## deadline it saw, which fails if teardown cleared the slot or a new
## connection re-armed it with a different value.

import std/atomics

const MinFdSlots* = 8192
  ## The slots the deadline table has before `sizeFdTable` is called, and the
  ## fewest it is ever given. On Windows a slot covers four handle values
  ## (see `fdSlot`), so 8192 slots reach handle values up to 32764.

const MaxFdSlots* = 1 shl 21
  ## The most slots `sizeFdTable` gives the table: 8 bytes each, 16 MiB of
  ## address space at this size, of which only the slots used are ever
  ## touched.

proc cCalloc(n, size: csize_t): pointer {.importc: "calloc", header: "<stdlib.h>".}

when defined(windows):
  from hashi/winsock import shutdownSocket, SHUT_RDWR
  proc shutdownRaw(fd: cint; how: cint): cint =
    shutdownSocket(fd, how)
else:
  proc shutdownRaw(fd: cint; how: cint): cint {.importc: "shutdown", header: "<sys/socket.h>".}
  const SHUT_RDWR = 2.cint

proc fdSlot*(fd: cint): int {.inline.} =
  ## The deadline-table slot of `fd`, or -1 for a negative fd. A POSIX fd is its
  ## own index. A Winsock `SOCKET` is a kernel handle: a multiple of four whose
  ## value runs far past the count of live sockets, so it is indexed by
  ## `fd shr 2` (handles 4, 8, 12... take slots 1, 2, 3...). Slot 0 is never a
  ## live socket's. A slot at or past `fdSlots` is untracked.
  if fd < 0.cint: return -1
  when defined(windows): result = fd.int shr 2
  else: result = fd.int

proc slotFd(slot: int): cint {.inline.} =
  ## The fd `fdSlot` mapped to `slot`.
  when defined(windows): cint(slot shl 2)
  else: cint(slot)

var gFirstTable: array[MinFdSlots, int64]
  ## The table until `sizeFdTable` gives it more slots.
var gTable: int                       ## Address of a table from `sizeFdTable`; 0 = `gFirstTable`.
var gSlots: int = MinFdSlots          ## Slots in the table in use.
var gHighSlot: int                    ## One past the highest slot ever armed: where sweeps stop.
var gConns: int64                     ## Connections open now, for `connectionsNow`.
var gConnLimit: int64 = MinFdSlots    ## Most connections open at once; see `setConnectionLimit`.
var gEvicted: int64                   ## Connections ended to make room, for `evictedTotal`.
var gRefused: int64                   ## Connections refused at the limit, for `refusedTotal`.

proc fdSlots*(): int {.inline.} =
  ## How many slots the deadline table has: an fd whose slot (see `fdSlot`)
  ## is at or past this cannot be armed, and the acceptor refuses it.
  atomicLoad(gSlots)

proc table(): ptr UncheckedArray[int64] {.inline.} =
  ## The deadline table: 0 = not watched, else the deadline in monotonic ticks.
  let a = atomicLoad(gTable)
  if a != 0:
    result = cast[ptr UncheckedArray[int64]](a)
  else:
    {.cast(assumeSync).}:   # only the address; every slot is read and written atomically
      result = cast[ptr UncheckedArray[int64]](addr gFirstTable[0])

proc sizeFdTable*(slots: int) =
  ## Give the deadline table `slots` slots, held between `MinFdSlots` and
  ## `MaxFdSlots`, so that every fd the process may be handed has one: on
  ## POSIX an fd is below the soft `RLIMIT_NOFILE`, which is what `serve`
  ## passes. Call before any connection exists; it only ever grows the
  ## table, and a failed allocation leaves it as it was.
  let want = min(max(slots, MinFdSlots), MaxFdSlots)
  if want > atomicLoad(gSlots):
    let p = cCalloc(csize_t(want), csize_t(sizeof(int64)))
    if p != nil:
      atomicStore(gTable, cast[int](p))
      atomicStore(gSlots, want)

proc fdTracked*(fd: cint): bool {.inline.} =
  ## Whether `fd` has a deadline slot: not negative, and under `fdSlots`.
  let sl = fdSlot(fd)
  sl >= 0 and sl < fdSlots()

proc noteSlot(sl: int) {.inline.} =
  ## Keep `gHighSlot` past every slot that has been armed.
  var cur = atomicLoad(gHighSlot)
  while sl >= cur and not atomicCompareExchange(gHighSlot, cur, sl + 1): discard
var gReapCount: int64                 ## Total connections reaped, for `reapedTotal`.
var gReapWonCount: int64              ## Reads discarded because the reaper claimed first.
var gWsIdleCloseCount: int64          ## WebSocket idle closes, for `wsIdleClosedTotal`.
var gHeadTimeoutCount: int64          ## Header sections that ran out of time, for `headTimeoutsTotal`.
var gInflight: int64                  ## Bytes buffered across connections, not yet consumed.
var gLingering: int64                 ## Connections lingering now, for `lingeringNow`.
var gLingerClosed: int64              ## Lingering closes finished, for `lingerClosedTotal`.
var gLingerCap: int64 = MinFdSlots div 4  ## Most connections lingering at once; see `setLingerCap`.

proc addInflight*(n: int) =
  ## Count `n` bytes read into a connection buffer.
  if n > 0: discard atomicFetchAdd(gInflight, int64(n))

proc subInflight*(n: int) =
  ## Stop counting `n` bytes: consumed by a parser, or dropped at teardown.
  if n > 0: discard atomicFetchSub(gInflight, int64(n))

proc inflightBytes*(): int64 =
  ## Total bytes buffered across all connections and not yet consumed by a
  ## parser, plus fragmented WebSocket messages being assembled. The
  ## per-connection caps bound one connection; this bounds all
  ## of them at once, at `ServerConfig.maxInflightBytes`.
  atomicLoad(gInflight)

const InflightShare* = 65536
  ## Bytes a connection may always hold, whatever the total: see `overBudget`.

var gOverBudget: int64      ## Connections ended at the budget, for `overBudgetTotal`.
var gBudgetLogged: int64    ## When one was last logged, in monotonic ticks.

proc overBudget*(held, budget, share: int): bool =
  ## Whether a connection that holds `held` counted bytes and has just read
  ## more must be ended: the total is at `budget`
  ## (`ServerConfig.maxInflightBytes`; 0 = no budget) and the connection
  ## holds more than `share`. A connection within its share is never ended
  ## for the total, so a small request is still served while large ones
  ## fill the budget; the total can pass the budget by one share for each
  ## connection.
  budget > 0 and held > share and inflightBytes() >= int64(budget)

proc countOverBudget*(nowNanos: int64): bool =
  ## Record one connection ended at the budget. True when it should be
  ## logged: at most once a second.
  discard atomicFetchAdd(gOverBudget, 1'i64)
  let last = atomicLoad(gBudgetLogged)
  result = last == 0'i64 or nowNanos - last >= 1_000_000_000'i64
  if result: atomicStore(gBudgetLogged, nowNanos)

proc overBudgetTotal*(): int64 =
  ## Cumulative connections ended because they went on receiving while the
  ## in-flight total was at `ServerConfig.maxInflightBytes`, since boot (for
  ## app /metrics).
  atomicLoad(gOverBudget)

proc setDeadline*(fd: cint; deadlineNanos: int64) =
  ## Arm (deadlineNanos > 0) or disarm (0) the reap deadline for `fd`.
  if fdTracked(fd):
    let sl = fdSlot(fd)
    if deadlineNanos != 0'i64: noteSlot(sl)
    atomicStore(table()[sl], deadlineNanos)

proc deadlineOf*(fd: cint): int64 =
  ## The reap deadline armed for `fd`, or 0 when none is.
  result = 0'i64
  if fdTracked(fd):
    result = atomicLoad(table()[fdSlot(fd)])

proc clearConn*(fd: cint) =
  ## Disarm on connection teardown (belt-and-suspenders; the driver also disarms
  ## after each wait returns).
  if fdTracked(fd):
    atomicStore(table()[fdSlot(fd)], 0'i64)

proc claimDeadline*(fd: cint; armed: int64): bool =
  ## Take the deadline `armed` off `fd` after a read returned bytes: true when
  ## the slot still held exactly `armed`, so the reaper can no longer shut this
  ## fd for the request; false when the reaper claimed it first (it is
  ## shutting or has shut the fd, and the bytes must be discarded). Both sides
  ## compare-and-swap the same slot, so exactly one wins.
  result = true
  if fdTracked(fd):
    var expected = armed
    if not atomicCompareExchange(table()[fdSlot(fd)], expected, 0'i64):
      discard atomicFetchAdd(gReapWonCount, 1'i64)
      result = false

proc reapExpired*(nowNanos: int64): int =
  ## Sweep the table; `shutdown()` every fd armed past `nowNanos`. Returns the
  ## number reaped this pass. Called on the reactor from the reaper loop.
  result = 0
  let t = table()
  let stop = atomicLoad(gHighSlot)
  var sl = 0
  while sl < stop:
    let dl = atomicLoad(t[sl])
    if dl != 0'i64 and nowNanos > dl:
      var expected = dl
      # Claim the reap atomically: only shutdown if the slot still holds the
      # exact expired deadline we saw (guards teardown / fd reuse).
      if atomicCompareExchange(t[sl], expected, 0'i64):
        discard shutdownRaw(slotFd(sl), SHUT_RDWR)
        discard atomicFetchAdd(gReapCount, 1'i64)
        result = result + 1
    sl = sl + 1

const EvictBatch* = 8
  ## The most connections one `evictSoonest` call ends.

proc evictSoonest*(most: int): int =
  ## End, as the reaper would, up to `most` (at most `EvictBatch`) of the
  ## connections whose armed deadline is nearest: `shutdown()` each, so its
  ## parked read returns and its driver closes it. Returns how many. The
  ## acceptor calls this at the connection limit. A connection waiting on a
  ## read between requests has had its deadline longest; one receiving a
  ## body re-arms at every read, so its deadline is the farthest and it is
  ## the last to be taken.
  result = 0
  let want = min(max(most, 0), EvictBatch)
  if want == 0: return 0
  let t = table()
  let stop = atomicLoad(gHighSlot)
  var slots = default(array[EvictBatch, int])     # the nearest so far, soonest first
  var deadlines = default(array[EvictBatch, int64])
  var have = 0
  var sl = 0
  while sl < stop:
    let dl = atomicLoad(t[sl])
    if dl != 0'i64 and (have < want or dl < deadlines[have - 1]):
      var at = if have < want: have else: have - 1
      while at > 0 and deadlines[at - 1] > dl:
        slots[at] = slots[at - 1]
        deadlines[at] = deadlines[at - 1]
        at = at - 1
      slots[at] = sl
      deadlines[at] = dl
      if have < want: have = have + 1
    sl = sl + 1
  var i = 0
  while i < have:
    var expected = deadlines[i]
    if atomicCompareExchange(t[slots[i]], expected, 0'i64):
      discard shutdownRaw(slotFd(slots[i]), SHUT_RDWR)
      discard atomicFetchAdd(gEvicted, 1'i64)
      result = result + 1
    i = i + 1

proc setConnectionLimit*(n: int) =
  ## Set how many connections may be open at once, at least 1. `serve` sets
  ## it from `ServerConfig.maxConnections`.
  atomicStore(gConnLimit, int64(max(n, 1)))

proc connectionLimit*(): int64 =
  ## How many connections may be open at once.
  atomicLoad(gConnLimit)

proc connOpened*() =
  ## Count a connection the acceptor admitted. Pair with `connClosed`.
  discard atomicFetchAdd(gConns, 1'i64)

proc connClosed*() =
  ## Stop counting a connection `connOpened` counted.
  discard atomicFetchSub(gConns, 1'i64)

proc connectionsNow*(): int64 =
  ## Connections open right now, HTTP and WebSocket, on every listener (for
  ## app /metrics).
  atomicLoad(gConns)

var gRoomMade: int64      ## Connections closed for room beyond those already admitted for.
var gRefusalLogged: int64 ## When a refusal at the limit was last logged, in monotonic ticks.

proc makeRoom*(): bool =
  ## Whether one more connection may be admitted: the count is under
  ## `connectionLimit`, or connections waiting on a read were closed to make
  ## room (`evictSoonest`). One sweep closes a 64th of the limit, at least
  ## one and at most `EvictBatch`, and the admissions that follow use up
  ## what it freed before the next sweep. The
  ## closed connections leave the count as their drivers unwind, so it can
  ## pass the limit by the few still on their way out. For the acceptor.
  if connectionsNow() < connectionLimit():
    atomicStore(gRoomMade, 0'i64)
    return true
  if atomicLoad(gRoomMade) > 0'i64:
    discard atomicFetchSub(gRoomMade, 1'i64)
    return true
  # A sweep costs the same whatever it closes, so a large table closes a
  # few at a time; a small one never gives up more than a 64th of its limit.
  let n = evictSoonest(int(max(connectionLimit() div 64, 1'i64)))
  if n > 1: discard atomicFetchAdd(gRoomMade, int64(n - 1))
  result = n > 0

proc refusalLogDue*(nowNanos: int64): bool =
  ## Whether to log a refusal at the limit now: true at most once a second.
  let last = atomicLoad(gRefusalLogged)
  result = last == 0'i64 or nowNanos - last >= 1_000_000_000'i64
  if result: atomicStore(gRefusalLogged, nowNanos)

proc evictedTotal*(): int64 =
  ## Cumulative connections ended before their deadline to make room at
  ## `connectionLimit`, since boot (for app /metrics).
  atomicLoad(gEvicted)

proc countRefused*(): int64 =
  ## Record one connection refused at `connectionLimit`; returns the new total.
  atomicFetchAdd(gRefused, 1'i64) + 1'i64

proc refusedTotal*(): int64 =
  ## Cumulative connections closed unserved because `connectionLimit` was
  ## reached and no connection was waiting on a read, since boot (for app
  ## /metrics).
  atomicLoad(gRefused)

proc reapedTotal*(): int64 =
  ## Cumulative connections reaped since boot (for app /metrics).
  atomicLoad(gReapCount)

proc reapWonTotal*(): int64 =
  ## Cumulative reads discarded because the reaper claimed the deadline
  ## between the bytes arriving and the handler resuming. Each is also in
  ## `reapedTotal`.
  atomicLoad(gReapWonCount)

proc countWsIdleClose*() =
  ## Record one WebSocket closed by its keepalive for inbound silence.
  discard atomicFetchAdd(gWsIdleCloseCount, 1'i64)

proc wsIdleClosedTotal*(): int64 =
  ## Cumulative WebSockets closed for inbound silence (`wsIdleTimeoutMs`)
  ## since boot, for app /metrics. Counted apart from `reapedTotal`: the
  ## keepalive closes these itself, with a CLOSE 1001.
  atomicLoad(gWsIdleCloseCount)

proc countHeadTimeout*() =
  ## Record one connection ended because its header section was incomplete
  ## at `headTimeoutMs`.
  discard atomicFetchAdd(gHeadTimeoutCount, 1'i64)

var gBodyTimeoutCount: int64          ## Bodies that ran out of time, for `bodyTimeoutsTotal`.

proc countBodyTimeout*() =
  ## Record one connection closed at its body deadline.
  discard atomicFetchAdd(gBodyTimeoutCount, 1'i64)

proc bodyTimeoutsTotal*(): int64 =
  ## Cumulative connections closed because a request body was still incomplete
  ## at its deadline (`ServerConfig.bodyTimeoutMs`, `bodyMinRate`), since
  ## boot (for app /metrics).
  atomicLoad(gBodyTimeoutCount)

proc headTimeoutsTotal*(): int64 =
  ## Cumulative connections ended because a request's header section (or a
  ## TLS handshake) was still incomplete `headTimeoutMs` after its first
  ## byte, since boot, for app /metrics. One the reaper shut is also in
  ## `reapedTotal`.
  atomicLoad(gHeadTimeoutCount)

proc setLingerCap*(n: int) =
  ## Set how many connections may linger at once; 0 or less turns lingering
  ## off. `serve` sets it to a quarter of `connectionLimit`, so lingering
  ## connections cannot take the room new ones need. For tests and tuning; call after `serve` has started to
  ## override that.
  atomicStore(gLingerCap, int64(max(n, 0)))

proc lingerCap*(): int64 =
  ## How many connections may linger at once.
  atomicLoad(gLingerCap)

proc tryEnterLinger*(): bool =
  ## Claim a lingering slot: true, and counted in `lingeringNow`, while
  ## fewer than `lingerCap` connections linger; false otherwise. A true
  ## answer must be paired with `leaveLinger`.
  result = false
  var cur = atomicLoad(gLingering)
  var trying = true
  while trying:
    if cur >= atomicLoad(gLingerCap):
      trying = false
    elif atomicCompareExchange(gLingering, cur, cur + 1):
      result = true
      trying = false
    # A failed exchange reloaded `cur`; try again against the new count.

proc leaveLinger*() =
  ## Release the slot `tryEnterLinger` claimed and count the finished close.
  discard atomicFetchSub(gLingering, 1'i64)
  discard atomicFetchAdd(gLingerClosed, 1'i64)

proc lingeringNow*(): int64 =
  ## Connections lingering after a rejection right now, at most `lingerCap`
  ## (for app /metrics).
  atomicLoad(gLingering)

proc lingerClosedTotal*(): int64 =
  ## Cumulative lingering closes finished since boot (for app /metrics).
  ## A rejected connection turned away by `lingerCap` is not counted.
  atomicLoad(gLingerClosed)
