## Per-fd deadline registry for the idle-connection reaper, and the
## process-wide count of buffered-but-unconsumed bytes the acceptor gates on.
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
## (`subInflight`), and the acceptor refuses new connections at
## `ServerConfig.maxInflightBytes` so many part-buffered requests cannot
## outgrow the machine. It covers the bytes a connection holds unparsed (an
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

const MaxFds* = 8192
  ## Bound on the SLOTS this registry can track: `gDeadline` below is a flat
  ## slot-indexed array, so an fd whose slot (see `fdSlot`) is at or past this
  ## cannot be armed and the acceptor refuses it (see `hashi/http/server`).
  ## Raising it costs 8 bytes of BSS per slot, and `reapExpired` sweeps every
  ## one; it should stay at or above the process's `RLIMIT_NOFILE`, since that is
  ## what actually bounds the fds this registry can be handed. On Windows a slot
  ## covers four handle values (see `fdSlot`), so the same 8192 slots reach
  ## handle values up to 32764.

when defined(windows):
  from hashi/winsock import shutdownSocket, SHUT_RDWR
  proc shutdownRaw(fd: cint; how: cint): cint =
    shutdownSocket(fd, how)
else:
  proc shutdownRaw(fd: cint; how: cint): cint {.importc: "shutdown", header: "<sys/socket.h>".}
  const SHUT_RDWR = 2.cint

proc fdSlot*(fd: cint): int {.inline.} =
  ## The `gDeadline` slot of `fd`, or -1 for a negative fd. A POSIX fd is its own
  ## index. A Winsock `SOCKET` is a kernel handle: a multiple of four whose value
  ## runs far past the count of live sockets, so it is indexed by `fd shr 2`
  ## (handles 4, 8, 12... take slots 1, 2, 3...) rather than raising `MaxFds`.
  ## Slot 0 is never a live socket's. A slot at or past `MaxFds` is untracked.
  if fd < 0.cint: return -1
  when defined(windows): result = fd.int shr 2
  else: result = fd.int

proc slotFd(slot: int): cint {.inline.} =
  ## The fd `fdSlot` mapped to `slot`.
  when defined(windows): cint(slot shl 2)
  else: cint(slot)

proc fdTracked*(fd: cint): bool {.inline.} =
  ## Whether `fd` has a deadline slot: not negative, and under `MaxFds` slots.
  let sl = fdSlot(fd)
  sl >= 0 and sl < MaxFds

var gDeadline: array[MaxFds, int64]   ## 0 = not watched; else the deadline in monotonic ticks.
var gReapCount: int64                 ## Total connections reaped, for `reapedTotal`.
var gReapWonCount: int64              ## Reads discarded because the reaper claimed first.
var gWsIdleCloseCount: int64          ## WebSocket idle closes, for `wsIdleClosedTotal`.
var gHeadTimeoutCount: int64          ## Header sections that ran out of time, for `headTimeoutsTotal`.
var gInflight: int64                  ## Bytes buffered across connections, not yet consumed.
var gLingering: int64                 ## Connections lingering now, for `lingeringNow`.
var gLingerClosed: int64              ## Lingering closes finished, for `lingerClosedTotal`.
var gLingerCap: int64 = MaxFds div 4  ## Most connections lingering at once; see `setLingerCap`.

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
  ## of them at once, and the acceptor refuses new connections at
  ## `ServerConfig.maxInflightBytes`.
  atomicLoad(gInflight)

proc setDeadline*(fd: cint; deadlineNanos: int64) =
  ## Arm (deadlineNanos > 0) or disarm (0) the reap deadline for `fd`.
  if fdTracked(fd):
    atomicStore(gDeadline[fdSlot(fd)], deadlineNanos)

proc deadlineOf*(fd: cint): int64 =
  ## The reap deadline armed for `fd`, or 0 when none is.
  result = 0'i64
  if fdTracked(fd):
    result = atomicLoad(gDeadline[fdSlot(fd)])

proc clearConn*(fd: cint) =
  ## Disarm on connection teardown (belt-and-suspenders; the driver also disarms
  ## after each wait returns).
  if fdTracked(fd):
    atomicStore(gDeadline[fdSlot(fd)], 0'i64)

proc claimDeadline*(fd: cint; armed: int64): bool =
  ## Take the deadline `armed` off `fd` after a read returned bytes: true when
  ## the slot still held exactly `armed`, so the reaper can no longer shut this
  ## fd for the request; false when the reaper claimed it first (it is
  ## shutting or has shut the fd, and the bytes must be discarded). Both sides
  ## compare-and-swap the same slot, so exactly one wins.
  result = true
  if fdTracked(fd):
    var expected = armed
    if not atomicCompareExchange(gDeadline[fdSlot(fd)], expected, 0'i64):
      discard atomicFetchAdd(gReapWonCount, 1'i64)
      result = false

proc reapExpired*(nowNanos: int64): int =
  ## Sweep the table; `shutdown()` every fd armed past `nowNanos`. Returns the
  ## number reaped this pass. Called on the reactor from the reaper loop.
  result = 0
  var sl = 0
  while sl < MaxFds:
    let dl = atomicLoad(gDeadline[sl])
    if dl != 0'i64 and nowNanos > dl:
      var expected = dl
      # Claim the reap atomically: only shutdown if the slot still holds the
      # exact expired deadline we saw (guards teardown / fd reuse).
      if atomicCompareExchange(gDeadline[sl], expected, 0'i64):
        discard shutdownRaw(slotFd(sl), SHUT_RDWR)
        discard atomicFetchAdd(gReapCount, 1'i64)
        result = result + 1
    sl = sl + 1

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

proc headTimeoutsTotal*(): int64 =
  ## Cumulative connections ended because a request's header section (or a
  ## TLS handshake) was still incomplete `headTimeoutMs` after its first
  ## byte, since boot, for app /metrics. One the reaper shut is also in
  ## `reapedTotal`.
  atomicLoad(gHeadTimeoutCount)

proc setLingerCap*(n: int) =
  ## Set how many connections may linger at once; 0 or less turns lingering
  ## off. `serve` sets it to a quarter of the smaller of `MaxFds` and the
  ## soft `RLIMIT_NOFILE`, so lingering connections cannot take the fds new
  ## ones need. For tests and tuning; call after `serve` has started to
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
