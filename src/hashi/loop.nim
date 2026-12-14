## The loop lifecycle and the `.passive` operations on a file descriptor.
##
## `std/ioring`'s worker pool is the scheduler; there is no hand-rolled
## event loop. `initLoop` brings up the pool and the ring, `spawnTask`
## starts a passive proc on the pool, and `runLoop` keeps the calling thread
## waiting until `stopLoop`. Both modules are re-exported,
## so `submit`, `shutdownPool`, `submitTimeout` and friends come with this
## one import.
##
## `waitAccept`, `waitRead` and `waitWrite` each submit their request
## together with the continuation and a pointer to `result`, which lives in
## the suspended frame. An ioring worker performs the syscall, writes the
## count through the pointer and resumes the continuation; idle workers
## block in the kernel. `waitReadableUntil` is the one wait with a deadline.
##
## Continuations resume on the worker pool, not on one thread, so state
## shared between handlers needs a lock. Import this module from any handler
## that does raw socket I/O or needs a timer.

import hashi/buffer
import std/threadpool
export threadpool
import std/ioring
export ioring
import std/atomics

when (defined(release) or defined(danger)) and not defined(windows):
  # A release build of a hashi program is optimised across modules: the
  # request path crosses many small procs in several modules, and link-time
  # optimisation inlines them. The flags reach every C unit and the link.
  {.passC: "-flto".}
  {.passL: "-flto".}

when defined(posix):
  from std/posix/posix import read, write, pcall, EAGAIN, EINTR, ENOTSOCK, IOVec
  import hashi/net
  proc cWritev(fd: cint; iov: pointer; iovcnt: cint): int {.importc: "writev".}
    ## `iov` points at `IOVec`s, which have `struct iovec`'s layout.
  proc usleepMicroseconds(usec: cuint): cint {.importc: "usleep", header: "<unistd.h>".}
else:
  import std/windows/winlean

proc initLoop*() =
  ## Bring up the worker pool and the I/O ring. Idempotent. Importing
  ## `std/ioring` has already started both, with one worker fewer than the
  ## CPUs the process may run on.
  initPool()
  initIoRing()

proc pumpIo*(timeoutMs = 0): bool {.discardable.} =
  ## Run the calling thread's share of completions, waiting up to
  ## `timeoutMs` for one. Returns whether anything was processed. The main
  ## thread must call this, or `runLoop`, for its own lane to progress.
  gReactor(timeoutMs)

proc workTurn*(): bool {.discardable.} =
  ## One worker's turn on the calling thread: run queued pool tasks, then
  ## drive this thread's lane, waiting up to 1 ms for a completion when there
  ## was no task to run. Returns whether tasks ran.
  result = poolHelp()
  let fired = pumpIo(if result: 0 else: 1)
  if not fired and not result and not gReactorWaits:
    when defined(posix):
      discard usleepMicroseconds(1_000)
    else:
      sleep(1)

var gStopLoop: bool   ## accessed atomically; see `stopLoop`

proc stopLoop*() =
  ## Make `runLoop` return, from any thread (a pool worker included). The
  ## pool's own stop flag cannot do this: `shutdownPool` resets it once the
  ## workers are joined, so a loop polling it can miss the stop and go on
  ## with no workers.
  atomicStore(gStopLoop, true)

const StopPollMs = 10
  ## How often `runLoop` looks at the stop flag.

proc loopStopRequested*(): bool =
  ## Whether `stopLoop` has been called, for a thread that waits in a loop of
  ## its own instead of `runLoop` (as `serve` does on POSIX, to accept).
  atomicLoad(gStopLoop)

proc finishLoop*() =
  ## What `runLoop` does after the stop: shut the pool down and clear the
  ## flag. Call it once, on the thread that waited.
  shutdownPool()
  atomicStore(gStopLoop, false)

proc runLoop*() =
  ## Wait on the calling thread until `stopLoop` is called, then shut the
  ## pool down here. `serve` calls this. The pool's workers run every task:
  ## this thread is not one of them, and a thread outside the pool that took
  ## turns would pass each completion it handled to another worker's queue.
  ## It returns within about `StopPollMs` of the stop, sooner when a signal
  ## interrupts the wait. To run tasks on a thread of your own, call
  ## `workTurn` in a loop instead.
  while not loopStopRequested():
    when defined(posix):
      discard usleepMicroseconds(cuint(StopPollMs * 1000))
    else:
      sleep(StopPollMs)
  finishLoop()

template spawnTask*(call: untyped) =
  ## Start the passive proc call `call` on the pool and return at once.
  submit(delay(call))

var gSpreadNext: int   ## accessed atomically; see `spreadHint`

proc spreadHint*(): int =
  ## The next worker queue in turn, for `spawnTaskSpread`.
  result = atomicFetchAdd(gSpreadNext, 1, moRelaxed) and 0x7FFF_FFFF

template spawnTaskSpread*(call: untyped) =
  ## Start `call` on the next worker's queue in turn, rather than the calling
  ## worker's. A task a worker spawns otherwise lands on its own queue, and
  ## the worker claims up to `BulkSize` of them at once and runs them one
  ## after another, so a burst of them waits behind any one that blocks.
  ## `acceptLoop` uses it for each connection: a handler that blocks then
  ## holds up only the connections on its own worker.
  submit(delay(call), spreadHint())

proc sleepMs*(ms: int) {.passive.} =
  ## Suspend the calling passive proc for `ms` milliseconds. To run something
  ## periodically, resubmit from the callee:
  ## `discard submitTimeout(afterMs(1000), delay tick())`.
  let c = delay()
  discard submitTimeout(afterMs(ms), c)
  suspend()

proc yieldTask*() {.passive.} =
  ## Let the other queued tasks run before the caller continues: its
  ## continuation goes to the back of the pool's queue.
  let c = delay()
  submit(c)
  suspend()

proc waitAccept*(listenFd: cint): int {.passive.} =
  ## Suspend until a connection arrives; returns the new client fd (<0 err).
  result = -1
  let c = delay()
  discard submitAccept(listenFd, never, c, addr result)
  suspend()

proc waitReadableUntil*(fd: cint; ms: int): int {.passive.} =
  ## Suspend until `fd` is readable or `ms` milliseconds pass, whichever is
  ## first; `ms < 0` waits with no deadline. Returns `IoTimedOut` when the
  ## deadline passed first, another negative value when the wait itself
  ## failed (`ECancelled` once the fd is closed under it), and otherwise a
  ## value >= 0: the fd is readable, or has an error or hang-up pending that
  ## the next read reports.
  ##
  ## Nothing is transferred. That is why this, and not `waitRead`, is the wait
  ## to put a deadline on: a timed-out poll owns no memory, whereas a read
  ## that times out on io_uring can still complete into its buffer later.
  result = -1
  let deadline = if ms < 0: never else: afterMs(ms)
  let c = delay()
  discard submitPollAdd(fd, deadline, {evRead}, c, addr result)
  suspend()

const
  RetryFirstMs = 1      ## the first back-off after a wake without readiness
  RetryCapMs = 1000     ## the back-off doubles up to this

when defined(posix):
  const
    RingAgain = -int(EAGAIN)
    RingIntr = -int(EINTR)
else:
  const
    RingAgain = low(int)
    RingIntr = low(int)

var gWriteRetries: int64   ## accessed atomically; see `writeRetriesTotal`

proc writeRetriesTotal*(): int64 =
  ## Cumulative writes `waitWrite` had to retry because the ring completed
  ## them with `EAGAIN`, for tests and telemetry.
  atomicLoad(gWriteRetries)

proc readOnce(fd: cint; buf: pointer; len: int): int {.passive.} =
  result = -1
  let c = delay()
  discard submitRead(fd, buf, len, never, c, addr result)
  suspend()

proc writeOnce(fd: cint; buf: pointer; len: int): int {.passive.} =
  result = -1
  let c = delay()
  discard submitWrite(fd, buf, len, never, c, addr result)
  suspend()

proc waitWritable*(fd: cint): int {.passive.} =
  ## Suspend until `fd` is writable or the poll wakes for another reason (a
  ## half-close of the peer); returns the `toIoEvents` mask that fired, or a
  ## negative error.
  result = -1
  let c = delay()
  discard submitPollAdd(fd, never, {evWrite}, c, addr result)
  suspend()

proc waitRead*(fd: cint; buf: pointer; len: int): int {.passive.} =
  ## Suspend until the read completes; returns bytes read (0 = peer closed)
  ## or a negative error; never `-EAGAIN`. An `EAGAIN` from the ring waits for
  ## readability and tries again. On io_uring a poll can wake on the peer's
  ## half-close without readiness; such a wake backs off, doubling up to 1 s,
  ## rather than retrying at once.
  result = readOnce(fd, buf, len)
  var pause = RetryFirstMs
  var retried = false
  var again = (result == RingAgain or result == RingIntr)
  while again:
    let p = waitReadableUntil(fd, -1)
    if p < 0:
      result = p
      again = false
    else:
      if evRead in toIoEvents(p) and not retried:
        retried = true                # ready: one immediate retry per call
      else:
        sleepMs(pause)
        pause = if pause * 2 > RetryCapMs: RetryCapMs else: pause * 2
      result = readOnce(fd, buf, len)
      again = (result == RingAgain or result == RingIntr)

proc waitWrite*(fd: cint; buf: pointer; len: int): int {.passive.} =
  ## Suspend until the write completes; returns bytes written or a negative
  ## error; never `-EAGAIN`. On a full send buffer the ring can complete the
  ## write with `EAGAIN`, after the peer's FIN too; that waits for writability
  ## and tries again. On io_uring a poll can wake on the peer's half-close
  ## without writability; such a wake backs off, doubling up to 1 s, rather
  ## than retrying at once, so a stalled peer costs one attempt a second. A
  ## wake that does report writability retries at once, but only once per
  ## call, so a poll that reports writable while the write still finds no
  ## room backs off too.
  result = writeOnce(fd, buf, len)
  var pause = RetryFirstMs
  var retried = false
  var again = (result == RingAgain or result == RingIntr)
  while again:
    discard atomicFetchAdd(gWriteRetries, 1'i64)
    let p = waitWritable(fd)
    if p < 0:
      result = p
      again = false
    else:
      if evWrite in toIoEvents(p) and not retried:
        retried = true                # ready: one immediate retry per call
      else:
        sleepMs(pause)
        pause = if pause * 2 > RetryCapMs: RetryCapMs else: pause * 2
      result = writeOnce(fd, buf, len)
      again = (result == RingAgain or result == RingIntr)

const ReadLater* = -2
  ## `readNow`'s answer when nothing has arrived yet.

when defined(posix):
  const NotNow = -clong(EAGAIN)

  proc recvOnce(fd: cint; buf: pointer; len: int): clong =
    ## One read that does not block whatever `fd`'s mode: `recv` with
    ## `MSG_DONTWAIT`, or plain `read` for a non-socket `fd` (a pipe, a PTY),
    ## which is then non-blocking only if it was opened so. `-errno` on failure.
    result = pcall(sockRecv(fd, buf, len, MsgDontWait))
    if result == -clong(ENOTSOCK):
      result = pcall(read(fd, buf, len))

  proc sendOnce(fd: cint; buf: pointer; len: int): clong =
    ## `recvOnce` for a write: `send` with `MSG_DONTWAIT` and `MSG_NOSIGNAL`,
    ## or plain `write` for a non-socket `fd`.
    result = pcall(sockSend(fd, buf, len, MsgDontWait or MsgNoSignal))
    if result == -clong(ENOTSOCK):
      result = pcall(write(fd, buf, len))

  proc sendvOnce(fd: cint; iov: ptr IOVec; cnt: int): clong =
    ## `sendOnce` for a gather write: `sendmsg`, or plain `writev`.
    result = pcall(sockSendv(fd, iov, cnt, MsgDontWait or MsgNoSignal))
    if result == -clong(ENOTSOCK):
      result = pcall(cWritev(fd, iov, cint(cnt)))

proc readNow*(fd: cint; buf: pointer; len: int): int =
  ## Read what has already arrived on `fd` into `buf`, up to `len` bytes,
  ## without waiting: the call itself is non-blocking (`MSG_DONTWAIT`)
  ## whatever the socket's mode. A non-socket `fd` is read with plain
  ## `read`, so it must be non-blocking itself. Returns the bytes read, 0
  ## when the peer has closed, -1 on an error, or `ReadLater` when nothing is
  ## there yet. Where there is no direct read (Windows) it always returns
  ## `ReadLater`.
  result = ReadLater
  when defined(posix):
    var done = false
    while not done:
      let n = recvOnce(fd, buf, len)
      if n >= 0:
        result = int(n)
        done = true
      elif n == NotNow: done = true
      elif n != -clong(EINTR):
        result = -1
        done = true

proc writeNow*(fd: cint; data: string; off: int): int =
  ## Write as much of `data[off ..]` to `fd` as the kernel takes without
  ## waiting: the call itself is non-blocking (`MSG_DONTWAIT`) whatever the
  ## socket's mode. A non-socket `fd` is written with plain `write`, so it
  ## must be non-blocking itself. Returns the bytes written, 0 when it took
  ## none (a full socket buffer), or -1 on an error such as a closed peer.
  ## Where there is no direct write (Windows), it writes nothing and returns 0.
  result = 0
  when defined(posix):
    var done = false
    while not done and off + result < data.len:
      let n = sendOnce(fd, readRawData(data, off + result), data.len - off - result)
      if n > 0: result = result + int(n)
      elif n == -clong(EINTR): discard
      elif n == NotNow or n == 0: done = true
      else:
        result = -1
        done = true

proc writevNow*(fd: cint; head: pointer; headLen: int; body: string): int =
  ## `writeNow` for the `headLen` bytes at `head` followed by `body`, sent
  ## with one gather write so the body is not copied behind the head.
  ## Returns the bytes of the two taken together, 0 when none, or -1 on an
  ## error. Where there is no direct write (Windows) it returns 0.
  result = 0
  when defined(posix):
    let total = headLen + body.len
    var done = false
    while not done and result < total:
      var iov {.noinit.}: array[2, IOVec]
      var cnt = 0
      if result < headLen:
        iov[0] = IOVec(iov_base: cast[pointer](cast[uint](head) + uint(result)),
                       iov_len: csize_t(headLen - result))
        cnt = 1
      let bodyOff = max(0, result - headLen)
      if bodyOff < body.len:
        iov[cnt] = IOVec(iov_base: readRawData(body, bodyOff),
                         iov_len: csize_t(body.len - bodyOff))
        cnt = cnt + 1
      let n = sendvOnce(fd, addr iov[0], cnt)
      if n > 0: result = result + int(n)
      elif n == -clong(EINTR): discard
      elif n == NotNow or n == 0: done = true
      else:
        result = -1
        done = true

proc writeRest(fd: cint; data: string; start: int): bool {.passive.} =
  ## `writeAll` from `start` on, through the ring: copies through a fixed
  ## buffer, since a string is not addressable across a suspension.
  result = true
  var wbuf {.noinit.}: array[4096, char]
  var off = start
  var cont = true
  while off < data.len and cont:
    var clen = data.len - off
    if clen > 4096: clen = 4096
    copyOut(addr wbuf[0], data, off, clen)
    var wOff = 0
    while wOff < clen and cont:
      let w = waitWrite(fd, addr wbuf[wOff], clen - wOff)
      if w <= 0:
        result = false
        cont = false
      else:
        wOff = wOff + w
    off = off + clen

proc writeAll*(fd: cint; data: string): bool {.passive.} =
  ## Write all of `data` to `fd`, handling short writes; false once the
  ## peer is gone. What the socket buffer takes is written at once
  ## (`writeNow`); only the rest waits on the ring.
  let n = writeNow(fd, data, 0)
  if n < 0: result = false
  elif n == data.len: result = true
  else: result = writeRest(fd, data, n)
