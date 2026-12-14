## A WebSocket data frame waits for the socket to be writable before it is
## written, on every backend.
##
## TCP reports a socket writable only once about a third of its send buffer
## is free, but accepts a write while any room is left. The epoll backend of
## `std/ioring` polls before each write, so a frame lands only after the
## queue has drained to that mark; the io_uring backend writes at once, and
## each frame overshoots the buffer, so a control reply that jumps the
## outbound queue waits behind that much more data.
##
## Over a loopback TCP pair the peer reads just enough to leave the writer
## with room that is still below the writability mark, then a task sends a
## frame. Nothing may reach the socket while the peer stays silent; once the
## peer drains, the frame goes out in full.
import std/[syncio, monotimes, atomics]
from std/posix/posix import close, write, read, pcall, SockLen, Sockaddr_storage
import hashi/loop
import hashi/net
import hashi/ws/session
import hashi/ws/session_io
from std/ioring/core/backend import gCancelInFlight   # which backend is live
import testkit

proc cSocket(domain, typ, protocol: cint): cint {.importc: "socket", header: "<sys/socket.h>".}
proc cSetsockopt(fd, level, optname: cint; optval: pointer; optlen: SockLen): cint {.
  importc: "setsockopt", header: "<sys/socket.h>".}
proc cConnect(fd: cint; sa: pointer; len: SockLen): cint {.importc: "connect", header: "<sys/socket.h>".}
proc cAccept(fd: cint; sa: nil pointer; len: nil pointer): cint {.importc: "accept", header: "<sys/socket.h>".}
proc cAlarm(seconds: cuint): cuint {.importc: "alarm", header: "<unistd.h>".}
proc cIoctl(fd: cint; req: culong; v: ptr cint): cint {.importc: "ioctl", header: "<sys/ioctl.h>", varargs.}
proc cPollOut(fd: cint): cint {.importc: "hashi_test_pollout", header: """#include <poll.h>
static inline int hashi_test_pollout(int fd) {
  struct pollfd p = { fd, POLLOUT, 0 };
  return poll(&p, 1, 0) > 0 && (p.revents & POLLOUT);
}""".}
const AfInet = 2.cint
const SockStream = 1.cint
const SolSocket = 1.cint
const SoSndBuf = 7.cint
const SoRcvBuf = 8.cint
const SiocOutq = 0x5411.culong

const FrameBytes = 32 * 1024

proc nowMs(): int64 = getMonoTime().ticks div 1_000_000

proc outq(fd: cint): int =
  var v: cint = 0
  discard cIoctl(fd, SiocOutq, addr v)
  result = int(v)

proc rawWrite(fd: cint; n: int): int =
  let b = newString(n)
  result = int(write(fd, readRawData(b, 0), n))

proc rawRead(fd: cint; n: int): int =
  let b = newString(n)
  result = int(read(fd, cast[pointer](readRawData(b, 0)), n))

var gDone = false     # accessed atomically
var gOk = false

proc sendTask(ws: WsConn) {.passive.} =
  let ok = wsSend(ws, newString(FrameBytes), true)
  atomicStore(gOk, ok, moRelease)
  atomicStore(gDone, true, moRelease)

discard cAlarm(40.cuint)
ignoreSigpipe()
initLoop()
echo "  backend: ", (if gCancelInFlight != nil: "io_uring" else: "epoll")

let lr = tryListenTcp(0'u16, bindAddr = "127.0.0.1")
if not lr.ok:
  echo "  listen failed"; quit(1)
let port = boundPort(lr.fd)
let peer = cSocket(AfInet, SockStream, 0.cint)
var rcv: cint = 4096
discard cSetsockopt(peer, SolSocket, SoRcvBuf, addr rcv, SockLen(sizeof(rcv)))
var sa = default(Sockaddr_storage)
var saLen = SockLen(0)
loopbackAddr(sa, saLen, port)
if cConnect(peer, addr sa, saLen) != 0:
  echo "  connect failed"; quit(1)
var srv = -1.cint
var tries = 0
while srv < 0 and tries < 1000:
  srv = cAccept(lr.fd, nil, nil)
  tries = tries + 1
if srv < 0:
  echo "  accept failed"; quit(1)
discard close(lr.fd)
var snd: cint = 16384
discard cSetsockopt(srv, SolSocket, SoSndBuf, addr snd, SockLen(sizeof(snd)))
setNonBlocking(srv)
setNonBlocking(peer)
net.setNoDelay(srv)

section "a data frame does not enter a socket that is not yet writable"
block:
  # Fill the writer, then let the peer read in small steps until the writer
  # has room (a 1-byte write is accepted) while poll still says not writable.
  var full = false
  var n = 0
  while not full and n < 100_000:
    if rawWrite(srv, 1024) <= 0: full = true
    n = n + 1
  check full, "the socket filled"
  var gap = false
  var steps = 0
  while not gap and steps < 2000:
    discard rawRead(peer, 128)
    sleepMs(2)
    if cPollOut(srv) != 0: steps = 2000          # writable already: the window was skipped
    elif rawWrite(srv, 1) == 1: gap = true
    steps = steps + 1
  check gap, "the writer has room below the writability mark"
  check cPollOut(srv) == 0, "and poll does not report it writable"

  let ws = newWsConn(srv, "")
  let q0 = outq(srv)
  spawnTask sendTask(ws)
  let t0 = nowMs()
  while nowMs() - t0 < 300:
    workTurn()
    sleepMs(1)
  let q1 = outq(srv)
  echo "  queued before the frame: ", q0, ", after 300 ms: ", q1
  check not atomicLoad(gDone, moAcquire), "the frame is still waiting"
  check q1 <= q0, "nothing of it has entered the socket"

  let t1 = nowMs()
  while not atomicLoad(gDone, moAcquire) and nowMs() - t1 < 10_000:
    discard rawRead(peer, 4096)
    workTurn()
  check atomicLoad(gDone, moAcquire), "once the peer drains, the send completes"
  check atomicLoad(gOk, moAcquire), "and succeeds"

discard close(peer)
discard close(srv)
finish()
