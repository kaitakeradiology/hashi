## A handler that blocks its worker holds up only that worker.
##
## `/block` sleeps synchronously, as a handler does on a blocking database
## call. While it sleeps, a client thread opens new connections one after
## another and sends `/fast` on each. POSIX `serve` accepts on its own thread
## and hands each connection to the next worker in turn, so they are accepted
## and served on the other workers: most finish before `/block` returns. With
## the accept on a pool worker, a blocked worker that held the accept loop
## stopped every new connection until it woke.

import std/[syncio, strutils, atomics, rawthreads]
import hashi
from std/posix/posix import close, read, write, SockLen
import testkit

proc cSocket(domain, typ, protocol: cint): cint {.importc: "socket", header: "<sys/socket.h>".}
proc cConnect(fd: cint; sa: pointer; len: SockLen): cint {.importc: "connect", header: "<sys/socket.h>".}
proc cAlarm(seconds: cuint): cuint {.importc: "alarm", header: "<unistd.h>".}
proc cUsleep(us: cuint): cint {.importc: "usleep", header: "<unistd.h>".}

const
  AfInet = 2.cint
  SockStream = 1.cint
  BlockUs = 800_000
  Fast = 8

var gPort: int           # atomic: onBound's port
var gFastDone: int       # atomic: /fast responses the client has read
var gFastAtRelease: int  # atomic: gFastDone when /block woke; -1 before
var gWorkers: int        # atomic: pool workers, read in the boot task
template ld(v: untyped): untyped = atomicLoad(v, moAcquire)
template st(v, x: untyped) = atomicStore(v, x, moRelease)

proc onBound(port: uint16) {.nimcall, gcsafe.} =
  st(gPort, int(port))

proc blockRoute(req: Request): Response {.nimcall, raises.} =
  discard cUsleep(cuint(BlockUs))
  st(gFastAtRelease, ld(gFastDone))
  newResponse(200, "slow")

proc fastRoute(req: Request): Response {.nimcall, raises.} =
  newResponse(200, "fast")

proc connectLoopback(port: uint16): cint =
  ## A blocking client socket connected to 127.0.0.1:`port`, or -1.
  var sa = default(array[16, uint8])
  sa[0] = uint8(AfInet)          # sin_family, little-endian
  sa[2] = uint8(port shr 8)
  sa[3] = uint8(port and 0xff'u16)
  sa[4] = 127'u8
  sa[7] = 1'u8
  result = cSocket(AfInet, SockStream, 0.cint)
  if result < 0: return -1
  if cConnect(result, addr sa, SockLen(16)) != 0:
    discard close(result)
    result = -1

proc get(port: uint16; path: string): string =
  ## One request on a new connection; the response status line, or "".
  result = ""
  let fd = connectLoopback(port)
  if fd < 0: return
  var msg = "GET " & path & " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
  discard write(fd, cast[pointer](toCString(msg)), msg.len)
  var buf = default(array[256, char])
  while true:
    let n = read(fd, addr buf[0], buf.len)
    if n <= 0: break
    for i in 0 ..< n: result.add buf[i]
  discard close(fd)
  let nl = find(result, '\r')
  if nl > 0: result = substr(result, 0, nl - 1)

proc slowClient(arg: pointer) {.nimcall.} =
  discard get(uint16(ld(gPort)), "/block")

proc client(arg: pointer) {.nimcall.} =
  ## A plain thread. Starts `/block`, gives it time to reach its worker, then
  ## sends the fast requests one connection at a time, and stops the server.
  while ld(gPort) == 0: discard cUsleep(1000)
  let port = uint16(ld(gPort))
  var slow: RawThread
  try:
    create slow, slowClient, nil
  except:
    quit(1)
  discard cUsleep(100_000)
  var i = 0
  while i < Fast:
    if startsWith(get(port, "/fast"), "HTTP/1.1 200"):
      discard atomicFetchAdd(gFastDone, 1, moAcquireRelease)
    i = i + 1
  join slow
  stopServe()

proc countWorkers() {.passive.} =
  {.cast(assumeSync).}:
    st(gWorkers, workerCount)

discard cAlarm(30)
st(gFastAtRelease, -1)
get("/block", blockRoute)
get("/fast", fastRoute)
setBootTask(countWorkers)
var th: RawThread
try:
  create th, client, nil
except:
  writeLine(stderr, "test_serve_blocking: cannot start the client thread")
  quit(1)
serve(0'u16, onBound = onBound)
join th

if ld(gWorkers) < 2:
  echo "SKIP: one pool worker; a blocked handler holds the whole pool"
else:
  section "a blocked handler holds up only its own worker"
  check ld(gFastDone) == Fast, "all " & $Fast & " fast requests were served"
  let early = ld(gFastAtRelease)
  check early >= Fast div 2,
    $early & " of " & $Fast & " fast requests finished while /block slept (" &
    $ld(gWorkers) & " workers)"
finish()
