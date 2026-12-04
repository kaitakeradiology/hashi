## A request's header section has `headTimeoutMs` to arrive, however
## steadily its bytes come.
##
## `idleTimeoutMs` measures silence, so a client that sends one byte now and
## then never trips it. `headTimeoutMs` counts from the first byte of a
## header section and ends the connection when the section is still
## incomplete. It does not time a connection waiting between requests, nor
## a body.
##
## `headTimeoutMs` 400 with `idleTimeoutMs` 5000 and a 20 ms sweep: silence
## is never the reason a connection here ends.
import std/[syncio, strutils, monotimes, times]
from std/posix/posix import Sockaddr_in, SockLen
import hashi
import hashi/buffer
import hashi/http/connreg
import testkit

proc cClose(fd: cint): cint {.importc: "close", header: "<unistd.h>".}
proc cFcntl(fd, cmd: cint; arg: cint): cint {.importc: "fcntl", header: "<fcntl.h>".}
proc cSocket(domain, typ, protocol: cint): cint {.importc: "socket", header: "<sys/socket.h>".}
proc cConnect(fd: cint; sa: pointer; len: SockLen): cint {.importc: "connect", header: "<sys/socket.h>".}
proc cBind(fd: cint; sa: pointer; len: SockLen): cint {.importc: "bind", header: "<sys/socket.h>".}
proc cGetsockname(fd: cint; sa: pointer; len: ptr SockLen): cint {.
  importc: "getsockname", header: "<sys/socket.h>".}
proc cHtons(x: uint16): uint16 {.importc: "htons", header: "<arpa/inet.h>".}
proc cNtohs(x: uint16): uint16 {.importc: "ntohs", header: "<arpa/inet.h>".}
proc cHtonl(x: uint32): uint32 {.importc: "htonl", header: "<arpa/inet.h>".}
proc cAlarm(seconds: cuint): cuint {.importc: "alarm", header: "<unistd.h>".}
const AfInet = 2.cint
const SockStream = 1.cint
const IpprotoTcp = 6.cint
const FGetfl = 3.cint
const FSetfl = 4.cint
const ONonblock = 0o4000.cint
const Loopback = 0x7F000001'u32
const HeadMs = 400     ## `headTimeoutMs`
const DripMs = 50      ## the slow client's gap between bytes

proc loopbackAddr(port: uint16): Sockaddr_in =
  result = default(Sockaddr_in)
  result.sin_family = uint16(AfInet)
  result.sin_port = cHtons(port)
  result.sin_addr.s_addr = cHtonl(Loopback)

proc freePort(): uint16 =
  result = 0'u16
  let fd = cSocket(AfInet, SockStream, IpprotoTcp)
  if fd >= 0:
    var a = loopbackAddr(0'u16)
    if cBind(fd, addr a, SockLen(sizeof(a))) == 0:
      var got = default(Sockaddr_in)
      var len = SockLen(sizeof(got))
      if cGetsockname(fd, addr got, addr len) == 0:
        result = cNtohs(got.sin_port)
    discard cClose(fd)

let gPort = freePort()

proc dial(port: uint16): cint =
  result = cSocket(AfInet, SockStream, IpprotoTcp)
  if result >= 0:
    var a = loopbackAddr(port)
    if cConnect(result, addr a, SockLen(sizeof(a))) != 0:
      discard cClose(result)
      result = -1
    else:
      let flags = cFcntl(result, FGetfl, 0.cint)
      discard cFcntl(result, FSetfl, flags or ONonblock)

proc msSince(t0: MonoTime): int = int((getMonoTime() - t0).inMilliseconds)

proc closedNow(fd: cint; got: var string): bool =
  ## Whether the server has closed `fd`; what it sent first goes to `got`.
  result = false
  var buf = default(array[1024, byte])
  var n = readNow(fd, addr buf[0], buf.len)
  while n > 0:
    appendBytes(got, addr buf[0], n)
    n = readNow(fd, addr buf[0], buf.len)
  if n != ReadLater: result = true

proc dripUntilClosed(fd: cint; limitMs: int; got: var string): int {.passive.} =
  ## Send one byte every `DripMs` until the server closes `fd` or `limitMs`
  ## passes: the milliseconds it took, or -1 when the server never closed.
  let t0 = getMonoTime()
  result = -1
  var going = true
  while going:
    if closedNow(fd, got):
      result = msSince(t0)
      going = false
    elif msSince(t0) >= limitMs:
      going = false
    else:
      discard writeAll(fd, "p")
      sleepMs(DripMs)

proc response(fd: cint; limitMs: int): string {.passive.} =
  ## What the server answers within `limitMs`, up to the end of one response
  ## with the body "ok".
  result = ""
  let t0 = getMonoTime()
  var closed = false
  while not closed and not endsWith(result, "ok") and msSince(t0) < limitMs:
    closed = closedNow(fd, result)
    if not closed: sleepMs(5)

const Get = "GET /ok HTTP/1.1\r\nHost: localhost\r\n\r\n"

proc run() {.passive.} =
  section "a header section sent a byte at a time is cut off"
  block:
    let fd = dial(gPort)
    check fd >= 0, "connected"
    discard writeAll(fd, "GET /ok HTTP/1.1\r\nHost: localhost\r\nX-Pad: ")
    var got = ""
    let took = dripUntilClosed(fd, 3000, got)
    check took >= 0, "the server closed the connection"
    check took >= HeadMs - DripMs, "not before headTimeoutMs (" & $took & " ms)"
    check took < HeadMs + 600, "soon after headTimeoutMs (" & $took & " ms)"
    check got.len == 0, "without a response"
    check headTimeoutsTotal() == 1'i64, "counted (" & $headTimeoutsTotal() & ")"
    discard cClose(fd)

  section "a connection that has sent nothing is not timed"
  block:
    let fd = dial(gPort)
    sleepMs(HeadMs * 2)
    discard writeAll(fd, Get)
    let got = response(fd, 2000)
    check startsWith(got, "HTTP/1.1 200"), "served after waiting " & $(HeadMs * 2) & " ms"

    section "each request has its own deadline"
    sleepMs(HeadMs * 2)
    discard writeAll(fd, Get)
    let again = response(fd, 2000)
    check startsWith(again, "HTTP/1.1 200"), "the next request on it is served"
    discard cClose(fd)

  section "a body is not under the header deadline"
  block:
    let fd = dial(gPort)
    discard writeAll(fd, "POST /ok HTTP/1.1\r\nHost: localhost\r\nContent-Length: 20\r\n\r\n")
    var i = 0
    while i < 20:
      discard writeAll(fd, "b")
      sleepMs(DripMs)
      i = i + 1
    let got = response(fd, 2000)
    check startsWith(got, "HTTP/1.1 200"), "a body sent over " & $(20 * DripMs) & " ms is served"
    discard cClose(fd)

  check headTimeoutsTotal() == 1'i64, "only the slow header section was counted"
  finish()

proc ok(req: Request): Response {.nimcall, raises.} =
  newResponse(200, "ok")

discard cAlarm(30)
if gPort == 0'u16:
  writeLine(stderr, "test_head_timeout: no free loopback port")
  quit(1)
var cfg = defaultServerConfig()
cfg.headTimeoutMs = HeadMs
cfg.idleTimeoutMs = 5000
cfg.reapIntervalMs = 20
get("/ok", ok)
post("/ok", ok)
setBootTask(run)
serve(gPort, cfg, bindAddr = "127.0.0.1")
