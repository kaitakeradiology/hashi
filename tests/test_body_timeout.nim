## A request body has a deadline of its own.
##
## `idleTimeoutMs` measures silence, so a client that sends a body a byte at
## a time is never reaped by it. `bodyTimeoutMs` bounds the time a body may
## take once its header section has arrived, extended by one second for
## every `bodyMinRate` bytes received: a slow body's connection is closed
## without a response, as for a slow header section, while a large body arriving at a fair rate has as
## long as it needs.
##
## `bodyTimeoutMs` 400 and `bodyMinRate` 1000 with `idleTimeoutMs` 5 s.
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
const BodyMs = 400      ## `bodyTimeoutMs`
const Rate = 1000       ## `bodyMinRate`: a byte received buys a millisecond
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

proc response(fd: cint; limitMs: int): string {.passive.} =
  ## What the server answers within `limitMs`, up to the end of one response
  ## whose body ends "ok".
  result = ""
  let t0 = getMonoTime()
  var closed = false
  while not closed and not endsWith(result, "ok") and msSince(t0) < limitMs:
    closed = closedNow(fd, result)
    if not closed: sleepMs(5)

proc dripBody(head: string; piece: string): int {.passive.} =
  ## Send `head`, then `piece` every `DripMs` until the server closes the
  ## connection; checks it closed at the deadline without a response. The
  ## bytes dripped.
  result = 0
  let fd = dial(gPort)
  check fd >= 0, "connected"
  discard writeAll(fd, head)
  let t0 = getMonoTime()
  var got = ""
  var took = -1
  while took < 0 and msSince(t0) < 3000:
    if closedNow(fd, got): took = msSince(t0)
    else:
      discard writeAll(fd, piece)
      result = result + piece.len
      sleepMs(DripMs)
  check took >= 0, "the server closed the connection"
  check took >= BodyMs - DripMs, "not before bodyTimeoutMs (" & $took & " ms)"
  check took < BodyMs + 600, "soon after bodyTimeoutMs (" & $took & " ms)"
  check got.len == 0, "without a response"
  discard cClose(fd)

proc run() {.passive.} =
  section "a body sent a byte at a time is cut off"
  discard dripBody("POST /ok HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1000\r\n\r\n", "b")
  check bodyTimeoutsTotal() == 1'i64, "counted (" & $bodyTimeoutsTotal() & ")"

  section "a chunked body sent a chunk at a time likewise"
  discard dripBody("POST /ok HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n",
                   "1\r\nb\r\n")
  check bodyTimeoutsTotal() == 2'i64, "counted (" & $bodyTimeoutsTotal() & ")"

  section "a body that keeps up bodyMinRate has as long as it needs"
  block:
    const Pieces = 20
    const Piece = 200      # every DripMs: four times bodyMinRate
    let fd = dial(gPort)
    discard writeAll(fd, "POST /ok HTTP/1.1\r\nHost: localhost\r\nContent-Length: " &
                         $(Pieces * Piece) & "\r\n\r\n")
    var piece = ""
    var i = 0
    while i < Piece:
      piece.add 'b'
      i = i + 1
    i = 0
    while i < Pieces:
      discard writeAll(fd, piece)
      sleepMs(DripMs)
      i = i + 1
    let got = response(fd, 2000)
    check startsWith(got, "HTTP/1.1 200"),
          "a body sent over " & $(Pieces * DripMs) & " ms is served (" & substr(got, 0, 11) & ")"

    section "the wait for the next request is not timed"
    sleepMs(BodyMs * 2)
    discard writeAll(fd, "GET /ok HTTP/1.1\r\nHost: localhost\r\n\r\n")
    let again = response(fd, 2000)
    check startsWith(again, "HTTP/1.1 200"), "the next request on it is served"
    discard cClose(fd)

  check bodyTimeoutsTotal() == 2'i64, "only the two slow bodies were counted"
  finish()

proc ok(req: Request): Response {.nimcall, raises.} =
  newResponse(200, "ok")

discard cAlarm(30)
if gPort == 0'u16:
  writeLine(stderr, "test_body_timeout: no free loopback port")
  quit(1)
var cfg = defaultServerConfig()
cfg.bodyTimeoutMs = BodyMs
cfg.bodyMinRate = Rate
cfg.idleTimeoutMs = 5000
cfg.reapIntervalMs = 20
get("/ok", ok)
post("/ok", ok)
setBootTask(run)
serve(gPort, cfg, bindAddr = "127.0.0.1")
