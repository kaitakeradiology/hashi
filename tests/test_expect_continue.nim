## `Expect: 100-continue` (RFC 9110 section 10.1.1).
##
## A client that sends it waits for the server's leave before sending the
## body. The server answers `100 Continue` once the before-middleware has
## passed the request and its length is within the limit, and otherwise
## answers the final status with no body sent. curl sends the header with
## any large upload and, unanswered, waits a second before going on.
import std/[syncio, strutils, monotimes, times, opt]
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

proc collect(fd: cint; until: string; limitMs: int; closed: var bool): string {.passive.} =
  ## What the server sends until `until` appears, it closes, or `limitMs`.
  result = ""
  closed = false
  let t0 = getMonoTime()
  while not closed and find(result, until) < 0 and msSince(t0) < limitMs:
    closed = closedNow(fd, result)
    if not closed: sleepMs(5)

const Continue = "HTTP/1.1 100 Continue\r\n\r\n"

proc expectHead(extra: string; n: int; version = "1.1"): string =
  "POST /len HTTP/" & version & "\r\nHost: localhost\r\nExpect: 100-continue\r\n" & extra &
  "Content-Length: " & $n & "\r\n\r\n"

proc run() {.passive.} =
  var closed = false
  section "a request the server will take is told to continue"
  block:
    let fd = dial(gPort)
    discard writeAll(fd, expectHead("", 5))
    let t0 = getMonoTime()
    var got = collect(fd, "\r\n\r\n", 800, closed)
    check got == Continue, "100 Continue with no body sent (" & $got.len & " bytes)"
    check msSince(t0) < 500, "at once (" & $msSince(t0) & " ms)"
    discard writeAll(fd, "hello")
    got = collect(fd, "len=5", 2000, closed)
    check startsWith(got, "HTTP/1.1 200") and endsWith(got, "len=5"), "then the response to the request"

    section "a chunked request likewise, on the same connection"
    discard writeAll(fd, "POST /len HTTP/1.1\r\nHost: localhost\r\nexpect: 100-Continue\r\n" &
                         "Transfer-Encoding: chunked\r\n\r\n")
    got = collect(fd, "\r\n\r\n", 800, closed)
    check got == Continue, "100 Continue, the header matched without regard to case"
    discard writeAll(fd, "3\r\nabc\r\n0\r\n\r\n")
    got = collect(fd, "len=3", 2000, closed)
    check endsWith(got, "len=3"), "then the response"
    discard cClose(fd)

  section "a request it will not take gets the final status alone"
  block:
    let fd = dial(gPort)
    discard writeAll(fd, expectHead("", 2000))
    let got = collect(fd, "never", 1500, closed)
    check startsWith(got, "HTTP/1.1 413"), "a length over the limit: 413 (" & substr(got, 0, 11) & ")"
    check find(got, "100 Continue") < 0, "with no 100 Continue"
    check find(got, "Connection: close") > 0 and closed, "and the connection closed"
    discard cClose(fd)
  block:
    let fd = dial(gPort)
    discard writeAll(fd, expectHead("X-Deny: 1\r\n", 5))
    let got = collect(fd, "never", 1500, closed)
    check startsWith(got, "HTTP/1.1 401"), "refused by the middleware: 401 (" & substr(got, 0, 11) & ")"
    check find(got, "100 Continue") < 0, "with no 100 Continue"
    check closed, "and the connection closed"
    discard cClose(fd)

  section "no 100 Continue where it is not wanted"
  block:
    let fd = dial(gPort)
    discard writeAll(fd, expectHead("", 5) & "hello")
    let got = collect(fd, "len=5", 2000, closed)
    check startsWith(got, "HTTP/1.1 200"), "a body sent with the header section is just answered"
    discard cClose(fd)
  block:
    let fd = dial(gPort)
    discard writeAll(fd, expectHead("", 5, "1.0"))
    var got = collect(fd, "\r\n\r\n", 300, closed)
    check got.len == 0, "an HTTP/1.0 request is not sent one"
    discard writeAll(fd, "hello")
    got = collect(fd, "len=5", 2000, closed)
    check endsWith(got, "len=5"), "and is served when its body comes"
    discard cClose(fd)
  block:
    let fd = dial(gPort)
    discard writeAll(fd, "GET /len HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\n\r\n")
    let got = collect(fd, "len=0", 2000, closed)
    check startsWith(got, "HTTP/1.1 200"), "a request with no body is just answered"
    discard cClose(fd)

  section "an expectation the server does not know"
  block:
    let fd = dial(gPort)
    discard writeAll(fd, "POST /len HTTP/1.1\r\nHost: localhost\r\nExpect: something-else\r\nContent-Length: 5\r\n\r\n")
    let got = collect(fd, "never", 1500, closed)
    check startsWith(got, "HTTP/1.1 417"), "is answered 417 (" & substr(got, 0, 11) & ")"
    check find(got, "Connection: close") > 0 and closed, "and the connection closed, its body unread"
    discard cClose(fd)
  block:
    let fd = dial(gPort)
    discard writeAll(fd, expectHead("Expect: something-else\r\n", 5))
    let got = collect(fd, "never", 1500, closed)
    check startsWith(got, "HTTP/1.1 417"), "in a second Expect field: 417 (" & substr(got, 0, 11) & ")"
    check find(got, "100 Continue") < 0, "with no 100 Continue"
    discard cClose(fd)
  block:
    let fd = dial(gPort)
    discard writeAll(fd, "POST /len HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue, something-else\r\nContent-Length: 5\r\n\r\n")
    let got = collect(fd, "never", 1500, closed)
    check startsWith(got, "HTTP/1.1 417"), "beside 100-continue in one field: 417 (" & substr(got, 0, 11) & ")"
    discard cClose(fd)
  finish()

proc gate(req: Request): Opt[Response] {.nimcall.} =
  if header(req, "X-Deny").len > 0: result = some(newResponse(401, "no"))
  else: result = none[Response]()

proc bodyLen(req: Request): Response {.nimcall, raises.} =
  newResponse(200, "len=" & $req.body.len)

discard cAlarm(40)
if gPort == 0'u16:
  writeLine(stderr, "test_expect_continue: no free loopback port")
  quit(1)
var cfg = defaultServerConfig()
cfg.maxBodySize = 1000
cfg.lingerIdleMs = 100
addBeforeMiddleware(gate)
get("/len", bodyLen)
post("/len", bodyLen)
setBootTask(run)
serve(gPort, cfg, bindAddr = "127.0.0.1")
