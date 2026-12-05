## The request line (RFC 9112 section 3) as the server answers it: the
## asterisk form, and a request line too long to read.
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


proc ask(req: string; closed: var bool): string {.passive.} =
  ## What the server answers to `req` within a second.
  result = ""
  let fd = dial(gPort)
  discard writeAll(fd, req)
  result = collect(fd, "never", 300, closed)
  discard cClose(fd)

proc run() {.passive.} =
  var closed = false
  section "the asterisk form"
  block:
    let fd = dial(gPort)
    discard writeAll(fd, "OPTIONS * HTTP/1.1\r\nHost: localhost\r\n\r\n")
    var got = collect(fd, "\r\n\r\n", 1000, closed)
    check startsWith(got, "HTTP/1.1 200"), "OPTIONS * is answered 200 (" & substr(got, 0, 11) & ")"
    check find(got, "Content-Length: 0\r\n") > 0, "with no content"
    check find(got, "X-After: 1\r\n") > 0, "through the after-middleware"
    check find(got, "routed") < 0, "and by no route, though a pattern would match the asterisk"
    discard writeAll(fd, "GET /hi HTTP/1.1\r\nHost: localhost\r\n\r\n")
    got = collect(fd, "hi", 1000, closed)
    check endsWith(got, "hi"), "and the connection carries on"
    discard cClose(fd)
  block:
    var got = ask("OPTIONS * HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\nabc", closed)
    check startsWith(got, "HTTP/1.1 200"), "no body limit for a path applies to it (" & substr(got, 0, 11) & ")"
    got = ask("OPTIONS * HTTP/1.1\r\nHost: localhost\r\nX-Stream: 1\r\n\r\n", closed)
    check startsWith(got, "HTTP/1.1 200") and find(got, "streamed") < 0,
      "nor does a stream handler see it (" & substr(got, 0, 11) & ")"
  block:
    var got = ask("GET * HTTP/1.1\r\nHost: localhost\r\n\r\n", closed)
    check startsWith(got, "HTTP/1.1 400"), "GET * is answered 400 (" & substr(got, 0, 11) & ")"
    got = ask("OPTIONS *x HTTP/1.1\r\nHost: localhost\r\n\r\n", closed)
    check startsWith(got, "HTTP/1.1 400"), "OPTIONS *x is answered 400 (" & substr(got, 0, 11) & ")"
    got = ask("OPTIONS /hi HTTP/1.1\r\nHost: localhost\r\n\r\n", closed)
    check endsWith(got, "routed"), "OPTIONS on a path is still routed"

  section "a request line too long to read"
  block:
    var got = ask(repeat('A', 3000), closed)
    check startsWith(got, "HTTP/1.1 501"), "a method with no end in sight: 501 (" & substr(got, 0, 11) & ")"
    check find(got, "Connection: close") > 0 and closed, "and the connection closed"
    got = ask("GET /" & repeat('a', 3000), closed)
    check startsWith(got, "HTTP/1.1 414"), "a request-target with no end in sight: 414 (" & substr(got, 0, 11) & ")"
    check find(got, "Connection: close") > 0 and closed, "and the connection closed"
    got = ask("GET /hi HTTP/1.1\r\nHost: localhost\r\nX-Long: " & repeat('a', 3000), closed)
    check startsWith(got, "HTTP/1.1 431"), "a header section too long is still 431 (" & substr(got, 0, 11) & ")"
    got = ask("GET /" & repeat('a', 3000) & " HTTP/1.1\r\nHost: localhost\r\n\r\n", closed)
    check startsWith(got, "HTTP/1.1 414"), "a whole request with a target over the limit: 414 (" & substr(got, 0, 11) & ")"
  finish()

proc hi(req: Request): Response {.nimcall, raises.} =
  newResponse(200, "hi")

proc star(req: Request): Response {.nimcall, raises.} =
  newResponse(200, "routed")

proc mark(req: Request; resp: Response): Response {.nimcall.} =
  result = resp
  result.headers.add Header(name: "X-After", value: "1")

proc wantsStream(req: Request): bool {.nimcall.} =
  header(req, "X-Stream").len > 0

proc streamIt(req: Request; s: Stream) {.passive.} =
  discard

discard cAlarm(40)
if gPort == 0'u16:
  writeLine(stderr, "test_request_line: no free loopback port")
  quit(1)
var cfg = defaultServerConfig()
cfg.maxRequestHead = 2048
cfg.lingerIdleMs = 100
addAfterMiddleware(mark)
get("/hi", hi)
options("/:any", star)
bodyLimit("/:any", 1)
setStreamHandler(wantsStream, streamIt)
setBootTask(run)
serve(gPort, cfg, bindAddr = "127.0.0.1")
