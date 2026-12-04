## The before-middleware runs when the header section has arrived, before
## the request body is read.
##
## A request the middleware refuses is answered at once, whatever body its
## client meant to send: a client that fails the sign-in check cannot make
## the server buffer `maxBodySize` bytes first. When the whole body is
## already here it is discarded and the connection carries on; otherwise
## the answer closes the connection. The middleware sees an empty
## `req.body`; the handler of a request it passes sees the body.
import std/[syncio, strutils, monotimes, times, opt, atomics]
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

var gSeenBody: int     ## most body bytes any before-middleware saw (atomic)

proc refusedEarly(what, head: string; status: string) {.passive.} =
  section what & ": refused before its body arrives"
  let fd = dial(gPort)
  discard writeAll(fd, head)
  var closed = false
  let t0 = getMonoTime()
  var got = collect(fd, "\r\n\r\n", 1500, closed)
  check startsWith(got, "HTTP/1.1 " & status), "answered " & status & " with no body sent (" & substr(got, 0, 11) & ")"
  check msSince(t0) < 1000, "at once (" & $msSince(t0) & " ms)"
  check find(got, "\r\nConnection: close\r\n") >= 0, "with Connection: close"
  check find(got, "\r\nX-After: 1\r\n") >= 0, "through the after-middleware"
  discard writeAll(fd, "some of the body")
  got = collect(fd, "never", 3000, closed)
  check closed, "and the connection is closed"
  discard cClose(fd)

proc run() {.passive.} =
  refusedEarly("synchronous middleware",
    "POST /len HTTP/1.1\r\nHost: localhost\r\nX-Deny: sync\r\nContent-Length: 100000\r\n\r\n", "401")
  refusedEarly("passive middleware",
    "POST /len HTTP/1.1\r\nHost: localhost\r\nX-Deny: passive\r\nContent-Length: 100000\r\n\r\n", "403")
  refusedEarly("a chunked body",
    "POST /len HTTP/1.1\r\nHost: localhost\r\nX-Deny: sync\r\nTransfer-Encoding: chunked\r\n\r\n", "401")
  refusedEarly("a stream endpoint",
    "POST /stream HTTP/1.1\r\nHost: localhost\r\nX-Deny: sync\r\nContent-Length: 100000\r\n\r\n", "401")

  section "refused with its body already here: the connection carries on"
  block:
    let fd = dial(gPort)
    discard writeAll(fd, "POST /len HTTP/1.1\r\nHost: localhost\r\nX-Deny: sync\r\nContent-Length: 5\r\n\r\nhello" &
                         "POST /len HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nX-Deny: passive\r\n\r\n" &
                         "3\r\nabc\r\n0\r\n\r\n" &
                         "GET /len HTTP/1.1\r\nHost: localhost\r\n\r\n")
    var closed = false
    let got = collect(fd, "len=0 who=passive", 2000, closed)
    check startsWith(got, "HTTP/1.1 401"), "the first is refused (" & substr(got, 0, 11) & ")"
    check find(got, "HTTP/1.1 403") > 0, "the second, chunked, too"
    check find(got, "Connection: close") < 0, "neither closes the connection"
    check endsWith(got, "len=0 who=passive") and not closed, "and the request after them is served"
    discard cClose(fd)

  section "passed: the handler sees the body, the middleware did not"
  block:
    let fd = dial(gPort)
    discard writeAll(fd, "POST /len HTTP/1.1\r\nHost: localhost\r\nContent-Length: 11\r\n\r\nhello ")
    sleepMs(100)
    discard writeAll(fd, "world")
    var closed = false
    var got = collect(fd, "who=passive", 2000, closed)
    check startsWith(got, "HTTP/1.1 200") and endsWith(got, "len=11 who=passive"),
          "a body sent in two parts reaches the handler, with what the middleware attached"
    discard writeAll(fd, "POST /len HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nwxyz\r\n0\r\n\r\n")
    got = collect(fd, "who=passive", 2000, closed)
    check endsWith(got, "len=4 who=passive"), "a chunked body too"
    discard cClose(fd)
  check atomicLoad(gSeenBody) == 0, "no middleware saw a body (" & $atomicLoad(gSeenBody) & " bytes)"
  finish()

proc noteBody(req: Request) =
  if req.body.len > atomicLoad(gSeenBody): atomicStore(gSeenBody, req.body.len)

proc syncGate(req: Request): Opt[Response] {.nimcall.} =
  noteBody(req)
  if header(req, "X-Deny") == "sync": result = some(newResponse(401, "no"))
  else: result = none[Response]()

proc passiveGate(req: var Request): Opt[Response] {.passive.} =
  noteBody(req)
  sleepMs(1)
  setAttr(req, "who", "passive")
  if header(req, "X-Deny") == "passive": result = some(newResponse(403, "no"))
  else: result = none[Response]()

proc mark(req: Request; resp: Response): Response {.nimcall.} =
  result = resp
  result.headers.add Header(name: "X-After", value: "1")

proc bodyLen(req: Request): Response {.nimcall, raises.} =
  newResponse(200, "len=" & $req.body.len & " who=" & attr(req, "who"))

proc isStream(req: Request): bool {.nimcall.} = path(req) == "/stream"

proc onStream(req: Request; s: Stream) {.passive.} =
  discard

discard cAlarm(40)
if gPort == 0'u16:
  writeLine(stderr, "test_gate_before_body: no free loopback port")
  quit(1)
var cfg = defaultServerConfig()
cfg.lingerIdleMs = 200
addBeforeMiddleware(syncGate)
addAsyncBeforeMiddleware(passiveGate)
addAfterMiddleware(mark)
get("/len", bodyLen)
post("/len", bodyLen)
setStreamHandler(isStream, onStream)
setBootTask(run)
serve(gPort, cfg, bindAddr = "127.0.0.1")
