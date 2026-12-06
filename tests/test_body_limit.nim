## `bodyLimit` sets the largest request body by path.
##
## `maxBodySize` is the limit for a path no pattern matches; a pattern may
## allow more (an upload endpoint) or less. The first registered pattern
## that matches decides, whatever the method, and the query is not part of
## the path. A Content-Length over the limit is answered 413 before any of
## the body is read.
##
## `maxBodySize` 1000; `/upload/special` 100, `/upload/**` 5000, `/tiny` 10.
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

proc filled(n: int): string =
  result = newString(n)
  var i = 0
  while i < n:
    result[i] = 'x'
    i = i + 1

proc post(target: string; n: int; sendBody = true): string {.passive.} =
  ## The status line's code for a POST of `n` body bytes to `target`, and
  ## the response body after a space.
  let fd = dial(gPort)
  discard writeAll(fd, "POST " & target & " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: " &
                       $n & "\r\n\r\n")
  if sendBody: discard writeAll(fd, filled(n))
  var closed = false
  let got = collect(fd, "never", 3000, closed)
  discard cClose(fd)
  let at = find(got, "\r\n\r\n")
  result = substr(got, 9, 11) & " " & (if at >= 0: substr(got, at + 4) else: "")

proc postChunked(target: string; n: int): string {.passive.} =
  let fd = dial(gPort)
  discard writeAll(fd, "POST " & target & " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n" &
                       "Transfer-Encoding: chunked\r\n\r\n" & toHex(n) & "\r\n" & filled(n) & "\r\n0\r\n\r\n")
  var closed = false
  let got = collect(fd, "never", 3000, closed)
  discard cClose(fd)
  result = substr(got, 9, 11)

proc run() {.passive.} =
  section "bodyLimitFor: the first matching pattern, else maxBodySize"
  check bodyLimitFor("/len") == 1000, "an unmatched path has maxBodySize"
  check bodyLimitFor("/upload/a/b") == 5000, "a greedy pattern matches below it"
  check bodyLimitFor("/upload/special") == 100, "the pattern registered first decides"
  check bodyLimitFor("/tiny?x=/upload/a") == 10, "the query is not part of the path"
  check bodyLimitFor("/tiny/more") == 1000, "a pattern matches whole paths"

  section "a path without a pattern keeps maxBodySize"
  check post("/len", 1000) == "200 1000", "a body at the limit is served"
  check startsWith(post("/len", 1001), "413"), "one byte over is answered 413"

  section "a pattern may allow more"
  check post("/upload/a", 5000) == "200 5000", "a body at the pattern's limit is served"
  check post("/upload/a?big=1", 3000) == "200 3000", "with a query too"
  check startsWith(post("/upload/a", 5001), "413"), "one byte over is answered 413"
  check startsWith(post("/upload/a", 400_000, false), "413"), "before any of the body is sent"
  check postChunked("/upload/a", 3000) == "200", "a chunked body within it is served"
  check postChunked("/upload/a", 5001) == "413", "a chunked body over it is answered 413 (" & postChunked("/upload/a", 5001) & ")"
  check postChunked("/len", 3000) != "200", "nor one over maxBodySize elsewhere"

  section "a pattern may allow less"
  check post("/tiny", 10) == "200 10", "a body at the limit is served"
  check startsWith(post("/tiny", 11), "413"), "one byte over is answered 413"
  check startsWith(post("/upload/special", 101), "413"), "the more specific pattern, registered first, decides"
  finish()

proc bodyLen(req: Request): Response {.nimcall, raises.} =
  newResponse(200, $req.body.len)

discard cAlarm(40)
if gPort == 0'u16:
  writeLine(stderr, "test_body_limit: no free loopback port")
  quit(1)
var cfg = defaultServerConfig()
cfg.maxBodySize = 1000
cfg.lingerIdleMs = 100
bodyLimit("/upload/special", 100)
bodyLimit("/upload/**", 5000)
bodyLimit("/tiny", 10)
post("/len", bodyLen)
post("/tiny", bodyLen)
post("/upload/**", bodyLen)
setBootTask(run)
serve(gPort, cfg, bindAddr = "127.0.0.1")
