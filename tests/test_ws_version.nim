## A WebSocket opening handshake for a version the server does not speak
## (RFC 6455 section 4.4).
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


let gWsPort = freePort()

proc ask(req: string; closed: var bool; port = 0'u16): string {.passive.} =
  ## What the server answers to `req`, on the WebSocket-only listener when
  ## `port` names it.
  result = ""
  let fd = dial(if port == 0'u16: gPort else: port)
  discard writeAll(fd, req)
  result = collect(fd, "never", 300, closed)
  discard cClose(fd)

proc handshake(version, extra: string; httpVersion = "1.1"): string =
  "GET /chat HTTP/" & httpVersion & "\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" &
  "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" & version & extra & "\r\n"

proc run() {.passive.} =
  var closed = false
  section "a handshake for another version"
  block:
    var got = ask(handshake("Sec-WebSocket-Version: 99\r\n", ""), closed)
    check startsWith(got, "HTTP/1.1 426"), "version 99 is answered 426 (" & substr(got, 0, 11) & ")"
    check find(got, "Sec-WebSocket-Version: 13\r\n") > 0, "naming the version the server speaks"
    check find(got, "Connection: close") > 0 and closed, "and the connection closed"
    check find(got, "\r\nUpgrade: websocket\r\n") > 0, "with the Upgrade field a 426 must carry"
    check find(got, "\r\nDate: ") > 0, "and a Date"
    got = ask(handshake("", ""), closed)
    check startsWith(got, "HTTP/1.1 426") and find(got, "Sec-WebSocket-Version: 13\r\n") > 0,
      "no version at all likewise (" & substr(got, 0, 11) & ")"
    got = ask(handshake("Sec-WebSocket-Version: 13\r\n", ""), closed)
    check startsWith(got, "HTTP/1.1 101"), "version 13 is still upgraded (" & substr(got, 0, 11) & ")"
  section "requests that are no handshake are routed as before"
  block:
    var got = ask("GET /chat HTTP/1.1\r\nHost: localhost\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n\r\n", closed)
    check startsWith(got, "HTTP/1.1 200"), "an upgrade to another protocol (" & substr(got, 0, 11) & ")"
    got = ask(handshake("Sec-WebSocket-Version: 99\r\n", "", "1.0"), closed)
    check startsWith(got, "HTTP/1.1 200"), "an HTTP/1.0 request (" & substr(got, 0, 11) & ")"
  section "a request that is no handshake, on a WebSocket-only listener"
  block:
    let got = ask("GET /chat HTTP/1.1\r\nHost: localhost\r\n\r\n", closed, gWsPort)
    check startsWith(got, "HTTP/1.1 426"), "is answered 426 (" & substr(got, 0, 11) & ")"
    check find(got, "\r\nUpgrade: websocket\r\n") > 0, "with the Upgrade field"
  finish()

proc wsOnly(ws: WsConn) {.passive.} =
  discard wsRecv(ws)

proc chat(req: Request): Response {.nimcall, raises.} =
  newResponse(200, "plain")

discard cAlarm(40)
if gPort == 0'u16:
  writeLine(stderr, "test_ws_version: no free loopback port")
  quit(1)
var cfg = defaultServerConfig()
cfg.lingerIdleMs = 100
get("/chat", chat)
if gWsPort == 0'u16 or gWsPort == gPort or not addWsListener(gWsPort, wsOnly, "127.0.0.1"):
  writeLine(stderr, "test_ws_version: no WebSocket-only listener")
  quit(1)
setBootTask(run)
serve(gPort, cfg, bindAddr = "127.0.0.1")
