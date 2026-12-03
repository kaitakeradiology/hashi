## At `maxConnections` the server makes room instead of turning clients away.
##
## The limit counts open connections. When it is reached, a new connection
## is admitted by closing the one nearest its idle deadline: the client that
## has been quiet longest. Connections whose handlers are running are never
## closed for this, so only when every connection is busy is a new one
## refused. The deadline table is sized for every fd the process may hold,
## so the limit does not depend on fd numbers.
##
## `maxConnections` 8 with `idleTimeoutMs` 20 s: nothing here is reaped for
## silence.
import std/[syncio, strutils, monotimes, times, opt]
from std/posix/posix import Sockaddr_in, SockLen
import hashi
import hashi/buffer
import hashi/net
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
const Limit = 8        ## `maxConnections`
const SlowMs = 600     ## how long `/slow` keeps its handler running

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

proc answer(fd: cint; limitMs: int; closed: var bool): string {.passive.} =
  ## What the server sends within `limitMs`, up to the end of one response
  ## whose body is "ok"; `closed` when it closed the connection instead.
  result = ""
  closed = false
  let t0 = getMonoTime()
  while not closed and not endsWith(result, "ok") and msSince(t0) < limitMs:
    closed = closedNow(fd, result)
    if not closed: sleepMs(5)

proc waitConns(n: int64; limitMs: int): bool {.passive.} =
  ## Whether the server's count of open connections reaches `n` in time.
  let t0 = getMonoTime()
  while connectionsNow() != n and msSince(t0) < limitMs: sleepMs(5)
  result = connectionsNow() == n

const Get = "GET /ok HTTP/1.1\r\nHost: localhost\r\n\r\n"
const GetSlow = "GET /slow HTTP/1.1\r\nHost: localhost\r\n\r\n"

proc run() {.passive.} =
  section "the deadline table covers every fd the process may hold"
  let nofile = openFileLimit()
  check nofile > 0, "RLIMIT_NOFILE is readable (" & $nofile & ")"
  check fdSlots() >= min(nofile, MaxFdSlots), "it has " & $fdSlots() & " slots"
  check connectionLimit() == int64(Limit), "the limit is maxConnections"

  section "at the limit, the connection quiet longest makes room"
  var fds: seq[cint] = @[]
  var i = 0
  while i < Limit:
    let fd = dial(gPort)
    discard writeAll(fd, Get)
    var closed = false
    let got = answer(fd, 2000, closed)
    check startsWith(got, "HTTP/1.1 200") and not closed, "connection " & $i & " is served and kept"
    fds.add fd
    sleepMs(30)        # so each waits under a later deadline than the one before
    i = i + 1
  check waitConns(int64(Limit), 1000), "the server counts " & $connectionsNow() & " open"
  block:
    let fd = dial(gPort)
    discard writeAll(fd, Get)
    var closed = false
    let got = answer(fd, 2000, closed)
    check startsWith(got, "HTTP/1.1 200"), "one more connection is served"
    check evictedTotal() == 1'i64, "by closing one (" & $evictedTotal() & ")"
    check refusedTotal() == 0'i64, "and refusing none"
    var none = ""
    sleepMs(50)
    check closedNow(fds[0], none), "the first, quiet longest, is the one closed"
    var others = 0
    i = 1
    while i < Limit:
      if not closedNow(fds[i], none): others = others + 1
      i = i + 1
    check others == Limit - 1, "the other " & $(Limit - 1) & " stay open (" & $others & ")"
    discard cClose(fd)
  i = 0
  while i < Limit:
    discard cClose(fds[i])
    i = i + 1
  check waitConns(0'i64, 2000), "all closed (" & $connectionsNow() & " open)"

  section "a connection whose handler is running is not closed for room"
  fds = @[]
  i = 0
  while i < Limit:
    let fd = dial(gPort)
    discard writeAll(fd, GetSlow)
    fds.add fd
    i = i + 1
  check waitConns(int64(Limit), 1000), Limit.`$` & " handlers running"
  sleepMs(50)
  let evictedBefore = evictedTotal()
  block:
    let fd = dial(gPort)
    discard writeAll(fd, Get)
    var closed = false
    let got = answer(fd, 300, closed)
    check closed and got.len == 0, "one more connection is refused"
    check refusedTotal() == 1'i64, "and counted (" & $refusedTotal() & ")"
    check evictedTotal() == evictedBefore, "none was closed for it"
    discard cClose(fd)
  i = 0
  var served = 0
  while i < Limit:
    var closed = false
    let got = answer(fds[i], 3000, closed)
    if startsWith(got, "HTTP/1.1 200"): served = served + 1
    discard cClose(fds[i])
    i = i + 1
  check served == Limit, "every running handler answered (" & $served & ")"
  check waitConns(0'i64, 2000), "all closed (" & $connectionsNow() & " open)"
  block:
    let fd = dial(gPort)
    discard writeAll(fd, Get)
    var closed = false
    let got = answer(fd, 2000, closed)
    check startsWith(got, "HTTP/1.1 200"), "and a new connection is served again"
    discard cClose(fd)
  finish()

proc ok(req: Request): Response {.nimcall, raises.} =
  newResponse(200, "ok")

proc slow(req: Request): Opt[Response] {.passive.} =
  result = none[Response]()
  if path(req) == "/slow":
    sleepMs(SlowMs)
    result = some(newResponse(200, "ok"))

discard cAlarm(40)
if gPort == 0'u16:
  writeLine(stderr, "test_conn_limit: no free loopback port")
  quit(1)
var cfg = defaultServerConfig()
cfg.maxConnections = Limit
cfg.idleTimeoutMs = 20_000
get("/ok", ok)
addAsyncHandler(slow)
setBootTask(run)
serve(gPort, cfg, bindAddr = "127.0.0.1")
