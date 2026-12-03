## `maxInflightBytes` holds while connections are open, not only at accept.
##
## The budget bounds the bytes all connections hold unparsed. A connection
## that goes on receiving while the total is at the budget, and holds more
## than its share (`InflightShare`, or `maxRequestHead` when that is
## larger), is ended: an HTTP request is answered 503, a WebSocket is closed
## with 1013. The connections already holding bytes go on and complete.
##
## Budget 256 KiB; request bodies and WebSocket messages may be 1 MiB.
import std/[syncio, strutils, opt, monotimes, times, atomics, cmdline]
from std/posix/posix import Sockaddr_in, SockLen, errno
import hashi
import hashi/buffer
import hashi/http/connreg
import hashi/net             # openFileLimit
import hashi/http/request    # ParseStatus
import hashi/ws/frame
import testkit

proc cClose(fd: cint): cint {.importc: "close", header: "<unistd.h>".}
proc cFcntl(fd, cmd: cint; arg: cint): cint {.importc: "fcntl", header: "<fcntl.h>".}
proc cSocket(domain, typ, protocol: cint): cint {.importc: "socket", header: "<sys/socket.h>".}
proc cConnect(fd: cint; sa: pointer; len: SockLen): cint {.importc: "connect", header: "<sys/socket.h>".}
proc cBind(fd: cint; sa: pointer; len: SockLen): cint {.importc: "bind", header: "<sys/socket.h>".}
proc cGetsockname(fd: cint; sa: pointer; len: ptr SockLen): cint {.
  importc: "getsockname", header: "<sys/socket.h>".}
proc cShutdown(fd: cint; how: cint): cint {.importc: "shutdown", header: "<sys/socket.h>".}
proc cHtons(x: uint16): uint16 {.importc: "htons", header: "<arpa/inet.h>".}
proc cNtohs(x: uint16): uint16 {.importc: "ntohs", header: "<arpa/inet.h>".}
proc cHtonl(x: uint32): uint32 {.importc: "htonl", header: "<arpa/inet.h>".}
proc cWrite(fd: cint; buf: pointer; n: csize_t): int {.importc: "write", header: "<unistd.h>".}
const EAGAIN = 11.cint
const EINTR = 4.cint
proc cAlarm(seconds: cuint): cuint {.importc: "alarm", header: "<unistd.h>".}
proc cSystem(cmd: cstring): cint {.importc: "system", header: "<stdlib.h>".}
  ## The watchdog: a scenario that never sees its EOF fails the run instead
  ## of hanging it.
const ShutWr = 1.cint
const AfInet = 2.cint
const SockStream = 1.cint
const IpprotoTcp = 6.cint
const FGetfl = 3.cint
const FSetfl = 4.cint
const ONonblock = 0o4000.cint
const Loopback = 0x7F000001'u32

const ECONNRESET = 104

# ── sockets ─────────────────────────────────────────────────────────────

proc loopbackAddr(port: uint16): Sockaddr_in =
  result = default(Sockaddr_in)
  result.sin_family = uint16(AfInet)
  result.sin_port = cHtons(port)
  result.sin_addr.s_addr = cHtonl(Loopback)

proc freePort(): uint16 =
  ## A loopback port the kernel just handed out, for `serve` to bind.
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
  ## A non-blocking client socket connected to the server on `port`. Loopback connects
  ## complete in the kernel's backlog, so the blocking connect cannot stall.
  result = cSocket(AfInet, SockStream, IpprotoTcp)
  if result >= 0:
    var a = loopbackAddr(port)
    if cConnect(result, addr a, SockLen(sizeof(a))) != 0:
      discard cClose(result)
      result = -1
    else:
      let flags = cFcntl(result, FGetfl, 0.cint)
      discard cFcntl(result, FSetfl, flags or ONonblock)

# ── the client half ─────────────────────────────────────────────────────

type Client = ref object
  fd: cint
  acc: string                ## bytes read and not yet taken
  eof: bool                  ## the server closed its end, or the read failed
  endErr: int                ## the read that set `eof`: 0 for EOF, else -errno
  sendErr: int               ## the first failed `sendAll` write's -errno, else 0
  frame: Frame               ## the frame `nextFrame` last took
  rbuf: array[4096, byte]
  wbuf: array[4096, byte]

proc noFrame(): Frame =
  ## What `readFrame` answers when the server closed first.
  result = Frame(fin: true, opcode: opClose, masked: false, payload: "")

proc newClient(port = 0'u16): Client =
  ## A client on `port`, the main listener's when 0.
  let p = if port == 0'u16: gPort else: port
  result = Client(fd: dial(p), acc: "", eof: false, endErr: 0, sendErr: 0,
                  frame: noFrame())

proc readSome(c: Client): bool {.passive.} =
  ## One read into `c.acc`; false once the server has closed or the read
  ## failed, with the read's result in `c.endErr`.
  let n = waitRead(c.fd, addr c.rbuf[0], c.rbuf.len)
  if n > 0:
    appendBytes(c.acc, addr c.rbuf[0], n)
    result = true
  else:
    c.eof = true
    c.endErr = n
    result = false

proc readToEof(c: Client) {.passive.} =
  ## Read until the server closes the connection.
  while not c.eof:
    discard readSome(c)

proc readHead(c: Client): string {.passive.} =
  ## Read one response head (through its blank line) and take it from
  ## `c.acc`; "" when the server closed first.
  result = ""
  var at = find(c.acc, "\r\n\r\n")
  while at < 0 and not c.eof:
    discard readSome(c)
    at = find(c.acc, "\r\n\r\n")
  if at >= 0:
    result = substr(c.acc, 0, at + 3)
    dropPrefix(c.acc, at + 4)

proc nextFrame(c: Client): bool =
  ## Take one complete server frame off `c.acc` into `c.frame`.
  var g = default(Frame)
  let r = parseFrame(c.acc, 0, g, 1 shl 30)
  result = r[0] == psOk
  if result:
    dropPrefix(c.acc, r[1])
    c.frame = g

proc readFrame(c: Client): Frame {.passive.} =
  ## The next server frame; `noFrame()` when the server closed first.
  var got = nextFrame(c)
  while not got and not c.eof:
    discard readSome(c)
    got = nextFrame(c)
  result = if got: c.frame else: noFrame()

proc send(c: Client; s: string) {.passive.} =
  discard writeAll(c.fd, s)

proc writeOnce(c: Client; s: string; off: int): int =
  ## One write(2) of `s[off ..]`: the bytes taken, 0 when the socket buffer
  ## is full, or -errno.
  let n = min(s.len - off, c.wbuf.len)
  copyOut(addr c.wbuf[0], s, off, n)
  let r = cWrite(c.fd, addr c.wbuf[0], csize_t(n))
  result = if r >= 0: int(r)
           elif errno() == EAGAIN or errno() == EINTR: 0
           else: -int(errno())

proc sendAll(c: Client; s: string) {.passive.} =
  ## Write all of `s` with plain write(2), keeping the first failure's -errno
  ## in `c.sendErr`. The kernel reports a reset once, to whichever call meets
  ## it first, so a write can take the ECONNRESET a later read would
  ## otherwise see. Not through the ring: a write parked there for buffer
  ## space can surface the reset as EPIPE instead.
  var off = 0
  while off < s.len and c.sendErr == 0:
    let r = writeOnce(c, s, off)
    if r < 0: c.sendErr = r
    elif r == 0: sleepMs(1)
    else: off = off + r

proc finishClient(c: Client) {.passive.} =
  ## Half-close our end, read until the server closes its own, then close.
  discard cShutdown(c.fd, ShutWr)
  readToEof(c)
  discard cClose(c.fd)

proc settle(want: int64): int64 {.passive.} =
  ## `inflightBytes()` once it equals `want`, or its value after 2 s of
  ## waiting: the server parses what the client sent on its own task.
  result = inflightBytes()
  var waited = 0
  while result != want and waited < 2000:
    sleepMs(5)
    waited = waited + 5
    result = inflightBytes()

# ── messages ────────────────────────────────────────────────────────────

proc clientFrame(op: Opcode; payload: string; fin = true): string =
  ## A masked client frame. The mask key is zero, so the payload goes out as
  ## is; the server still sees MASK set, as RFC 6455 requires.
  result = ""
  let b0 = (if fin: 0x80 else: 0x00) or ord(op)
  result.add char(b0)
  if payload.len < 126:
    result.add char(0x80 or payload.len)
  else:
    result.add char(0x80 or 126)
    result.add char((payload.len shr 8) and 0xFF)
    result.add char(payload.len and 0xFF)
  var k = 0
  while k < 4:
    result.add char(0)
    k = k + 1
  result.add payload

proc upgradeRequest(path: string; origin = ""): string =
  result = "GET " & path & " HTTP/1.1\r\nHost: localhost\r\n" &
           "Upgrade: websocket\r\nConnection: Upgrade\r\n" &
           "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" &
           "Sec-WebSocket-Version: 13\r\n"
  if origin.len > 0: result.add "Origin: " & origin & "\r\n"
  result.add "\r\n"

proc filled(n: int; c: char): string =
  result = newString(n)
  var i = 0
  while i < n:
    result[i] = c
    i = i + 1

proc sizedHead(lines: string; total: int): string =
  ## A request head of exactly `total` bytes, terminating CRLFCRLF included:
  ## `lines` (a request line and field lines, each ending in CRLF), then an
  ## `X-Fill` field padding it out, then the blank line.
  const Name = "X-Fill: "
  result = lines & Name & filled(total - lines.len - Name.len - 4, 'f') & "\r\n\r\n"

proc getHead(total: int): string =
  ## A `GET /ok` head of exactly `total` bytes.
  result = sizedHead("GET /ok HTTP/1.1\r\nHost: localhost\r\n", total)

proc statusOf(resp: string): int =
  ## The status code of the first response in `resp`, or 0.
  result = 0
  if resp.len >= 12 and startsWith(resp, "HTTP/1.1 "):
    var i = 9
    while i < 12:
      let d = resp[i]
      if d >= '0' and d <= '9': result = result * 10 + (ord(d) - ord('0'))
      i = i + 1

proc closesConn(resp: string): bool =
  ## Whether the first response's header section carries `Connection: close`.
  let e = find(resp, "\r\n\r\n")
  result = e >= 0 and find(substr(resp, 0, e + 1), "\r\nConnection: close\r\n") >= 0

proc countOf(hay, needle: string): int =
  result = 0
  var start: Natural = 0
  while true:
    let at = find(hay, needle, start)
    if at < 0: break
    result = result + 1
    start = at + needle.len

proc closeCodeOf(f: Frame): int =
  result = 0
  if f.opcode == opClose and f.payload.len >= 2:
    result = (uint8(f.payload[0]).int shl 8) or uint8(f.payload[1]).int


const Budget = 256 * 1024
const Part = 60_000         ## one write of a body, one WebSocket fragment

proc postHead(length: int): string =
  "POST /len HTTP/1.1\r\nHost: localhost\r\nContent-Length: " & $length & "\r\n\r\n"

proc waitInflight(atLeast: int64): bool {.passive.} =
  var waited = 0
  while inflightBytes() < atLeast and waited < 2000:
    sleepMs(5)
    waited = waited + 5
  result = inflightBytes() >= atLeast

proc run() {.passive.} =
  section "overBudget: the total at the budget, and more than a share held"
  check inflightBytes() == 0'i64, "idle server"
  addInflight(1000)
  check not overBudget(900, 1001, 100), "under the budget, no connection is over"
  check overBudget(900, 1000, 100), "at the budget, one holding more than its share is"
  check not overBudget(100, 1000, 100), "one within its share is not"
  check not overBudget(900, 0, 100), "and no budget means never"
  subInflight(1000)

  section "http: a body that grows at the budget is answered 503"
  let before = overBudgetTotal()
  let a = newClient()
  send(a, postHead(200_000))
  sendAll(a, filled(150_000, 'a'))
  check waitInflight(150_000'i64), "the first request holds its 150000 bytes"
  let b = newClient()
  send(b, postHead(200_000))
  sendAll(b, filled(150_000, 'b'))
  let bHead = readHead(b)
  check statusOf(bHead) == 503, "the second, which reached the budget, got " & $statusOf(bHead)
  check closesConn(bHead & "\r\n"), "with Connection: close"
  finishClient(b)
  check overBudgetTotal() - before == 1'i64, "one connection ended at the budget"
  sendAll(a, filled(50_000, 'a'))
  let aHead = readHead(a)
  check statusOf(aHead) == 200, "the first completed: " & $statusOf(aHead)
  finishClient(a)
  check a.acc == "200000", "with its whole body (" & a.acc & ")"
  check settle(0'i64) == 0'i64, "nothing left in flight (" & $inflightBytes() & ")"

  section "ws: a message that grows at the budget is closed with 1013"
  let w1 = newClient()
  send(w1, upgradeRequest("/ws"))
  check statusOf(readHead(w1)) == 101, "first socket upgraded"
  sendAll(w1, clientFrame(opText, filled(Part, 'x'), false))
  sendAll(w1, clientFrame(opContinuation, filled(Part, 'x'), false))
  check waitInflight(int64(2 * Part)), "it holds two fragments"
  let w2 = newClient()
  send(w2, upgradeRequest("/ws"))
  check statusOf(readHead(w2)) == 101, "second socket upgraded"
  sendAll(w2, clientFrame(opText, filled(Part, 'y'), false))
  var k = 0
  while k < 3:
    sendAll(w2, clientFrame(opContinuation, filled(Part, 'y'), false))
    k = k + 1
  let closing = readFrame(w2)
  check closeCodeOf(closing) == 1013, "the second got close code " & $closeCodeOf(closing)
  finishClient(w2)
  check overBudgetTotal() - before == 2'i64, "counted"
  sendAll(w1, clientFrame(opContinuation, "end", true))
  let reply = readFrame(w1)
  check reply.payload == $(2 * Part + 3), "the first message arrived whole (" & reply.payload & ")"
  sendAll(w1, clientFrame(opClose, "\x03\xE8"))
  finishClient(w1)
  check settle(0'i64) == 0'i64, "nothing left in flight (" & $inflightBytes() & ")"
  finish()

proc bodyLen(req: Request): Response {.nimcall, raises.} =
  newResponse(200, $req.body.len)

proc onWs(ws: WsConn) {.passive.} =
  var m = wsRecv(ws)
  while m.kind == wmText or m.kind == wmBinary:
    discard wsSend(ws, $m.data.len)
    m = wsRecv(ws)

discard cAlarm(60)
if gPort == 0'u16:
  writeLine(stderr, "test_inflight_budget: no free loopback port")
  quit(1)
var cfg = defaultServerConfig()
cfg.maxInflightBytes = Budget
cfg.maxBodySize = 1 shl 20
cfg.maxWsMessage = 1 shl 20
cfg.lingerIdleMs = 200
post("/len", bodyLen)
setWsHandler(onWs)
setBootTask(run)
serve(gPort, cfg, bindAddr = "127.0.0.1")
