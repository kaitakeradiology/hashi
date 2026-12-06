## HTTP/1.1 over TLS on the real server (`setTls`, built with `-d:hashiTls`).
##
## The server runs on the main thread with port 0. The boot task is the
## client: a `hashi/tls` client session over a socket, which verifies the
## server's certificate. `tests/run` builds this only when `AWSLC` names an
## aws-lc install, and generates the certificates in `nimcache/tls/`.

import std/[syncio, strutils, atomics, rawthreads, monotimes]
import hashi
import hashi/buffer
import hashi/tls
import hashi/http/connreg
from std/posix/posix import close, SockLen, errno
import testkit

proc cSocket(domain, typ, protocol: cint): cint {.importc: "socket", header: "<sys/socket.h>".}
proc cConnect(fd: cint; sa: pointer; len: SockLen): cint {.importc: "connect", header: "<sys/socket.h>".}
proc cInetPton(af: cint; src: cstring; dst: pointer): cint {.
  importc: "inet_pton", header: "<arpa/inet.h>".}
proc cAlarm(seconds: cuint): cuint {.importc: "alarm", header: "<unistd.h>".}
proc cUsleep(us: cuint): cint {.importc: "usleep", header: "<unistd.h>".}
proc cFcntl(fd: cint; cmd: cint; arg: cint): cint {.importc: "fcntl", header: "<fcntl.h>".}

const
  AfInet = 2.cint
  SockStream = 1.cint
  FGetfl = 3.cint
  FSetfl = 4.cint
  ONonblock = 0o4000.cint
  Cert = "nimcache/tls/cert.pem"
  Key = "nimcache/tls/key.pem"
  BigLen = 4_000_000
  StreamEchoes = 200
  StreamFrames = 100
  StreamChunk = 32 * 1024

var gPort: int        # onBound's port (atomic)
var gClientDone: bool # the client task finished (atomic)
var gTrust: int       # the client's TlsContext, as an address (atomic)
var gHubReady: bool   # the hub stream handler has parked (atomic)
var gHubLeft: bool    # and returned (atomic)
var gHub: nil Stream  # its stream; written before gHubReady is set
template ld(v: untyped): untyped = atomicLoad(v, moAcquire)
template st(v, x: untyped) = atomicStore(v, x, moRelease)

proc setHub(s: Stream) =
  {.cast(assumeSync).}:   # published by the gHubReady store that follows
    gHub = s

proc hub(): nil Stream =
  {.cast(assumeSync).}:   # read only after gHubReady was seen set
    result = gHub

proc isSet(left: bool): bool =
  result = if left: ld(gHubLeft) else: ld(gHubReady)

proc onBound(port: uint16) {.nimcall, gcsafe.} =
  st(gPort, int(port))

proc connectTo(port: uint16): cint =
  ## A non-blocking client socket connected to 127.0.0.1:`port`, or -1.
  var sa = default(array[16, uint8])
  var t = "127.0.0.1"
  if cInetPton(AfInet, toCString(t), addr sa[4]) != 1: return -1
  var f = uint16(AfInet)
  copyMem(addr sa[0], addr f, 2)
  sa[2] = uint8(port shr 8)
  sa[3] = uint8(port and 0xff'u16)
  let fd = cSocket(AfInet, SockStream, 0.cint)
  if fd < 0: return -1
  if cConnect(fd, addr sa, SockLen(16)) != 0:
    discard close(fd)
    return -1
  discard cFcntl(fd, FSetfl, cFcntl(fd, FGetfl, 0.cint) or ONonblock)
  result = fd

# ── the client ──────────────────────────────────────────────────────────

type
  Client = ref object
    fd: cint
    tls: TlsSession
    acc: string       ## plaintext received
    ended: bool       ## the server's close_notify was read
    cut: bool         ## the socket ended or failed
    frOp: int         ## the last WebSocket frame read: its opcode, -1 for none
    frData: string    ## and its payload

proc newClient(fd: cint): Client =
  result = Client(fd: fd, acc: "", ended: false, cut: false, frOp: -1, frData: "",
                  tls: newClientSession(cast[ptr TlsContext](ld(gTrust))[], "localhost"))

proc cOut(c: Client): string =
  result = ""
  takeOutput(c.tls, result)

proc cFeed(c: Client; p: pointer; n: int) =
  discard feed(c.tls, p, n)

proc cStep(c: Client): TlsStep = handshake(c.tls)

proc cDrain(c: Client) =
  ## Move every plaintext byte the session can produce into `c.acc`.
  var buf = default(array[4096, byte])
  var n = read(c.tls, addr buf[0], buf.len)
  while n > 0:
    appendBytes(c.acc, addr buf[0], n)
    n = read(c.tls, addr buf[0], buf.len)
  if n == 0: c.ended = true
  elif n == -1: c.cut = true

proc cSend(c: Client; s: string): bool =
  result = write(c.tls, readRawData(s, 0), s.len) == s.len

proc cClose(c: Client) =
  free(c.tls)
  discard close(c.fd)

proc pull(c: Client): bool {.passive.} =
  ## One socket read, fed to the session. False when the socket ended.
  var buf = default(array[4096, char])
  let n = waitRead(c.fd, addr buf[0], buf.len)
  if n <= 0:
    c.cut = true
    result = false
  else:
    cFeed(c, addr buf[0], n)
    result = true

proc push(c: Client): bool {.passive.} =
  let o = cOut(c)
  result = o.len == 0 or writeAll(c.fd, o)

proc shakeHands(c: Client): bool {.passive.} =
  var s = cStep(c)
  var going = true
  while s == tsWantInput and going:
    if push(c) and pull(c): s = cStep(c)
    else: going = false
  discard push(c)
  result = going and s == tsDone

proc responseLen(acc: string): int =
  ## The length of the first response in `acc` by its Content-Length, or -1
  ## while its header section is incomplete.
  let h = find(acc, "\r\n\r\n")
  if h < 0: return -1
  result = h + 4
  let k = find(acc, "Content-Length: ")
  if k >= 0 and k < h:
    var i = k + 16
    var v = 0
    while i < acc.len and acc[i] >= '0' and acc[i] <= '9':
      v = v * 10 + (ord(acc[i]) - ord('0'))
      inc i
    result = result + v

proc roundTrip(c: Client; req: string): string {.passive.} =
  ## Send `req` and read one response; what arrived, complete or not.
  c.acc.setLen(0)
  if cSend(c, req) and push(c):
    var going = true
    while going:
      cDrain(c)
      let need = responseLen(c.acc)
      if need >= 0 and c.acc.len >= need: going = false
      elif c.ended or c.cut: going = false
      elif not pull(c): going = false
  result = c.acc

proc untilEnd(c: Client) {.passive.} =
  ## Read until the server ends the session or the socket.
  var going = true
  while going:
    cDrain(c)
    if c.ended or c.cut: going = false
    elif not pull(c): going = false

proc upgradeRequest(path: string): string =
  "GET " & path & " HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n" &
  "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n" &
  "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"

proc wsFrame(op: int; payload: string): string =
  ## One final client frame, masked.
  result = newStringOfCap(payload.len + 14)
  result.add char(0x80 or op)
  if payload.len < 126:
    result.add char(0x80 or payload.len)
  elif payload.len < 65536:
    result.add char(0x80 or 126)
    result.add char(payload.len shr 8)
    result.add char(payload.len and 0xff)
  else:
    result.add char(0x80 or 127)
    for i in 0 ..< 8: result.add char((payload.len shr (8 * (7 - i))) and 0xff)
  const key = [0x11, 0x22, 0x33, 0x44]
  for i in 0 ..< 4: result.add char(key[i])
  for i in 0 ..< payload.len:
    result.add char(ord(payload[i]) xor key[i and 3])

proc takeFrame(c: Client): bool =
  ## Move the first complete server frame in `c.acc` to `c.frOp`/`c.frData`.
  if c.acc.len < 2: return false
  var n = ord(c.acc[1]) and 0x7f
  var h = 2
  if n == 126:
    if c.acc.len < 4: return false
    n = (ord(c.acc[2]) shl 8) or ord(c.acc[3])
    h = 4
  elif n == 127:
    if c.acc.len < 10: return false
    n = 0
    for i in 2 ..< 10: n = (n shl 8) or ord(c.acc[i])
    h = 10
  if c.acc.len < h + n: return false
  c.frOp = ord(c.acc[0]) and 0x0f
  c.frData = substr(c.acc, h, h + n - 1)
  dropPrefix(c.acc, h + n)
  result = true

proc nextFrame(c: Client) {.passive.} =
  ## Read one server frame; `c.frOp` is -1 when the connection ended first.
  c.frOp = -1
  c.frData = ""
  var going = true
  while going:
    cDrain(c)
    if takeFrame(c): going = false
    elif c.ended or c.cut: going = false
    elif not pull(c): going = false

proc connected(port: uint16): Client {.passive.} =
  result = newClient(connectTo(port))
  if not shakeHands(result): result.cut = true

# ── the routes ──────────────────────────────────────────────────────────

proc pattern(n: int): string =
  result = newStringOfCap(n)
  for i in 0 ..< n: result.add char(ord('a') + (i * 7 + i div 26) mod 26)

proc ok(req: Request): Response {.nimcall, raises.} =
  newResponse(200, "ok")

proc echo(req: Request): Response {.nimcall, raises.} =
  newResponse(200, req.body)

proc big(req: Request): Response {.nimcall, raises.} =
  newResponse(200, pattern(BigLen))

proc even(req: Request): Response {.nimcall, raises.} =
  newResponse(200, pattern(2 * 256 * 1024))

proc odd(req: Request): Response {.nimcall, raises.} =
  newResponse(200, pattern(256 * 1024 + 1))

proc streamOut(ws: WsConn; q: OutQueue) {.passive.} =
  ## A saturating producer of binary frames, as in examples/ws_queued.nim.
  var chunk = newSeq[byte](StreamChunk)
  while ws.open:
    case wsEnqueue(q, lnStream, chunk, true, 1)
    of eqClosed: ws.open = false
    of eqFull: wsAwaitSpace(q, lnStream)
    of eqOk: discard

proc queued(ws: WsConn) {.passive.} =
  ## Echo text on the control lane while `streamOut` fills the stream lane.
  let q = newOutQueue()
  useOutQueue(ws, q)
  spawnTask wsWriterLoop(ws, q)
  spawnTask streamOut(ws, q)
  while ws.open:
    let m = wsRecv(ws)
    if m.kind == wmText:
      var queued = false
      while not queued:
        case wsEnqueue(q, lnControl, m.data, false)
        of eqFull: wsAwaitSpace(q, lnControl)
        else: queued = true
    elif m.kind == wmClose:
      ws.open = false
  submitAll(closeQueue(q))
  wsAwaitWriterDone(q)

proc echoing(ws: WsConn) {.passive.} =
  var running = true
  while running:
    let m = wsRecv(ws)
    if m.kind == wmClose: running = false
    elif not wsSend(ws, m.data, m.kind == wmBinary): running = false

proc onWs(ws: WsConn) {.passive.} =
  if ws.path == "/stream": queued(ws)
  else: echoing(ws)

const StreamHead = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"

proc isStream(req: Request): bool {.nimcall.} =
  startsWith(path(req), "/s/")

proc onStream(req: Request; s: Stream) {.passive.} =
  if path(req) == "/s/events":
    var ok = streamWrite(s, StreamHead)
    var i = 0
    while ok and i < 3:
      ok = streamWrite(s, "data: event " & $i & "\n\n")
      i = i + 1
  else:
    discard streamWrite(s, StreamHead)
    setHub(s)
    st(gHubReady, true)
    streamWaitClosed(s)
    st(gHubLeft, true)

proc waitFor(left: bool): bool {.passive.} =
  var n = 0
  while not isSet(left) and n < 2000:
    sleepMs(1)
    n = n + 1
  result = isSet(left)

proc readLen(c: Client; n: int) {.passive.} =
  ## Read until `c.acc` holds `n` plaintext bytes or the connection ends.
  var going = true
  while going:
    cDrain(c)
    if c.acc.len >= n or c.ended or c.cut: going = false
    elif not pull(c): going = false

# ── the scenarios ───────────────────────────────────────────────────────

proc clientTask() {.passive.} =
  let port = uint16(ld(gPort))

  section "a request over TLS"
  block:
    let c = connected(port)
    check not c.cut, "the handshake completes and the certificate verifies"
    check version(c.tls) == "TLSv1.3", "at TLS 1.3"
    let r = roundTrip(c, "GET /ok HTTP/1.1\r\nHost: localhost\r\n\r\n")
    check startsWith(r, "HTTP/1.1 200") and endsWith(r, "\r\n\r\nok"), "GET is served"
    let r2 = roundTrip(c, "GET /ok HTTP/1.1\r\nHost: localhost\r\n\r\n")
    check startsWith(r2, "HTTP/1.1 200") and endsWith(r2, "\r\n\r\nok"),
          "and again on the same connection"
    let r3 = roundTrip(c, "GET /absent HTTP/1.1\r\nHost: localhost\r\n\r\n")
    check startsWith(r3, "HTTP/1.1 404"), "an unmatched path is 404"
    let r4 = roundTrip(c, "GET /ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    check startsWith(r4, "HTTP/1.1 200"), "a request asking to close is served"
    untilEnd(c)
    check c.ended, "and the server then ends the session in order, not by cutting the socket"
    cClose(c)

  section "bodies larger than a record"
  block:
    let c = connected(port)
    let body = pattern(50_000)
    let r = roundTrip(c, "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: " &
                         $body.len & "\r\n\r\n" & body)
    check startsWith(r, "HTTP/1.1 200") and endsWith(r, body) and
          r.len == responseLen(r), "a 50 kB request body comes back whole"
    let b = roundTrip(c, "GET /big HTTP/1.1\r\nHost: localhost\r\n\r\n")
    check b.len == responseLen(b) and b.len > BigLen and endsWith(b, pattern(BigLen)),
          "a 4 MB response arrives whole and in order"
    let r2 = roundTrip(c, "GET /ok HTTP/1.1\r\nHost: localhost\r\n\r\n")
    check endsWith(r2, "\r\n\r\nok"), "and the connection serves the next request"
    let e = roundTrip(c, "GET /even HTTP/1.1\r\nHost: localhost\r\n\r\n")
    check e.len == responseLen(e) and endsWith(e, "\r\n\r\n" & pattern(2 * 256 * 1024)),
          "a 512 KiB response arrives whole"
    let o = roundTrip(c, "GET /odd HTTP/1.1\r\nHost: localhost\r\n\r\n")
    check o.len == responseLen(o) and endsWith(o, "\r\n\r\n" & pattern(256 * 1024 + 1)),
          "and one of a byte over 256 KiB"
    cClose(c)
  block:
    let c = connected(port)
    discard cSend(c, "HEAD /big HTTP/1.1\r\nHost: localhost\r\n\r\n" &
                     "GET /ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    discard push(c)
    untilEnd(c)
    check count(c.acc, "HTTP/1.1 200") == 2 and c.ended and endsWith(c.acc, "\r\n\r\nok") and
          c.acc.len < 2000 and count(c.acc, "Content-Length: " & $BigLen) == 1,
          "HEAD for a long response gets its header section alone, and the next request is answered"
    cClose(c)
  block:
    let c = connected(port)
    discard cSend(c, "GET /ok HTTP/1.1\r\nHost: localhost\r\n\r\n" &
                     "GET /ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    discard push(c)
    untilEnd(c)
    check count(c.acc, "HTTP/1.1 200") == 2 and c.ended,
          "two requests in one record are both answered"
    cClose(c)

  section "rejections stay inside the session"
  block:
    let c = connected(port)
    let r = roundTrip(c, "GET / HTTP/9.9\r\n\r\n")
    check startsWith(r, "HTTP/1.1 400"), "a malformed request gets its 400 encrypted"
    untilEnd(c)
    check c.ended, "followed by an orderly end"
    cClose(c)
  section "WebSocket over TLS"
  block:
    let c = connected(port)
    let r = roundTrip(c, upgradeRequest("/chat"))
    check startsWith(r, "HTTP/1.1 101"), "the upgrade is accepted"
    c.acc.setLen(0)
    discard cSend(c, wsFrame(1, "hello"))
    discard push(c)
    nextFrame(c)
    check c.frOp == 1 and c.frData == "hello", "a text message is echoed"
    let blob = pattern(70_000)
    discard cSend(c, wsFrame(2, blob))
    discard push(c)
    nextFrame(c)
    check c.frOp == 2 and c.frData == blob, "a 70 kB binary message is echoed whole"
    discard cSend(c, wsFrame(9, "p"))
    discard push(c)
    nextFrame(c)
    check c.frOp == 10 and c.frData == "p", "a ping is answered"
    discard cSend(c, wsFrame(8, "\x03\xe8"))
    discard push(c)
    nextFrame(c)
    check c.frOp == 8, "a close is answered with a close"
    untilEnd(c)
    check c.ended, "and the session then ends in order"
    cClose(c)
  block:
    # A reader and a writer task on one connection: binary frames stream
    # out while text frames are echoed. Any record written out of order, or
    # a session used by both at once, fails decryption on this side.
    let c = connected(port)
    let r = roundTrip(c, upgradeRequest("/stream"))
    check startsWith(r, "HTTP/1.1 101"), "the upgrade for the streaming handler is accepted"
    c.acc.setLen(0)
    var echoes = 0
    var binaries = 0
    var wrong = 0
    var sent = 0
    while (echoes < StreamEchoes or binaries < StreamFrames) and not c.cut and not c.ended:
      if sent < StreamEchoes and sent <= echoes + 4:
        discard cSend(c, wsFrame(1, "echo " & $sent))
        discard push(c)
        sent = sent + 1
      nextFrame(c)
      if c.frOp == 1:
        if c.frData != "echo " & $echoes: wrong = wrong + 1
        echoes = echoes + 1
      elif c.frOp == 2:
        if c.frData.len != StreamChunk: wrong = wrong + 1
        binaries = binaries + 1
      else:
        wrong = wrong + 1
    check echoes == StreamEchoes and wrong == 0 and not c.cut,
          $StreamEchoes & " echoes come back in order between the streamed frames"
    check binaries >= StreamFrames and wrong == 0,
          "with at least " & $StreamFrames & " streamed frames intact around them"
    discard cSend(c, wsFrame(8, "\x03\xe8"))
    discard push(c)
    cClose(c)

  section "streams over TLS"
  block:
    let c = connected(port)
    discard cSend(c, "GET /s/events HTTP/1.1\r\nHost: localhost\r\n\r\n")
    discard push(c)
    untilEnd(c)
    check c.acc == StreamHead & "data: event 0\n\ndata: event 1\n\ndata: event 2\n\n",
          "the head and three events arrive in order"
    check c.ended, "and the stream ends with a close notice, not a cut"
    cClose(c)
  block:
    let c = connected(port)
    discard cSend(c, "GET /s/hub HTTP/1.1\r\nHost: localhost\r\n\r\n")
    discard push(c)
    readLen(c, StreamHead.len)
    check c.acc == StreamHead and waitFor(false), "a handler writes its head and parks"
    c.acc.setLen(0)
    let s = hub()
    if s != nil:
      check streamTryWrite(s, "data: one\n\n") and streamTryWrite(s, "data: two\n\n"),
            "two events written from outside the handler are accepted"
      readLen(c, 22)
      check c.acc == "data: one\n\ndata: two\n\n", "and arrive in order"
      c.acc.setLen(0)
      let piece = pattern(StreamChunk)
      var accepted = 0
      while accepted < 2000 and streamTryWrite(s, piece): accepted = accepted + 1
      check accepted > 0 and accepted < 2000,
            "a client that stops reading is buffered to a limit, then refused"
      readLen(c, accepted * StreamChunk)
      var intact = c.acc.len == accepted * StreamChunk and not c.cut
      var i = 0
      while intact and i < accepted:
        if substr(c.acc, i * StreamChunk, i * StreamChunk + 25) != substr(piece, 0, 25): intact = false
        i = i + 1
      check intact, "everything accepted decrypts whole and in order once the client reads"
      streamShut(s)
      untilEnd(c)
      check waitFor(true), "shutting the stream wakes the handler"
    cClose(c)

  section "what is not TLS"
  block:
    let fd = connectTo(port)
    discard writeAll(fd, "GET /ok HTTP/1.1\r\nHost: localhost\r\n\r\n")
    var got = ""
    var buf = default(array[512, char])
    var n = waitRead(fd, addr buf[0], buf.len)
    while n > 0:
      appendBytes(got, addr buf[0], n)
      n = waitRead(fd, addr buf[0], buf.len)
    check find(got, "HTTP/") < 0 and find(got, "ok") < 0,
          "a plain HTTP request gets no HTTP answer"
    check true, "and the connection is closed"
    discard close(fd)
  block:
    let fd = connectTo(port)
    let t0 = getMonoTime()
    var buf = default(array[64, char])
    let n = waitRead(fd, addr buf[0], buf.len)
    let ms = int((getMonoTime() - t0).inMilliseconds)
    check n <= 0, "a client that never starts the handshake is closed"
    check ms >= 200 and ms < 5000, "once the idle timeout passes (" & $ms & " ms)"
    discard close(fd)
  block:
    # A handshake record of 16384 bytes, sent a byte every 100 ms: never
    # silent for the idle timeout, never complete.
    let fd = connectTo(port)
    let t0 = getMonoTime()
    discard writeAll(fd, "\x16\x03\x01\x40\x00")
    var buf = default(array[64, char])
    var closed = false
    while not closed and int((getMonoTime() - t0).inMilliseconds) < 4000:
      let n = readNow(fd, addr buf[0], buf.len)
      if n != ReadLater:
        closed = true
      else:
        discard writeAll(fd, "\x00")
        sleepMs(100)
    let ms = int((getMonoTime() - t0).inMilliseconds)
    check closed, "a handshake sent a byte at a time is closed"
    check ms >= 500 and ms < 2500, "once headTimeoutMs passes (" & $ms & " ms)"
    # The client sees the close before the handler that counts it has run.
    var waited = 0
    while headTimeoutsTotal() < 1'i64 and waited < 1000:
      sleepMs(10)
      waited = waited + 10
    check headTimeoutsTotal() >= 1'i64, "and counted"
    discard close(fd)
  block:
    let c = connected(port)
    let r = roundTrip(c, "GET /ok HTTP/1.1\r\nHost: localhost\r\n\r\n")
    check endsWith(r, "\r\n\r\nok"), "the server still serves after those"
    cClose(c)

  st(gClientDone, true)

proc stopper(arg: pointer) {.nimcall.} =
  var waited = 0
  while not ld(gClientDone) and waited < 25000:
    discard cUsleep(1000)
    waited = waited + 1
  stopServe()

discard cAlarm(40)
var trust = default(TlsContext)
if not clientContext(Cert, trust):
  writeLine(stderr, "test_tls_serve: cannot load " & Cert & " (run through tests/run)")
  quit(1)
st(gTrust, cast[int](addr trust))
get("/ok", ok)
get("/big", big)
get("/even", even)
get("/odd", odd)
post("/echo", echo)
setTls(Cert, Key)
setWsHandler(onWs)
setStreamHandler(isStream, onStream)
setBootTask(clientTask)
var cfg = serverConfig()
cfg.idleTimeoutMs = 300
cfg.headTimeoutMs = 600
cfg.reapIntervalMs = 50
var th: RawThread
try:
  create th, stopper, nil
except:
  writeLine(stderr, "test_tls_serve: cannot start the stopper thread")
  quit(1)
serve(0'u16, cfg, onBound = onBound)
join th

section "after the run"
check ld(gClientDone), "every scenario ran to its end"
finish()
