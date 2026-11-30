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

var gPort: int        # onBound's port (atomic)
var gClientDone: bool # the client task finished (atomic)
var gTrust: int       # the client's TlsContext, as an address (atomic)
template ld(v: untyped): untyped = atomicLoad(v, moAcquire)
template st(v, x: untyped) = atomicStore(v, x, moRelease)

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

proc newClient(fd: cint): Client =
  result = Client(fd: fd, acc: "", ended: false, cut: false,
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
  block:
    let c = connected(port)
    let r = roundTrip(c, "GET /chat HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n" &
                         "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n" &
                         "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
    check startsWith(r, "HTTP/1.1 501"), "a WebSocket upgrade over TLS is 501 for now"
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
post("/echo", echo)
setTls(Cert, Key)
setBootTask(clientTask)
var cfg = serverConfig()
cfg.idleTimeoutMs = 300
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
