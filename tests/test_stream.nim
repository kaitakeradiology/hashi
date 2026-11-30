## The streaming-response handler (`hashi/http/stream`) on the real server,
## over plain TCP. The boot task is the client. `tests/test_tls_serve.nim`
## runs the same handle over TLS.

import std/[syncio, strutils, atomics, rawthreads, opt]
import hashi
import hashi/buffer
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
  Head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"
  Chunk = 64 * 1024
  BigLen = 4_000_000

var gPort: int          # onBound's port (atomic)
var gClientDone: bool   # the client task finished (atomic)
var gHubReady: bool     # the hub handler has parked (atomic)
var gHubLeft: bool      # the hub handler returned (atomic)
var gHub: nil Stream    # the hub's stream; written before gHubReady is set
template ld(v: untyped): untyped = atomicLoad(v, moAcquire)
template st(v, x: untyped) = atomicStore(v, x, moRelease)

proc setHub(s: Stream) =
  {.cast(assumeSync).}:   # published by the gHubReady store that follows
    gHub = s

proc hub(): nil Stream =
  {.cast(assumeSync).}:   # read only after gHubReady was seen set
    result = gHub

proc onBound(port: uint16) {.nimcall, gcsafe.} =
  st(gPort, int(port))

proc connectTo(port: uint16): cint =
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

proc pattern(n: int): string =
  result = newStringOfCap(n)
  for i in 0 ..< n: result.add char(ord('a') + (i * 7 + i div 26) mod 26)

# ── the client's reads ──────────────────────────────────────────────────

proc readN(fd: cint; n: int): string {.passive.} =
  ## Read until `n` bytes have arrived or the stream ends.
  result = ""
  var buf = default(array[8192, char])
  var going = true
  while going and result.len < n:
    let r = waitRead(fd, addr buf[0], min(buf.len, n - result.len))
    if r <= 0: going = false
    else: appendBytes(result, addr buf[0], r)

proc readToEnd(fd: cint): string {.passive.} =
  result = ""
  var buf = default(array[8192, char])
  var r = waitRead(fd, addr buf[0], buf.len)
  while r > 0:
    appendBytes(result, addr buf[0], r)
    r = waitRead(fd, addr buf[0], buf.len)

proc get(port: uint16; path: string): cint {.passive.} =
  result = connectTo(port)
  discard writeAll(result, "GET " & path & " HTTP/1.1\r\nHost: localhost\r\n\r\n")

proc isSet(left: bool): bool =
  result = if left: ld(gHubLeft) else: ld(gHubReady)

proc waitFor(left: bool): bool {.passive.} =
  ## Up to two seconds for gHubLeft (`left`) or gHubReady to be set.
  var n = 0
  while not isSet(left) and n < 2000:
    sleepMs(1)
    n = n + 1
  result = isSet(left)

# ── the handlers ────────────────────────────────────────────────────────

proc isStream(req: Request): bool {.nimcall.} =
  startsWith(path(req), "/s/")

proc gate(req: Request): Opt[Response] {.nimcall.} =
  result = none[Response]()
  if path(req) == "/s/denied": result = some(newResponse(403))

proc onStream(req: Request; s: Stream) {.passive.} =
  let p = path(req)
  if p == "/s/events":
    var ok = streamWrite(s, Head)
    var i = 0
    while ok and i < 3:
      ok = streamWrite(s, "data: event " & $i & "\n\n")
      i = i + 1
  elif p == "/s/big":
    discard streamWrite(s, Head)
    discard streamWrite(s, pattern(BigLen))
  elif p == "/s/hub":
    discard streamWrite(s, Head)
    setHub(s)
    st(gHubReady, true)
    streamWaitClosed(s)
    st(gHubLeft, true)

# ── the scenarios ───────────────────────────────────────────────────────

proc clientTask() {.passive.} =
  let port = uint16(ld(gPort))

  section "a handler that writes and returns"
  block:
    let fd = get(port, "/s/events")
    let got = readToEnd(fd)
    check got == Head & "data: event 0\n\ndata: event 1\n\ndata: event 2\n\n",
          "the head and three events arrive in order, then the stream ends"
    discard close(fd)
  block:
    let fd = get(port, "/s/big")
    let got = readToEnd(fd)
    check got.len == Head.len + BigLen and endsWith(got, pattern(BigLen)),
          "a 4 MB waiting write arrives whole"
    discard close(fd)
  block:
    let fd = get(port, "/s/denied")
    let got = readToEnd(fd)
    check startsWith(got, "HTTP/1.1 403"), "the before-middleware gates a stream like a route"
    discard close(fd)
  block:
    let fd = get(port, "/absent")
    let got = readN(fd, 12)
    check got == "HTTP/1.1 404", "a request the predicate passes over is routed as usual"
    discard close(fd)

  section "writes from outside the handler"
  block:
    let fd = get(port, "/s/hub")
    check readN(fd, Head.len) == Head, "the handler writes the head and parks"
    check waitFor(false), "then publishes its stream"
    let s = hub()
    if s != nil:
      check streamTryWrite(s, "data: one\n\n") and streamTryWrite(s, "data: two\n\n"),
            "two events are accepted without waiting"
      check readN(fd, 22) == "data: one\n\ndata: two\n\n", "and arrive in order"

      # Fill a client that is not reading until the stream refuses.
      let piece = pattern(Chunk)
      var accepted = 0
      while accepted < 1000 and streamTryWrite(s, piece): accepted = accepted + 1
      check accepted > 0 and accepted < 1000,
            "a client that stops reading is buffered up to a limit (" & $accepted & " x 64 kB), then refused"
      check not streamTryWrite(s, piece), "and stays refused while nothing drains"
      let got = readN(fd, accepted * Chunk)
      var intact = got.len == accepted * Chunk
      var i = 0
      while intact and i < accepted:
        if substr(got, i * Chunk, i * Chunk + 25) != substr(piece, 0, 25): intact = false
        i = i + 1
      check intact, "everything accepted arrives whole once the client reads"
      var again = false
      var tries = 0
      while not again and tries < 2000:
        again = streamTryWrite(s, "data: after\n\n")
        if not again: sleepMs(1)
        tries = tries + 1
      check again and readN(fd, 13) == "data: after\n\n", "and the stream takes writes again"

      streamShut(s)
      check readToEnd(fd).len == 0, "shutting the stream from outside ends it for the client"
      check waitFor(true), "and wakes the parked handler, which returns"
      sleepMs(50)
      check not streamTryWrite(s, "data: late\n\n"), "a write after the handler returned is refused"
    discard close(fd)
  block:
    st(gHubReady, false)
    st(gHubLeft, false)
    let fd = get(port, "/s/hub")
    discard readN(fd, Head.len)
    check waitFor(false), "a second client parks"
    discard close(fd)
    check waitFor(true), "and its handler returns when the client disconnects"

  st(gClientDone, true)

proc stopper(arg: pointer) {.nimcall.} =
  var waited = 0
  while not ld(gClientDone) and waited < 25000:
    discard cUsleep(1000)
    waited = waited + 1
  stopServe()

discard cAlarm(40)
addBeforeMiddleware(gate)
setStreamHandler(isStream, onStream)
setBootTask(clientTask)
var th: RawThread
try:
  create th, stopper, nil
except:
  writeLine(stderr, "test_stream: cannot start the stopper thread")
  quit(1)
serve(0'u16, onBound = onBound)
join th

section "after the run"
check ld(gClientDone), "every scenario ran to its end"
finish()
