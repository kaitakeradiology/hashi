## A passive before-middleware (`addAsyncBeforeMiddleware`) on the real
## server: it may suspend, it gates a route, a passive handler, a stream and
## a WebSocket upgrade, and while it is suspended its worker serves other
## requests. What it sets with `setAttr` reaches the handler of that request
## and no other. The boot task is the client.

import std/[syncio, strutils, atomics, rawthreads, opt, monotimes, times]
import hashi
import hashi/buffer
from std/posix/posix import close, SockLen
import testkit

proc cSocket(domain, typ, protocol: cint): cint {.importc: "socket", header: "<sys/socket.h>".}
proc cConnect(fd: cint; sa: pointer; len: SockLen): cint {.importc: "connect", header: "<sys/socket.h>".}
proc cAlarm(seconds: cuint): cuint {.importc: "alarm", header: "<unistd.h>".}
proc cUsleep(us: cuint): cint {.importc: "usleep", header: "<unistd.h>".}
proc cFcntl(fd: cint; cmd: cint; arg: cint): cint {.importc: "fcntl", header: "<fcntl.h>".}

const
  AfInet = 2.cint
  SockStream = 1.cint
  FGetfl = 3.cint
  FSetfl = 4.cint
  ONonblock = 0o4000.cint
  PauseMs = 300          # how long the middleware suspends a `slow` request
  PerWorker = 8          # slow requests held at once, per pool worker
  StreamHead = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n"

var gPort: int          # onBound's port (atomic)
var gClientDone: bool   # the client task finished (atomic)
var gAsyncRuns: int     # times the passive middleware ran (atomic)
template ld(v: untyped): untyped = atomicLoad(v, moAcquire)
template st(v, x: untyped) = atomicStore(v, x, moRelease)

proc onBound(port: uint16) {.nimcall, gcsafe.} =
  st(gPort, int(port))

proc connectTo(port: uint16): cint =
  var sa = default(array[16, uint8])
  sa[0] = uint8(AfInet)          # sin_family, little-endian
  sa[2] = uint8(port shr 8)
  sa[3] = uint8(port and 0xff'u16)
  sa[4] = 127'u8
  sa[7] = 1'u8
  let fd = cSocket(AfInet, SockStream, 0.cint)
  if fd < 0: return -1
  if cConnect(fd, addr sa, SockLen(16)) != 0:
    discard close(fd)
    return -1
  discard cFcntl(fd, FSetfl, cFcntl(fd, FGetfl, 0.cint) or ONonblock)
  result = fd

proc nowMs(): int = int(getMonoTime().ticks div 1_000_000)

# ── the server side ─────────────────────────────────────────────────────

proc syncGate(req: Request): Opt[Response] {.nimcall.} =
  result = none[Response]()
  if contains(path(req), "refused"): result = some(newResponse(401, "sync"))

proc asyncGate(req: var Request): Opt[Response] {.passive.} =
  ## Suspends for `PauseMs` on a path containing `slow`, then denies one
  ## containing `deny`. Marks a path containing `mark` with the attribute
  ## `who`, set to the path.
  discard atomicFetchAdd(gAsyncRuns, 1, moAcquireRelease)
  let p = path(req)
  if contains(p, "slow"): sleepMs(PauseMs)
  if contains(p, "mark"): setAttr(req, "who", p)
  result = none[Response]()
  if contains(p, "deny"): result = some(newResponse(403, "async"))

proc secondGate(req: var Request): Opt[Response] {.passive.} =
  result = none[Response]()
  if contains(path(req), "second"): result = some(newResponse(409, "second by " & attr(req, "who")))

proc stamp(req: Request; resp: Response): Response {.nimcall.} =
  result = resp
  result.headers.add Header(name: "X-After", value: "1")
  if hasAttr(req, "who"): result.headers.add Header(name: "X-Who", value: attr(req, "who"))

proc routeHandler(req: Request): Response {.nimcall, raises.} =
  newResponse(200, "route" & attr(req, "who"))

proc claims(req: Request): Opt[Response] {.passive.} =
  result = none[Response]()
  if startsWith(path(req), "/a/"): result = some(newResponse(200, "passive" & attr(req, "who")))

proc isStream(req: Request): bool {.nimcall.} =
  startsWith(path(req), "/s/")

proc onStream(req: Request; s: Stream) {.passive.} =
  discard streamWrite(s, StreamHead & "stream" & attr(req, "who"))

proc onWs(ws: WsConn) {.passive.} =
  if wsSend(ws, "hi"): discard wsClose(ws)

# ── the client ──────────────────────────────────────────────────────────

proc readToEnd(fd: cint): string {.passive.} =
  result = ""
  var buf = default(array[4096, char])
  var r = waitRead(fd, addr buf[0], buf.len)
  while r > 0:
    appendBytes(result, addr buf[0], r)
    r = waitRead(fd, addr buf[0], buf.len)

proc readHead(fd: cint): string {.passive.} =
  ## Read until the blank line that ends a response head.
  result = ""
  var buf = default(array[1024, char])
  var going = true
  while going and find(result, "\r\n\r\n") < 0:
    let r = waitRead(fd, addr buf[0], buf.len)
    if r <= 0: going = false
    else: appendBytes(result, addr buf[0], r)

proc send(port: uint16; path: string; extra = ""): cint {.passive.} =
  result = connectTo(port)
  discard writeAll(result, "GET " & path & " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n" &
                           extra & "\r\n")

proc fetch(port: uint16; path: string): string {.passive.} =
  let fd = send(port, path)
  result = readToEnd(fd)
  discard close(fd)

const Upgrade = "Upgrade: websocket\r\nConnection: Upgrade\r\n" &
                "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"

proc upgrade(port: uint16; path: string): string {.passive.} =
  ## The response head of a WebSocket upgrade request.
  let fd = connectTo(port)
  discard writeAll(fd, "GET " & path & " HTTP/1.1\r\nHost: localhost\r\n" & Upgrade & "\r\n")
  result = readHead(fd)
  discard close(fd)

proc clientTask() {.passive.} =
  let port = uint16(ld(gPort))

  section "a route"
  block:
    let t0 = nowMs()
    let got = fetch(port, "/r/slow")
    let took = nowMs() - t0
    check startsWith(got, "HTTP/1.1 200") and endsWith(got, "route"),
          "a request the middleware passes reaches its route"
    check took >= PauseMs - 20, "after the middleware's suspension (" & $took & " ms)"
  block:
    let got = fetch(port, "/r/slow-deny")
    check startsWith(got, "HTTP/1.1 403") and endsWith(got, "async"),
          "a claim made after suspending is the response"
    check contains(got, "X-After: 1"), "and passes through the after-middleware"
  block:
    let got = fetch(port, "/r/second")
    check startsWith(got, "HTTP/1.1 409"), "a second passive middleware runs when the first passes"

  section "order"
  block:
    let before = ld(gAsyncRuns)
    let t0 = nowMs()
    let got = fetch(port, "/r/slow-refused")
    let took = nowMs() - t0
    check startsWith(got, "HTTP/1.1 401") and endsWith(got, "sync"),
          "the synchronous chain runs first: its claim is the response"
    check ld(gAsyncRuns) == before and took < PauseMs - 50,
          "and the passive chain does not run (" & $took & " ms)"

  section "a passive handler"
  block:
    let got = fetch(port, "/a/slow")
    check startsWith(got, "HTTP/1.1 200") and endsWith(got, "passive"), "is reached when the middleware passes"
    check startsWith(fetch(port, "/a/slow-deny"), "HTTP/1.1 403"), "and gated when it claims"

  section "a stream"
  block:
    let t0 = nowMs()
    let got = fetch(port, "/s/slow")
    let took = nowMs() - t0
    check got == StreamHead & "stream", "is handed over when the middleware passes"
    check took >= PauseMs - 20, "after its suspension (" & $took & " ms)"
    let no = fetch(port, "/s/slow-deny")
    check startsWith(no, "HTTP/1.1 403") and contains(no, "X-After: 1"), "and refused when it claims"

  section "a WebSocket upgrade"
  block:
    let t0 = nowMs()
    let got = upgrade(port, "/ws/slow")
    let took = nowMs() - t0
    check startsWith(got, "HTTP/1.1 101"), "is accepted when the middleware passes"
    check took >= PauseMs - 20, "after its suspension (" & $took & " ms)"
    let no = upgrade(port, "/ws/slow-deny")
    check startsWith(no, "HTTP/1.1 403") and contains(no, "Connection: close"),
          "and refused, with the connection closed, when it claims"

  section "request attributes"
  block:
    let got = fetch(port, "/r/slow-mark")
    check endsWith(got, "route/r/slow-mark"), "an attribute the middleware sets reaches the route handler"
    check contains(got, "X-Who: /r/slow-mark"), "and the after-middleware"
    check endsWith(fetch(port, "/r/mark-second"), "second by /r/mark-second"), "and the next passive middleware"
    check endsWith(fetch(port, "/a/mark"), "passive/a/mark"), "and a passive handler"
    check endsWith(fetch(port, "/s/mark"), "stream/s/mark"), "and a stream handler"
  block:
    # Two requests on one connection: the second sets nothing.
    let fd = connectTo(port)
    discard writeAll(fd, "GET /r/mark HTTP/1.1\r\nHost: localhost\r\n\r\n" &
                         "GET /r/plain HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    let got = readToEnd(fd)
    discard close(fd)
    check contains(got, "route/r/mark") and endsWith(got, "route"),
          "the next request on the connection does not inherit it"
  block:
    # Many requests suspended at once, each marked with its own path.
    const Marked = 64
    var fds: seq[cint] = @[]
    for i in 0 ..< Marked: fds.add send(port, "/r/slow-mark/" & $i)
    var own = 0
    for i in 0 ..< Marked:
      if endsWith(readToEnd(fds[i]), "route/r/slow-mark/" & $i): own = own + 1
      discard close(fds[i])
    check own == Marked, "of " & $Marked & " requests suspended together, each handler sees its own (" & $own & ")"

  section "a suspended middleware does not hold its worker"
  block:
    var workers = 1
    {.cast(assumeSync).}:
      workers = workerCount
    let n = workers * PerWorker
    var fds: seq[cint] = @[]
    let t0 = nowMs()
    for i in 0 ..< n: fds.add send(port, "/r/slow")
    let f0 = nowMs()
    let fast = fetch(port, "/r/quick")
    let fastTook = nowMs() - f0
    var ok = 0
    for i in 0 ..< n:
      if startsWith(readToEnd(fds[i]), "HTTP/1.1 200"): ok = ok + 1
      discard close(fds[i])
    let wall = nowMs() - t0
    check ok == n, "all " & $n & " suspended requests are answered (" & $workers & " workers)"
    check wall < PauseMs * 3,
          "together, in about one suspension (" & $wall & " ms), not " & $PerWorker & " in turn on each worker"
    check startsWith(fast, "HTTP/1.1 200") and fastTook < PauseMs - 50,
          "and a request sent meanwhile is served at once (" & $fastTook & " ms)"

  st(gClientDone, true)

proc stopper(arg: pointer) {.nimcall.} =
  var waited = 0
  while not ld(gClientDone) and waited < 25000:
    discard cUsleep(1000)
    waited = waited + 1
  stopServe()

discard cAlarm(40)
addBeforeMiddleware(syncGate)
addAsyncBeforeMiddleware(asyncGate)
addAsyncBeforeMiddleware(secondGate)
addAfterMiddleware(stamp)
get("/r/**", routeHandler)
addAsyncHandler(claims)
setStreamHandler(isStream, onStream)
setWsHandler(onWs)
setBootTask(clientTask)
var th: RawThread
try:
  create th, stopper, nil
except:
  writeLine(stderr, "test_before_async: cannot start the stopper thread")
  quit(1)
serve(0'u16, onBound = onBound)
join th

section "after the run"
check ld(gClientDone), "every scenario ran to its end"
finish()
