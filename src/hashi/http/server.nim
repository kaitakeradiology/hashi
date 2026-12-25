## HTTP/1.1 server: the connection driver and the public `serve` entry point.
##
## Register routes with `get`/`post`/`addRoute` (or a passive handler with
## `addAsyncHandler`), then call `serve`. Each accepted connection runs a
## keep-alive loop: read until a full request head, read the body
## (Content-Length or chunked), dispatch, write the response, repeat until
## the peer or the `Connection` header ends it. Malformed or ambiguous
## framing is answered with 400; an over-long head with 431; an over-long
## body with 413. A WebSocket upgrade hands the connection to the handler
## registered with `setWsHandler`, and a matching SSE request to the one
## registered with `setSseHandler`; both pass the pre-dispatch middleware
## first.
##
## A rejection the client may still be sending into ends in a lingering
## close rather than an immediate one, so the response is not lost to a
## reset: see `handleConn` and `ServerConfig.lingerMs`.
##
## Handlers resume on the reactor's worker pool, so several run at once on
## different threads. State local to a handler is safe; state shared between
## handlers needs a lock.

import std/[syncio, opt, strutils, monotimes, times]
when defined(posix):
  from std/posix/posix import close, errno, EINTR, EAGAIN, ECONNABORTED
import hashi/net      # on Windows also exports `close` (closesocket)
import hashi/http/config
import hashi/private/cfgview
import hashi/http/connreg
import hashi/http/request
import hashi/http/router
import hashi/http/httplog
import hashi/http/forwarded
import hashi/ws/handshake
from hashi/ws/protocol import assembledLen
import hashi/ws/session
import hashi/ws/session_io
import hashi/sse/session
import hashi/log
import hashi/bootcfg
import hashi/loop
import hashi/buffer
import hashi/http/stream
when defined(hashiTls):
  import hashi/tls
  import hashi/private/tlslink

# ── registries ──────────────────────────────────────────────────────────

var appRouter: Frozen[Router]
  ## The process-global `Router` the connection driver dispatches through.

proc routerView(): ptr Router = view(appRouter)

proc addRoute*(meth, path: string; h: Handler) =
  ## Register `h` for `meth path`. See `hashi/http/router` for matching rules.
  addRoute(edit(appRouter)[], meth, path, h)

proc get*(path: string; h: Handler) =
  ## Register `h` for `GET path`.
  get(edit(appRouter)[], path, h)

proc post*(path: string; h: Handler) =
  ## Register `h` for `POST path`.
  post(edit(appRouter)[], path, h)

proc put*(path: string; h: Handler) =
  ## Register `h` for `PUT path`.
  put(edit(appRouter)[], path, h)

proc delete*(path: string; h: Handler) =
  ## Register `h` for `DELETE path`.
  delete(edit(appRouter)[], path, h)

proc head*(path: string; h: Handler) =
  ## Register `h` for `HEAD path`. Without one, a GET route answers HEAD.
  head(edit(appRouter)[], path, h)

proc options*(path: string; h: Handler) =
  ## Register `h` for `OPTIONS path`.
  options(edit(appRouter)[], path, h)

proc patch*(path: string; h: Handler) =
  ## Register `h` for `PATCH path`.
  patch(edit(appRouter)[], path, h)

proc setErrorHandler*(h: ErrorHandler) =
  ## Register the error handler: when a handler raises an `ErrorCode`, this
  ## maps it to the `Response` sent (default: `errorCodeToHttp`).
  setErrorHandler(edit(appRouter)[], h)

proc setNotFoundHandler*(h: Handler) =
  ## Register the fallback handler, invoked when no route matches. It is tried
  ## last regardless of registration order, unlike a greedy `get("/**", …)`
  ## route, which would shadow every route registered after it.
  setNotFound(edit(appRouter)[], h)

proc addBeforeMiddleware*(m: BeforeMiddleware) =
  ## Append a pre-dispatch middleware. See `hashi/http/router`. The chain
  ## runs for routes, SSE requests and WebSocket upgrades on the main
  ## listener, where a claim refuses the upgrade; it does not run on
  ## `addWsListener` listeners. It runs before the request body is read, so
  ## `req.body` is empty: a claim is answered without the body ever being
  ## buffered, and closes the connection unless the whole body had already
  ## arrived. A middleware that has to wait on I/O belongs in
  ## `addAsyncBeforeMiddleware`.
  addBefore(edit(appRouter)[], m)

proc addAfterMiddleware*(m: AfterMiddleware) =
  ## Append a post-dispatch middleware, e.g. one that adds security headers.
  addAfter(edit(appRouter)[], m)

proc setBeforeMiddleware*(m: seq[BeforeMiddleware]) =
  ## Replace the whole pre-dispatch chain. Its coverage is as for
  ## `addBeforeMiddleware`.
  setBefore(edit(appRouter)[], m)

proc setAfterMiddleware*(m: seq[AfterMiddleware]) =
  ## Replace the whole post-dispatch chain.
  setAfter(edit(appRouter)[], m)

type BodyLimit = object
  segs: seq[string]      ## the path pattern, split
  bytes: int

var gBodyLimits: Frozen[seq[BodyLimit]]

proc bodyLimit*(pattern: string; bytes: int) =
  ## Let a request whose path matches `pattern` carry a body of at most
  ## `bytes` bytes, in place of `ServerConfig.maxBodySize`, which stays
  ## the limit for every path no pattern matches. `pattern` is a route
  ## pattern (`/upload/:id`, `/files/**`) and applies to every method. The
  ## first registered pattern that matches decides, so register the more
  ## specific first. A limit may be above `maxBodySize` or below it: keep
  ## `maxBodySize` small and raise it only where uploads are taken. A
  ## negative `bytes` counts as 0. Call before `serve`.
  edit(gBodyLimits)[].add BodyLimit(segs: splitSegments(pattern), bytes: max(bytes, 0))

proc bodyLimitFor*(target: string): int =
  ## The most body bytes a request for `target` may carry: the first
  ## matching `bodyLimit`, else `ServerConfig.maxBodySize`.
  let limits = view(gBodyLimits)
  var i = 0
  while i < limits[].len:
    if pathMatches(limits[][i].segs, target): return limits[][i].bytes
    inc i
  result = serverConfigView()[].maxBodySize

type AsyncHandler* = proc (req: Request): Opt[Response] {.passive.}
  ## A request handler that may suspend on outbound I/O without blocking the
  ## reactor. Registered handlers run after the pre-dispatch middleware and
  ## before the synchronous routes: returning `some(resp)` claims the request,
  ## `none` falls through to route dispatch.

var gAsync: Frozen[seq[AsyncHandler]]

proc addAsyncHandler*(h: AsyncHandler) =
  ## Append a passive handler to the chain. Handlers are tried in registration
  ## order and the first to return `some` claims the request. Call before
  ## `serve`.
  edit(gAsync)[].add h

proc hasAsyncHandler*(): bool =
  result = view(gAsync)[].len > 0

proc asyncHandlerCount*(): int =
  ## Number of registered passive handlers.
  result = view(gAsync)[].len

type AsyncBeforeMiddleware* = proc (req: var Request): Opt[Response] {.passive.}
  ## A pre-dispatch middleware that may suspend, e.g. on a session lookup
  ## that waits for a database. As for `BeforeMiddleware`, `some(resp)`
  ## claims the request and `none` passes it on. It may attach what it
  ## resolved to the request with `setAttr`, for the middleware and the
  ## handler that follow.

var gAsyncBefore: Frozen[seq[AsyncBeforeMiddleware]]

proc addAsyncBeforeMiddleware*(m: AsyncBeforeMiddleware) =
  ## Append a passive pre-dispatch middleware. The passive chain runs in
  ## registration order after the whole `addBeforeMiddleware` chain has
  ## passed the request, so a synchronous check (an origin or rate limit)
  ## refuses a request before anything waits for it. Its coverage is as for
  ## `addBeforeMiddleware`. Call before `serve`.
  edit(gAsyncBefore)[].add m

proc asyncBeforeMiddlewareCount*(): int =
  ## Number of registered passive pre-dispatch middleware.
  result = view(gAsyncBefore)[].len

proc beforeMiddlewareCount*(): int =
  ## Number of registered synchronous pre-dispatch middleware. With
  ## `asyncBeforeMiddlewareCount` it is the length of the whole pre-dispatch
  ## chain. It says how many there are, not what any of them checks.
  result = routerView()[].before.len

type BootTask* = proc () {.passive.}
  ## A one-shot `.passive` task run on the reactor once the listener is up,
  ## for startup work that needs the reactor (see `setBootTask`).
var gBootTask: Frozen[nil BootTask]

proc setBootTask*(t: BootTask) =
  ## Register a single `.passive` task to run once on the reactor right after the
  ## listener comes up. Replaces any prior task.
  publish(gBootTask, t)

proc hasBootTask*(): bool = snapshot(gBootTask) != nil

proc bootRunner() {.passive.} =
  ## Drives the registered boot task; spawned by `serve` when one is set.
  let t = snapshot(gBootTask)
  if t != nil: t()

const MaxExtraListeners* = 8
  ## Capacity of the secondary WebSocket-only listener table (`addWsListener`).

type Listener = object
  port: uint16
  bindAddr: string
  handler: WsHandler

var gExtra: Frozen[seq[Listener]]

proc addWsListener*(port: uint16; handler: WsHandler; bindAddr = ""): bool =
  ## Register an additional WebSocket-only listener on `port`/`bindAddr`, served
  ## on the same reactor with its own `handler`. The main listener's routes,
  ## WebSocket handler, SSE handler and pre-dispatch middleware are not
  ## reachable on it (a non-WebSocket request gets 426), so a separate port
  ## or interface is its own trust domain. Call before `serve`. Returns false
  ## once `MaxExtraListeners` are registered. `bindAddr` takes the same
  ## literals as `serve`: "" (the default) listens on 127.0.0.1 and ::1 only.
  let table = edit(gExtra)
  if table[].len >= MaxExtraListeners: return false
  table[].add Listener(port: port, bindAddr: bindAddr, handler: handler)
  result = true

# ── TLS ─────────────────────────────────────────────────────────────────

when defined(hashiTls):
  type TlsFiles = object
    cert, key: string

  var gTlsFiles: Frozen[TlsFiles]
  var gTlsCtx: Frozen[TlsContext]

  proc setTls*(certFile, keyFile: string) =
    ## Serve TLS on every listener: `certFile` is the PEM certificate chain,
    ## the server's own certificate first, and `keyFile` its PEM private
    ## key. TLS 1.3 only. Call before `serve`, which exits 1 when either
    ## file does not load or they do not match. Present only in a build with
    ## `-d:hashiTls`, which links aws-lc (see `hashi/tls`).
    ##
    ## WebSocket connections and `setStreamHandler` streams are carried over
    ## TLS too. A `setSseHandler` handler is given the socket itself, which
    ## cannot be: `serve` refuses to start with both it and TLS set.
    publish(gTlsFiles, TlsFiles(cert: certFile, key: keyFile))

  proc loadTls() =
    ## Build the context `setTls` asked for, or exit 1 saying why not.
    let files = view(gTlsFiles)
    if files[].cert.len == 0 and files[].key.len == 0: return
    var ctx = default(TlsContext)
    if not serverContext(files[].cert, files[].key, ctx):
      log(LogLevel.error, "hashi http: cannot load the TLS certificate " & files[].cert &
                          " with key " & files[].key & " — " & tlsError())
      quit(1)
    if hasSseHandler():
      log(LogLevel.error, "hashi http: a setSseHandler handler cannot be served over TLS; use setStreamHandler")
      quit(1)
    publish(gTlsCtx, ctx)
    log(info, "hashi http: TLS on, certificate " & files[].cert)

  proc tlsOn(): bool {.inline.} =
    ## Whether connections are served over TLS.
    usable(view(gTlsCtx)[])

# ── the connection driver ───────────────────────────────────────────────

type
  Conn = ref object
    ## One accepted connection while its driver runs. A `ref` so the passive
    ## steps below mutate the buffers in place.
    fd: cint
    peer: string                ## the socket peer, as text
    acc: string                 ## inbound bytes not yet consumed
    rbuf: array[4096, byte]     ## the read buffer
    req: Request                ## the request being served
    facts: HeadFacts            ## what `req`'s header section says; set with it
    chunk: ChunkProgress        ## chunked body: where its decoding stands
    bodyMax: int                ## most body bytes this request may carry (`bodyLimitFor`)
    bodyWant: int               ## bytes to come that belong on the end of
                                ## `req.body`: the rest of a fixed-length body,
                                ## or of the chunk being read; else 0
    bodyHeld: int               ## bytes of the body counted in flight: those
                                ## read or decoded into it, and gone from `acc`
    bodyParts: seq[string]      ## chunked body: what came before `req.body`,
                                ## in order, until the last chunk joins them
    partsLen: int               ## the bytes in `bodyParts`
    hb: HeadBuf                 ## each response's head, written in place
    linger: bool                ## end with a lingering close (see `handleConn`)
    inHead: bool                ## waiting for a header section (or the TLS handshake)
    readBy: int64               ## when the header section, handshake or body being
                                ## read must be complete, in monotonic ticks; 0 =
                                ## no such deadline (for a header section, until
                                ## its first byte arrives)
    late: bool                  ## the last `timedRead` ended at `readBy`
    when defined(hashiTls):
      link: nil TlsLink         ## the TLS session, when the connection has one

  HeadOutcome = enum
    hoOk        ## `c.req` holds a complete head
    hoClosed    ## the peer went away
    hoTooBig    ## the head, through its CRLFCRLF, exceeds `maxRequestHead` bytes
    hoLongMethod  ## as `hoTooBig`, and those bytes do not reach the end of the method
    hoLongTarget  ## as `hoTooBig`, and those bytes do not reach the end of the request-target
    hoBad       ## malformed
    hoMore      ## incomplete, and nothing more has arrived yet

  BodyOutcome = enum
    boOk        ## `c.req.body` is filled; `need` is the request's total length
    boClosed
    boBad       ## ambiguous framing or a malformed chunked body
    boTooBig    ## the body is longer than the request's limit (`bodyLimitFor`)
    boBusy      ## still arriving with the in-flight total at `maxInflightBytes`
    boSlow      ## still arriving at its deadline (`bodyTimeoutMs`)
    boRefused   ## not read: the pre-dispatch middleware answered the request
    boUnmet     ## not read: an `Expect` other than `100-continue`
    boMore      ## incomplete, and nothing more has arrived yet

when defined(hashiTls):
  proc secure(c: Conn): bool {.inline.} =
    ## Whether `c` is served over TLS.
    c.link != nil

  proc decrypt(c: Conn; n: int): int =
    ## Decrypt the `n` bytes of ciphertext in `c.rbuf` in place.
    let l = c.link
    result = if l != nil: decrypt(l, addr c.rbuf[0], n, c.rbuf.len) else: -1

  proc tlsFillNow(c: Conn): int =
    let l = c.link
    result = if l != nil: recvNow(l, c.fd, addr c.rbuf[0], c.rbuf.len) else: -1

  proc encrypt(c: Conn; data: string; ct: var string): bool =
    ## Encrypt `data` and append the records to `ct`. False when the
    ## session has failed.
    let l = c.link
    result = l != nil and encrypt(l, readRawData(data, 0), data.len, ct)
else:
  template secure(c: Conn): bool = false

const BodyRead = 256 * 1024
  ## Most bytes of a body taken from the socket by one read.

const BodySegment = 256 * 1024
  ## A chunked body longer than this is gathered in pieces of about this size.

proc held(c: Conn): int {.inline.} =
  ## The bytes `c` holds that are counted in flight.
  c.acc.len + c.bodyHeld

proc take(c: Conn; n: int) =
  ## Count in flight the `n` bytes just read into `c.rbuf` and keep them: on
  ## the end of the body being read into `c.req.body` as far as it wants
  ## them, and the rest on `c.acc`.
  addInflight(n)
  let b = min(n, c.bodyWant)
  if b > 0:
    appendBytes(c.req.body, addr c.rbuf[0], b)
    c.bodyWant = c.bodyWant - b
    c.bodyHeld = c.bodyHeld + b
  if n > b: appendBytes(c.acc, addr c.rbuf[b], n - b)

const NoRoom = -3
  ## `fillNow`'s answer when there is no memory to read a body into.

proc bodyFillNow(c: Conn): int =
  ## `fillNow` for a body being read into `c.req.body` on a connection
  ## without TLS: the socket's bytes go straight onto its end, and never
  ## more of them than the body wants.
  let n = min(c.bodyWant, BodyRead)
  let old = c.req.body.len
  let p = beginStore(c.req.body, old + n, old)
  if p == nil: return NoRoom
  result = readNow(c.fd, p, n)
  endStore(c.req.body)
  c.req.body.setLen(old + max(result, 0))
  if result > 0:
    addInflight(result)
    c.bodyWant = c.bodyWant - result
    c.bodyHeld = c.bodyHeld + result

proc bodyNext(c: Conn; first: string; more: int): bool =
  ## Set `c.req.body` aside in `c.bodyParts` and begin the next piece of the
  ## chunked body with `first`, with room for `more` bytes after it. False
  ## when the memory is not to be had.
  var next = newStringOfCap(max(first.len + more, BodySegment))
  if isOom(next): return false
  if first.len > 0: appendBytes(next, readRawData(first, 0), first.len)
  let have = c.req.body.len
  swap(next, c.req.body)
  if have > 0:
    c.bodyParts.add next
    c.partsLen = c.partsLen + have
  result = true

proc bodyRoom(c: Conn; n: int): bool =
  ## Make room on the end of the chunked body being read for `n` more bytes;
  ## false when the memory is not to be had. Up to `BodySegment` bytes the
  ## body is one string, and so is a short one followed by one long chunk.
  ## Past that `c.req.body` is set aside in `c.bodyParts` when it is full
  ## and a new one begun, so no byte already received is copied to make room.
  let have = c.req.body.len
  if have + n <= capacity(c.req.body): return true
  if c.bodyParts.len == 0 and
      (have + n <= BodySegment or (have <= BodySegment and n >= BodySegment)):
    # Still short, or short with one long chunk to come: one string.
    var roomy = newStringOfCap(max(have + n, min(2 * have, BodySegment)))
    if isOom(roomy): return false
    if have > 0: appendBytes(roomy, readRawData(c.req.body, 0), have)
    c.req.body = roomy
    result = true
  else:
    result = bodyNext(c, "", n)

proc bodyJoin(c: Conn): bool =
  ## Make `c.req.body` the whole chunked body: `c.bodyParts` and then what
  ## it holds. False when the memory is not to be had.
  if c.bodyParts.len == 0: return true
  var whole = newStringOfCap(c.partsLen + c.req.body.len)
  if isOom(whole): return false
  for i in 0 ..< c.bodyParts.len:
    appendBytes(whole, readRawData(c.bodyParts[i], 0), c.bodyParts[i].len)
  if c.req.body.len > 0:
    appendBytes(whole, readRawData(c.req.body, 0), c.req.body.len)
  c.req.body = whole
  c.bodyParts = @[]
  c.partsLen = 0
  result = true

proc fillNow(c: Conn): int =
  ## Keep what has already arrived (`take`): `readNow`'s answer.
  when defined(hashiTls):
    if secure(c):
      result = tlsFillNow(c)
      if result > 0: take(c, result)
      return
  if c.bodyWant > 0: return bodyFillNow(c)
  result = readNow(c.fd, addr c.rbuf[0], c.rbuf.len)
  if result > 0: take(c, result)

proc timedRead(c: Conn): int {.passive.} =
  ## Wait on the ring for the next read into `c.rbuf`, with the idle deadline
  ## (`ServerConfig.idleTimeoutMs`) armed for the duration of the wait. Any
  ## inbound byte resets the window, so only a silent peer is reaped. Writes
  ## are deliberately untimed: under TCP flow control a slow-but-alive reader
  ## is indistinguishable from a stalled one, and dead-peer detection on the
  ## write side is `TCP_USER_TIMEOUT`'s job (see `setKeepalive`).
  ##
  ## While `c.inHead`, the first bytes to arrive start the header-section
  ## clock (`ServerConfig.headTimeoutMs`) by setting `c.readBy`; `awaitBody`
  ## sets it for a body. While it is set the wait is armed with whichever of
  ## the two deadlines is sooner. Bytes do not reset it: at `c.readBy` the
  ## answer is 0 without waiting, and a wait in progress is ended by the
  ## reaper. `c.late` says the answer was 0 for that reason.
  ##
  ## Bytes are used only if the handler wins `claimDeadline` against the
  ## reaper; otherwise they are dropped and the answer is 0, as for a closed
  ## peer, so a request is never run on a connection being shut. Once claimed the
  ## slot is 0, so the handler and its response write run untimed.
  let w = serverConfigView()[].idleTimeoutMs
  let ht = serverConfigView()[].headTimeoutMs
  var armed = 0'i64
  c.late = false
  if w > 0 or c.readBy != 0'i64:
    let now = getMonoTime().ticks
    if w > 0: armed = now + w.int64 * 1_000_000'i64
    if c.readBy != 0'i64:
      if now >= c.readBy:
        c.late = true
        return 0
      if armed == 0'i64 or c.readBy < armed: armed = c.readBy
    setDeadline(c.fd, armed)
  result = waitRead(c.fd, addr c.rbuf[0], c.rbuf.len)
  if armed != 0'i64:
    if result > 0:
      if not claimDeadline(c.fd, armed): result = 0
    else:
      setDeadline(c.fd, 0'i64)
  if result > 0:
    if c.inHead and ht > 0 and c.readBy == 0'i64:
      c.readBy = getMonoTime().ticks + ht.int64 * 1_000_000'i64
  elif c.readBy != 0'i64 and getMonoTime().ticks >= c.readBy:
    c.late = true

when defined(hashiTls):
  proc tlsWaitFill(c: Conn): int {.passive.} =
    ## `waitFill` over TLS: wait until the reads complete a record, then
    ## keep its plaintext (`take`). 0 when the peer closed, in order or
    ## not, or went silent past the idle deadline.
    result = TlsWantInput
    while result == TlsWantInput:
      let n = timedRead(c)
      result = if n > 0: decrypt(c, n) else: 0
    if result > 0:
      take(c, result)
    else:
      result = 0

proc waitFill(c: Conn): int {.passive.} =
  ## Wait for the next read (`timedRead`) and keep it (`take`): the
  ## plaintext count, or 0 or less when the peer is gone or was reaped.
  when defined(hashiTls):
    if secure(c): return tlsWaitFill(c)
  result = timedRead(c)
  if result > 0: take(c, result)

proc lingersAfter(status: int): bool =
  ## The rejections a client may still be sending into: a body, head, method
  ## or request-target over its cap, a body cut short at `maxInflightBytes`, a request on a
  ## WebSocket-only listener, a refused origin, an expectation not met.
  status == 413 or status == 431 or status == 426 or status == 403 or status == 503 or
    status == 417 or status == 414 or status == 501

proc sendAll(c: Conn; data: string): bool {.passive.} =
  ## Write all of `data` to the client, encrypted on a TLS connection.
  ## False when the peer is gone.
  when defined(hashiTls):
    if secure(c):
      var ct = newStringOfCap(data.len + 64)
      if not encrypt(c, data, ct): return false
      return writeAll(c.fd, ct)
  result = writeAll(c.fd, data)

proc reject(c: Conn; status: int) {.passive.} =
  ## Answer `status` with an empty body and `Connection: close`; the caller
  ## ends the connection. Once the whole response is written, a 413, 431,
  ## 414, 501, 426, 403, 503 or 417 marks the connection to linger; a 400 does not, since the
  ## client's framing is already in doubt. A 426 names the protocol to
  ## upgrade to (`versionMismatchResponse`).
  let resp = if status == 426: versionMismatchResponse() else: newResponse(status)
  if sendAll(c, serialize(resp, closing = true)) and lingersAfter(status):
    c.linger = true

proc sentMore(c: Conn; consumed: int): bool =
  ## Whether the client sent more than the `consumed` bytes of its request:
  ## they are buffered, or waiting on the socket.
  c.acc.len > consumed or hasPendingInput(c.fd)

proc tooBig(acc: string; cap: int): HeadOutcome =
  ## Which part of a header section over `cap` bytes is too long: the method
  ## or the request-target when the first `cap` bytes end inside it, else
  ## the section as a whole.
  var spaces = 0
  for i in 0 ..< min(acc.len, cap):
    if acc[i] == ' ': inc spaces
    elif acc[i] == '\n': return hoTooBig    # the request line fits
    if spaces == 2: return hoTooBig
  result = if spaces == 0: hoLongMethod else: hoLongTarget

proc headNow(c: Conn): HeadOutcome =
  ## Parse a request head into `c.req` from what `c.acc` holds and what has
  ## already arrived; `hoMore` when the head is incomplete and the socket is
  ## empty. `hoTooBig` when the head, through its CRLFCRLF, is longer than
  ## `maxRequestHead`: `c.acc` reaches the cap without one, or a complete
  ## head ends past it.
  clear(c.req)
  let cap = serverConfigView()[].maxRequestHead
  let underscores = serverConfigView()[].underscoreHeaders
  var st = parseRequestHead(c.acc, c.req, c.facts, underscores)
  while st == psIncomplete and c.acc.len < cap:
    let n = fillNow(c)
    if n == ReadLater: return hoMore
    if n <= 0: return hoClosed
    st = parseRequestHead(c.acc, c.req, c.facts, underscores)
  case st
  of psOk:
    if c.req.headBytes > cap:
      result = tooBig(c.acc, cap)
    else:
      c.chunk = default(ChunkProgress)
      if c.bodyParts.len > 0: c.bodyParts = @[]
      c.partsLen = 0
      result = hoOk
  of psError: result = hoBad
  of psIncomplete: result = tooBig(c.acc, cap)

proc awaitHead(c: Conn): HeadOutcome {.passive.} =
  ## `headNow`, waiting on the ring while the head is incomplete: a full head
  ## of at most `maxRequestHead` bytes in `c.req`, or the peer closed, or
  ## `hoTooBig`. `hoClosed` too when the head is still incomplete
  ## `headTimeoutMs` after its first byte.
  result = headNow(c)
  while result == hoMore:
    let ht = serverConfigView()[].headTimeoutMs
    if ht > 0 and c.readBy == 0'i64 and c.acc.len > 0:
      # Part of the head came with the bytes before it, not from a wait.
      c.readBy = getMonoTime().ticks + ht.int64 * 1_000_000'i64
    if waitFill(c) <= 0:
      if c.late: countHeadTimeout()
      return hoClosed
    result = headNow(c)

proc bodyOverBudget(c: Conn): bool =
  ## Whether the body being read must be given up: the in-flight total is at
  ## `maxInflightBytes` and this connection holds more than its share
  ## (`overBudget`).
  let cfg = serverConfigView()
  result = overBudget(held(c), cfg[].maxInflightBytes,
                      max(InflightShare, cfg[].maxRequestHead))

proc bodyHere(c: Conn; need: var int): bool =
  ## Whether the whole body `c.req`'s headers frame is already in `c.acc`,
  ## without reading the socket. `need` becomes how many bytes of `c.acc`
  ## the whole request occupies. For a request that is refused before its
  ## body is read: a body that is here can be dropped and the connection
  ## kept.
  let bi = c.facts.framing
  need = c.req.headBytes
  case bi.kind
  of bkError:
    result = false
  of bkNone:
    result = true
  of bkLength:
    result = bi.length <= c.acc.len - c.req.headBytes
    if result: need = c.req.headBytes + bi.length
  of bkChunked:
    var dropped = ""
    let cr = decodeChunked(c.acc, c.req.headBytes, dropped, c.bodyMax)
    result = cr[0] == psOk
    if result: need = c.req.headBytes + cr[1]

proc bodyNow(c: Conn; need: var int): BodyOutcome =
  ## Decode the body `c.req`'s headers frame into `c.req.body` from what
  ## `c.acc` holds and what has already arrived; `boMore` when it is
  ## incomplete and the socket is empty, `boBusy` when it is incomplete and
  ## `bodyOverBudget`. `need` becomes how many bytes of `c.acc` the request
  ## occupies.
  ##
  ## A fixed-length body that did not come whole with the header section is
  ## read into `c.req.body` itself: what has come of it leaves `c.acc`, and
  ## the rest never passes through it (`c.bodyWant`, `c.bodyHeld`). Room for
  ## the whole of it is reserved once, so it is neither copied as it grows
  ## nor held twice; `boBusy` when that memory is not to be had. A chunked
  ## body is decoded as it arrives and its chunk-data read the same way, so
  ## `c.acc` never holds more of it than the framing between two chunks. Its
  ## length is not known until its last chunk, so a long one is gathered in
  ## pieces (`bodyRoom`) and joined once at the end.
  let bi = c.facts.framing
  need = c.req.headBytes
  case bi.kind
  of bkError:
    result = boBad
  of bkNone:
    result = boOk
  of bkLength:
    if bi.length > c.bodyMax: return boTooBig
    if c.bodyWant == 0 and c.bodyHeld == 0:
      let here = c.acc.len - c.req.headBytes
      if here >= bi.length:
        need = c.req.headBytes + bi.length
        c.req.body = substr(c.acc, c.req.headBytes, need - 1)
        return boOk
      c.req.body = newStringOfCap(bi.length)
      if isOom(c.req.body): return boBusy
      c.bodyWant = bi.length - here
      if here > 0:
        appendBytes(c.req.body, readRawData(c.acc, c.req.headBytes), here)
        c.acc.setLen(c.req.headBytes)
        c.bodyHeld = here
    while c.bodyWant > 0:
      let n = fillNow(c)
      if n == ReadLater: return boMore
      if n == NoRoom: return boBusy
      if n <= 0: return boClosed
      if c.bodyWant > 0 and bodyOverBudget(c): return boBusy
    result = boOk
  of bkChunked:
    # `c.acc` holds the header section and then what is not yet decoded:
    # each pass moves the chunk-data it finds to the body and cuts what it
    # consumed out of `c.acc`, and the rest of a chunk it found the start
    # of is read onto the body itself.
    result = boClosed
    var done = false
    while not done:
      if c.bodyWant == 0:
        c.chunk.left = 0
        # What `c.acc` holds may all be chunk-data. With room for that much
        # it is decoded onto the body; without, into a piece of its own, so
        # that a long body is not copied to take a few bytes more.
        let pending = c.acc.len - c.req.headBytes
        let have = c.req.body.len
        var cr = (psError, 0)
        var moved = 0
        if have + pending <= capacity(c.req.body) or
            (c.bodyParts.len == 0 and have + pending <= BodySegment):
          cr = decodeChunked(c.acc, c.req.headBytes, c.req.body, c.chunk,
                             c.bodyMax - c.partsLen)
          moved = c.req.body.len - have
        else:
          var found = ""
          cr = decodeChunked(c.acc, c.req.headBytes, found, c.chunk,
                             c.bodyMax - c.partsLen - have)
          moved = found.len
          if moved > 0 and not bodyNext(c, found, c.chunk.left):
            return boBusy
        if cr[0] == psOk:
          need = c.req.headBytes + cr[1]
          result = if bodyJoin(c): boOk else: boBusy
          done = true
        elif cr[0] == psError:
          result = if c.chunk.overLimit: boTooBig else: boBad
          done = true
        else:
          cutOut(c.acc, c.req.headBytes, cr[1])
          c.bodyHeld = c.bodyHeld + moved
          subInflight(cr[1] - moved)      # the framing is held no longer
          c.bodyWant = c.chunk.left
          if not bodyRoom(c, c.bodyWant):
            result = boBusy
            done = true
      if not done:
        let n = fillNow(c)
        if n == ReadLater:
          result = boMore
          done = true
        elif n == NoRoom:
          result = boBusy
          done = true
        elif n <= 0:
          done = true
        elif bodyOverBudget(c):
          result = boBusy
          done = true

proc awaitBody(c: Conn; need: var int): BodyOutcome {.passive.} =
  ## `bodyNow`, waiting on the ring while the body is incomplete. `boSlow`
  ## when it is still incomplete `bodyTimeoutMs` after the first wait began,
  ## plus a second for every `bodyMinRate` bytes that have arrived since.
  result = bodyNow(c, need)
  let limit = serverConfigView()[].bodyTimeoutMs
  let rate = serverConfigView()[].bodyMinRate
  let start = getMonoTime().ticks
  let had = held(c)
  while result == boMore:
    if limit > 0:
      var ms = int64(limit)
      if rate > 0: ms = ms + int64(held(c) - had) * 1000'i64 div int64(rate)
      c.readBy = start + ms * 1_000_000'i64
    if waitFill(c) <= 0:
      result = if c.late: boSlow else: boClosed
    else:
      result = bodyNow(c, need)
  c.readBy = 0'i64

proc shouldClose(facts: HeadFacts; version: HttpVersion): bool =
  ## An explicit `Connection` header wins; otherwise HTTP/1.1 keeps alive and
  ## HTTP/1.0 closes (RFC 9112 §9.3). An HTTP/1.0 request with a
  ## Transfer-Encoding always closes: its framing is not to be trusted
  ## (RFC 9112 §6.1).
  if version == Http10 and facts.framing.kind == bkChunked: return true
  case facts.persistence
  of cpClose: result = true
  of cpKeepAlive: result = false
  of cpDefault: result = version == Http10

proc echoHandler(ws: WsConn) {.passive.} =
  ## The WebSocket handler used when none is registered: echoes every data
  ## message. Pings, the close handshake and protocol errors are `wsRecv`'s.
  ## This is what the Autobahn conformance run exercises.
  var running = true
  while running:
    let m = wsRecv(ws)
    if m.kind == wmClose:
      running = false
    elif not wsSend(ws, m.data, m.kind == wmBinary):
      running = false

proc gate(req: var Request): Opt[Response] {.passive.} =
  ## The pre-dispatch middleware: the synchronous chain, then the passive
  ## one. The first claim is returned and ends both.
  result = runBefore(routerView()[], req)
  if result.isSome: return
  let chain = view(gAsyncBefore)
  var i = 0
  while i < chain[].len:
    let a = chain[][i](req)
    if a.isSome: return a
    inc i

proc dispatchAsync(req: var Request): Response {.passive.} =
  ## The passive request pipeline for a request the pre-dispatch middleware
  ## has passed: the registered passive handlers in order, then synchronous
  ## route dispatch if none claimed the request, then post-dispatch
  ## middleware.
  let chain = view(gAsync)
  var i = 0
  while i < chain[].len:
    let a = chain[][i](req)
    if a.isSome:
      return runAfter(routerView()[], req, taken(a))
    inc i
  result = routeGated(routerView()[], req)

proc upgradeToWs(c: Conn; req: Request; ip: string; extraIdx: int) {.passive.} =
  ## The WebSocket upgrade for a request `isWebSocketUpgrade` accepted:
  ## refuse a cross-site origin with 403; on the main listener (`extraIdx`
  ## -1) run the pre-dispatch middleware, whose claim is sent with
  ## `Connection: close` in place of the upgrade; else answer 101 and hand
  ## the socket to the handler, the main one or secondary listener
  ## `extraIdx`'s, which skips the middleware. Returns once the handler
  ## returns or the upgrade is refused; the caller closes the fd.
  let t0 = getMonoTime()
  let wsOrigin = header(req, "Origin")
  if not (originAllowed(wsOrigin) or originMatchesHost(wsOrigin, header(req, "Host"))):
    # Cross-site WebSocket hijack guard: refuse before the upgrade.
    reject(c, 403)
    accessLog(ip, 403, req.httpMethod, req.target, int((getMonoTime() - t0).inMicroseconds))
    return
  if extraIdx < 0:
    let sc = gate(c.req)
    if sc.isSome:
      let resp = runAfter(routerView()[], req, taken(sc))
      # A claim lingers only when the client sent more than the upgrade
      # request: frames written ahead of the 101 they expected.
      if sendAll(c, serialize(resp, req.httpMethod, closing = true)) and
         sentMore(c, req.headBytes):
        c.linger = true
      accessLog(ip, resp.status, req.httpMethod, req.target, int((getMonoTime() - t0).inMicroseconds))
      return
  if not sendAll(c, handshakeResponse(req)): return
  accessLog(ip, 101, req.httpMethod, req.target, int((getMonoTime() - t0).inMicroseconds))
  log(info, ip & " connected")
  let ws = newWsConn(c.fd, substr(c.acc, req.headBytes), ip,
                     header(req, "Cookie"), req.target)
  when defined(hashiTls):
    ws.link = c.link
  # The connection's bytes now live in `ws.acc` (a copy of the leftover);
  # the count moves with them, and the driver's buffer releases whole.
  subInflight(c.acc.len)
  c.acc.setLen(0)
  addInflight(ws.acc.len)
  if extraIdx >= 0:
    let extras = view(gExtra)
    if extraIdx < extras[].len:
      extras[][extraIdx].handler(ws)
  elif hasWsHandler():
    let h = wsHandler()
    h(ws)
  else:
    echoHandler(ws)
  # Whatever the handler left buffered is released: unparsed frames and a
  # message part-way assembled.
  subInflight(ws.acc.len + assembledLen(ws.st))
  log(info, ip & " disconnected")

proc unsent(c: Conn; headLen: int; body: string; sent: int): string =
  ## The bytes of head-then-body that a partial gather write left behind.
  result = newStringOfCap(headLen + body.len - sent)
  var i = sent
  while i < headLen:
    result.add c.hb.data[i]
    i = i + 1
  result.add substr(body, max(0, sent - headLen))

proc sendNow(c: Conn; resp: Response; httpMethod: string; closing: bool;
             rest: var string): int =
  ## Write `resp` to the connection as far as the socket takes it: the head
  ## from `c.hb` and the body in one gather write. 1 when all of it went, -1
  ## when the peer is gone, 0 with the unsent bytes in `rest` otherwise.
  ## On a TLS connection the response is encrypted whole first, and `rest`
  ## is ciphertext: the caller writes it to the socket as it is.
  when defined(hashiTls):
    if secure(c):
      let all = serialize(resp, httpMethod, closing = closing)
      var ct = newStringOfCap(all.len + 64)
      if not encrypt(c, all, ct): return -1
      let n = writeNow(c.fd, ct, 0)
      if n < 0: return -1
      if n == ct.len: return 1
      rest = substr(ct, n)
      return 0
  let headLen = serializeHead(c.hb, resp, httpMethod, dateClock(c.req.startNanos), closing = closing)
  if headLen < 0:
    rest = serialize(resp, httpMethod, closing = closing)
    return 0
  let body = if sendsBody(resp, httpMethod): resp.body else: ""
  let sent = writevNow(c.fd, addr c.hb.data[0], headLen, body)
  if sent < 0: result = -1
  elif sent == headLen + body.len: result = 1
  else:
    rest = unsent(c, headLen, body, sent)
    result = 0

when defined(hashiTls):
  const TlsPiece = 256 * 1024
    ## A response body longer than this goes to a TLS connection this many
    ## bytes at a time.

  proc sendPieces(c: Conn; resp: Response; httpMethod: string;
                  closing: bool): bool {.passive.} =
    ## Write `resp`, whose body is long, to a TLS connection: the head from
    ## `c.hb`, then the body `TlsPiece` bytes at a time, each piece encrypted
    ## and written before the next is. The connection so holds the
    ## ciphertext of one piece and never a second copy of the body. False
    ## when the peer is gone.
    let headLen = serializeHead(c.hb, resp, httpMethod, dateClock(c.req.startNanos),
                                closing = closing)
    if headLen < 0 or not sendsBody(resp, httpMethod):
      return sendAll(c, serialize(resp, httpMethod, closing = closing))
    let l = c.link
    if l == nil: return false
    var ct = newStringOfCap(TlsPiece + 8192)
    if not encrypt(l, addr c.hb.data[0], headLen, ct): return false
    result = true
    var at = 0
    while result and at < resp.body.len:
      let n = min(TlsPiece, resp.body.len - at)
      result = encrypt(l, readRawData(resp.body, at), n, ct) and writeAll(c.fd, ct)
      ct.setLen(0)
      at = at + n

proc respond(c: Conn; req: Request; ip: string; closing: bool): bool {.passive.} =
  ## Dispatch one ordinary request, which the pre-dispatch middleware has
  ## passed, and write its response, timed from
  ## `req.startNanos` for the access log. `closing` is whether the connection ends after it.
  ## False when the peer is gone.
  var resp = default(Response)
  if req.target == "*":
    # `OPTIONS *` asks about the server, not a resource (RFC 9110 §9.3.7):
    # no route or handler sees it.
    resp = runAfter(routerView()[], c.req, newResponse(200))
  elif hasAsyncHandler():
    resp = dispatchAsync(c.req)
  else:
    resp = routeGated(routerView()[], c.req)
  var whole = true
  result = false
  when defined(hashiTls):
    if secure(c) and resp.body.len > TlsPiece:
      whole = false
      result = sendPieces(c, resp, req.httpMethod, closing)
  if whole:
    var rest = ""
    let st = sendNow(c, resp, req.httpMethod, closing, rest)
    result = if st == 0: writeAll(c.fd, rest) else: st > 0
  if result and accessLogged(resp.status):
    accessLog(ip, resp.status, req.httpMethod, req.target,
              int((getMonoTime().ticks - req.startNanos) div 1000))

proc handOver(c: Conn; req: Request; raw: bool) {.passive.} =
  ## Give the connection to the stream handler, or with `raw` to the SSE
  ## handler, which gets the fd itself.
  if raw:
    let h = sseHandler()
    h(req, c.fd)
  else:
    let s = newStream(c.fd)
    when defined(hashiTls):
      let l = c.link
      if l != nil: secure(s, l)
    let h = streamHandler()
    h(req, s)
    streamEnd(s)

proc serveStream(c: Conn; req: Request; ip: string; raw: bool) {.passive.} =
  ## Hand a matching request, which the pre-dispatch middleware has passed,
  ## to the stream handler, or with `raw` to the SSE handler. The handler
  ## owns the connection until it returns.
  # Logged as 200 at handoff: a stream has no single end status.
  accessLog(ip, 200, req.httpMethod, req.target,
            int((getMonoTime().ticks - req.startNanos) div 1000))
  handOver(c, c.req, raw)   # with what the middleware attached

const LingerReadBudget = 65536
  ## Most bytes a lingering connection discards per wake before it polls
  ## again, so a flooding client yields its worker between batches.

proc discardNow(c: Conn): bool =
  ## Read and drop what has arrived, up to `LingerReadBudget` bytes. True to
  ## keep lingering: some bytes came and the socket ran dry, or the budget
  ## ran out. False at EOF, on an error, or when the wake found nothing, so
  ## a readiness that yields no bytes cannot spin.
  result = true
  var got = 0
  var going = true
  while going:
    let n = readNow(c.fd, addr c.rbuf[0], c.rbuf.len)
    if n > 0:
      got = got + n
      if got >= LingerReadBudget: going = false
    elif n == ReadLater:
      if got == 0: result = false
      going = false
    else:
      result = false
      going = false

proc lingerWaitMs(t0: MonoTime): int =
  ## The next readiness wait of a linger begun at `t0`: the idle bound,
  ## clipped to what is left of `lingerMs` and to at least 1 ms; 0 once
  ## `lingerMs` has passed.
  let remaining = serverConfigView()[].lingerMs - int((getMonoTime() - t0).inMilliseconds)
  result = if remaining <= 0: 0 else: max(1, min(serverConfigView()[].lingerIdleMs, remaining))

proc drainLinger(c: Conn) {.passive.} =
  ## Read and discard what the client still sends, until it closes, errors,
  ## goes `lingerIdleMs` without sending, or `lingerMs` has passed since the
  ## start. Bounded by time only, not by bytes. The bytes are never counted
  ## in flight: they are not buffered past the read.
  let t0 = getMonoTime()
  var going = true
  while going:
    let ms = lingerWaitMs(t0)
    if ms <= 0:
      going = false
    elif waitReadableUntil(c.fd, ms) < 0:
      going = false      # timed out (idle, or lingerMs is up) or the wait failed
    else:
      going = discardNow(c)

when defined(hashiTls):
  proc tlsOutput(c: Conn): string =
    ## The ciphertext the session has ready to send.
    result = ""
    let l = c.link
    if l != nil: takeOut(l, result)

  proc tlsBegin(c: Conn): TlsStep =
    ## Give `c` a session and start its handshake.
    let l = newTlsLink(view(gTlsCtx)[])
    c.link = l
    result = step(l)

  proc tlsStep(c: Conn; n: int): TlsStep =
    ## Feed the `n` bytes in `c.rbuf` to the handshake. A failure is logged
    ## with its reason, after the alert that tells the client is tried.
    let l = c.link
    result = if l != nil: feedStep(l, addr c.rbuf[0], n) else: tsFailed
    if result == tsFailed and l != nil:
      log(debug, "tls: handshake with " & c.peer & " failed — " & failure(l, c.fd))

  proc tlsAccept(c: Conn): bool {.passive.} =
    ## Run the TLS handshake on a fresh connection, each wait for the client
    ## under the idle deadline and the whole under `headTimeoutMs` from the
    ## client's first byte. False when it fails or the client goes away.
    var step = tlsBegin(c)
    while step == tsWantInput:
      let flight = tlsOutput(c)
      if flight.len > 0 and not writeAll(c.fd, flight): return false
      let n = timedRead(c)
      if n <= 0:
        if c.late: countHeadTimeout()
        return false
      step = tlsStep(c, n)
    result = false
    if step == tsDone:
      let last = tlsOutput(c)
      result = last.len == 0 or writeAll(c.fd, last)

  proc tlsEnd(c: Conn) =
    ## Send the close notice if the socket takes it without waiting, and
    ## release the session.
    let l = c.link
    if l != nil: finish(l, c.fd)
    c.link = nil

proc handleConn(fd: cint; extraIdx: int) {.passive.} =
  ## The keep-alive connection driver; see the module doc for the request
  ## lifecycle. `extraIdx` is -1 on the main listener, else the secondary
  ## WebSocket-only listener the connection arrived on, where only an
  ## upgrade is served and anything else gets 426. Every path ends at the
  ## close at the bottom.
  ##
  ## A connection marked to linger (see `reject`, `upgradeToWs` and
  ## `serveSse`) closes gracefully when `lingerMs` is set and a slot is free
  ## under `lingerCap`: its buffers are released, the write side is shut
  ## down so the client reads the response and then EOF, and what the client
  ## still sends is discarded until it closes, goes `lingerIdleMs` silent or
  ## `lingerMs` passes. Closing at once instead, with unread bytes in the
  ## receive queue, makes the kernel send a reset that can destroy the
  ## response before the client reads it. Any other end closes at once.
  let c = Conn(fd: fd, peer: peerAddress(fd), acc: "", req: default(Request))
  # Only a trusted proxy's forwarded headers change the client address, so
  # for any other peer it is settled here rather than per request.
  let viaProxy = isTrustedProxy(c.peer)
  let peerIp = if viaProxy: "" else: attributedClientIp(c.peer, @[], "")
  var keepGoing = true
  c.inHead = true
  when defined(hashiTls):
    if tlsOn(): keepGoing = tlsAccept(c)
  while keepGoing:
    keepGoing = false
    c.inHead = true
    c.readBy = 0'i64       # each header section, and the handshake, has its own
    var ho = headNow(c)
    if ho == hoMore:
      # Look once more after the tasks already queued have run, before
      # parking on the ring: a client that answers at once has its next
      # request here by then, and the read costs less than a ring wait.
      yieldTask()
      ho = headNow(c)
    let waited = ho == hoMore
    if waited: ho = awaitHead(c)
    c.inHead = false
    c.readBy = 0'i64
    case ho
    of hoClosed, hoMore: discard     # awaitHead never answers hoMore
    of hoTooBig: reject(c, 431)
    of hoLongMethod: reject(c, 501)
    of hoLongTarget: reject(c, 414)
    of hoBad: reject(c, 400)
    of hoOk:
      let ip = if viaProxy: clientIp(c.req, c.peer) else: peerIp
      c.req.remoteAddress = ip
      if c.facts.upgrade and isWebSocketUpgrade(c.req):
        if extraIdx >= 0:
          # Socket peer and attributed client differ behind a proxy; if they
          # match when a proxy was expected, it is missing from
          # `setTrustedProxies`.
          log(debug, "ws-only accept peer=" & c.peer & " effective=" & ip)
        c.req.startNanos = getMonoTime().ticks
        upgradeToWs(c, c.req, ip, extraIdx)
      elif c.facts.upgrade and isWebSocketVersionMismatch(c.req):
        # RFC 6455 §4.4: name the version spoken, so the client can retry.
        reject(c, 426)
        accessLog(ip, 426, c.req.httpMethod, c.req.target, 0)
      elif extraIdx >= 0:
        log(info, ip & " ws-only: non-WebSocket " & c.req.httpMethod & " " & c.req.target & " → 426")
        reject(c, 426)
      else:
        c.req.startNanos = getMonoTime().ticks
        # `OPTIONS *` names no resource: no path's limit or handler is its own.
        let star = c.req.target == "*"
        c.bodyMax = if star: serverConfigView()[].maxBodySize else: bodyLimitFor(c.req.target)
        var need = 0
        var bo = boRefused
        let toStream = not star and hasStreamHandler() and streamMatches(c.req)
        let toSse = not star and not toStream and hasSseHandler() and sseMatches(c.req)
        let streaming = toStream or toSse
        # The middleware decides on the request line and header section,
        # before any of the body is read.
        let refusal = if routerView()[].before.len > 0 or asyncBeforeMiddlewareCount() > 0: gate(c.req)
                      else: none[Response]()
        if refusal.isNone:
          if c.facts.expect == exNone or c.req.version == Http10:
            bo = bodyNow(c, need)    # an HTTP/1.0 expectation is ignored (RFC 9110 10.1.1)
          elif c.facts.expect == exOther:
            bo = boUnmet
          else:
            bo = bodyNow(c, need)
            # The client is waiting for leave to send: give it once the body
            # is known to be wanted, unless some of it came anyway.
            if bo == boMore and held(c) == c.req.headBytes and
               not sendAll(c, "HTTP/1.1 100 Continue\r\n\r\n"):
              bo = boClosed
          if bo == boMore: bo = awaitBody(c, need)
        else:
          let resp = runAfter(routerView()[], c.req, taken(refusal))
          # With the body already here the connection carries on past it;
          # otherwise it ends, lingering for a client still sending. A
          # refused stream request always ends it.
          let whole = bodyHere(c, need)
          let keep = whole and not streaming
          let closing = not keep or shouldClose(c.facts, c.req.version)
          if sendAll(c, serialize(resp, c.req.httpMethod, closing = closing)):
            if keep:
              dropPrefix(c.acc, need)
              subInflight(need)
              keepGoing = not closing
            elif not whole or sentMore(c, need):
              c.linger = true
            if accessLogged(resp.status):
              accessLog(ip, resp.status, c.req.httpMethod, c.req.target,
                        int((getMonoTime().ticks - c.req.startNanos) div 1000))
        case bo
        of boRefused: discard
        of boUnmet: reject(c, 417)
        of boClosed, boMore: discard   # awaitBody never answers boMore
        of boBad: reject(c, 400)
        of boTooBig: reject(c, 413)
        of boSlow: countBodyTimeout()   # the reaper has shut the socket
        of boBusy:
          if countOverBudget(getMonoTime().ticks):
            log(warn, "ending connections that are still receiving: " &
                $serverConfigView()[].maxInflightBytes & " bytes are in flight (" &
                $overBudgetTotal() & " ended so far)")
          reject(c, 503)
        of boOk:
          let closing = shouldClose(c.facts, c.req.version)
          if streaming:
            serveStream(c, c.req, ip, toSse)
          elif respond(c, c.req, ip, closing):
            # Consume this request's bytes; carry any pipelined leftover.
            dropPrefix(c.acc, need)
            subInflight(need + c.bodyHeld)
            c.bodyHeld = 0
            keepGoing = not closing
            # A request that found its bytes already waiting ran without
            # suspending; yield once so a busy connection cannot hold the
            # worker from the others queued on it.
            if keepGoing and not waited: yieldTask()
  subInflight(held(c))     # bytes never parsed leave the count here
  when defined(hashiTls):
    if secure(c): tlsEnd(c)
  when defined(posix):
    if c.linger and serverConfigView()[].lingerMs > 0 and tryEnterLinger():
      c.acc = ""
      clear(c.req)
      c.bodyParts = @[]
      c.partsLen = 0
      shutdownWrite(fd)
      drainLinger(c)
      leaveLinger()
  clearConn(fd)
  closeFd(fd)
  connClosed()

# ── listeners and the loop ──────────────────────────────────────────────

proc refuseBusy(fd: cint) {.passive.} =
  ## The 503 for a connection over the aggregate cap, then the close.
  when defined(hashiTls):
    # No session yet to carry a 503: a TLS client is closed unanswered.
    if not tlsOn():
      discard writeAll(fd, serialize(newResponse(503), closing = true))
  else:
    discard writeAll(fd, serialize(newResponse(503), closing = true))
  discard close(fd)

proc refuseFull(fd: cint) =
  ## Close a connection there is no room for, logging at most once a second.
  let total = countRefused()
  if refusalLogDue(getMonoTime().ticks):
    log(warn, "refusing connections: " & $connectionLimit() &
        " are open and none is waiting on a read (" & $total & " refused so far)")
  discard close(fd)

proc admitConn(fd: cint; extraIdx: int) =
  ## Refuse an accepted connection or start its driver on the pool. Sync: on
  ## POSIX `serve`'s own thread calls it, on Windows `acceptLoop` does.
  # Before any refusal: a readiness backend's ring transfers need an
  # O_NONBLOCK fd, and the 503 writes through the ring.
  setNonBlocking(fd)
  when defined(windows):
    # The ring's accepted socket is whatever AcceptEx made it: make it ours
    # alone, so a child process this one spawns never holds the connection.
    if not setNoInherit(fd):
      log(warn, "refusing connection: cannot make the accepted socket non-inheritable")
      discard close(fd)
      return
  if not fdTracked(fd):
    # connreg's deadline table is indexed by fdSlot(fd), so an fd whose slot
    # is past its end cannot be tracked. `serve` sizes the table for every fd
    # the process may hold, so this is a handle beyond `MaxFdSlots` slots.
    log(warn, "refusing connection: fd " & $fd.int & " is past the " & $fdSlots() &
        " slots of the deadline table")
    discard close(fd)
  elif not makeRoom():
    refuseFull(fd)
  elif serverConfigView()[].maxInflightBytes > 0 and
       inflightBytes() >= serverConfigView()[].maxInflightBytes:
    # The aggregate cap: per-connection caps bound one connection, this
    # bounds all of them. Bytes already buffered by live connections
    # outgrow the budget; new ones are refused, not queued.
    log(warn, "refusing connection: " & $serverConfigView()[].maxInflightBytes &
        " bytes already buffered across connections")
    spawnTaskSpread refuseBusy(fd)
  else:
    if serverConfigView()[].tcpNoDelay: net.setNoDelay(fd)  # std/ioring has one too
    setKeepalive(fd, serverConfigView()[].keepaliveIdleSec, serverConfigView()[].keepaliveIntvlSec,
                 serverConfigView()[].keepaliveCnt, serverConfigView()[].userTimeoutMs)
    connOpened()
    spawnTaskSpread handleConn(fd, extraIdx)

when defined(posix):
  type PollFd {.importc: "struct pollfd", header: "<poll.h>", bycopy.} = object
    fd: cint
    events: int16
    revents: int16
  proc cPoll(fds: nil ptr PollFd; n: culong; timeoutMs: cint): cint {.importc: "poll", header: "<poll.h>".}
  proc cAccept(fd: cint; address, addressLen: nil pointer): cint {.importc: "accept", header: "<sys/socket.h>".}

  const
    PollIn = 1'i16       ## POLLIN, the same value on every POSIX system
    AcceptPollMs = 10    ## how often the accept loop looks at the stop flag

  proc acceptUntilStop(fds: seq[cint]; extraIdx: seq[int]) =
    ## Accept on `serve`'s own thread until `stopLoop`: wait for any listener
    ## to be readable, accept everything pending on it, and hand each
    ## connection to the next worker in turn. This thread runs no handler, so a
    ## handler that blocks its worker (a synchronous database call) cannot stop
    ## new connections being accepted. A ring accept would resume on whichever
    ## worker polled it, and wait behind any handler blocking that worker.
    var pfds = newSeq[PollFd](fds.len)
    for i in 0 ..< fds.len:
      pfds[i] = PollFd(fd: fds[i], events: PollIn, revents: 0)
    while not loopStopRequested():
      if cPoll(addr pfds[0], culong(pfds.len), cint(AcceptPollMs)) <= 0: continue
      var backOff = false
      for i in 0 ..< pfds.len:
        if (pfds[i].revents and PollIn) == 0: continue
        while true:
          let fd = cAccept(pfds[i].fd, nil, nil)
          if fd >= 0:
            admitConn(fd, extraIdx[i])
          else:
            let e = errno()
            if e == EINTR or e == ECONNABORTED: continue
            # EMFILE and the like leave the listener readable: wait a poll
            # interval rather than spin on it.
            if e != EAGAIN: backOff = true
            break
      if backOff:
        discard cPoll(nil, 0, cint(AcceptPollMs))

proc acceptLoop(listenFd: cint; extraIdx: int) {.passive.} =
  ## Accept on one listening fd through the ring and admit each connection;
  ## `extraIdx` is -1 for the main listener. Windows only: POSIX accepts on
  ## `serve`'s thread (`acceptUntilStop`).
  while true:
    let fd = waitAccept(listenFd)
    if fd >= 0: admitConn(fd.cint, extraIdx)

proc reaperLoop() {.passive.} =
  ## Periodic sweep that shuts down connections stalled past their armed
  ## deadline (`connreg`). Spawned only when `idleTimeoutMs`,
  ## `headTimeoutMs` or `wsIdleTimeoutMs` is set: the WebSocket idle close
  ## arms a deadline as the backstop for its own CLOSE.
  var interval = serverConfigView()[].reapIntervalMs
  if interval <= 0: interval = 1000
  while true:
    sleepMs(interval)
    discard reapExpired(getMonoTime().ticks)

proc hostPort(address: string; port: uint16): string =
  ## `address`:`port` for an operator, an IPv6 address in brackets.
  if find(address, ':') >= 0: result = "[" & address & "]:" & $port.int
  else: result = address & ":" & $port.int

proc listening(what, at: string; fd: cint) =
  log(info, "hashi http" & what & " listening on " & at & " (fd=" & $fd.int & ")")

proc cannotListen(what, at: string; r: ListenResult; port: uint16) =
  ## Exit 1 with the failure on stderr, written synchronously: the log may
  ## not have flushed by `quit`.
  writeLine(stderr, "hashi http" & what & ": cannot listen on " & at & " — " &
                    listenError(r, port))
  quit(1)

proc listenOrQuit(port: uint16; bindAddr, what: string): seq[cint] =
  ## The listening fds for `port`, each bound address logged: one fd for an
  ## address literal; for "", 127.0.0.1 and ::1, or 127.0.0.1 alone with a
  ## warning when the host has no IPv6 loopback. Any other failure exits 1.
  result = @[]
  if bindAddr.len == 0:
    let p = listenLoopbackPair(port)
    if not p.v4.ok:
      if p.v4.stage.len > 0: cannotListen(what, hostPort("127.0.0.1", port), p.v4, port)
      else: cannotListen(what, hostPort("::1", port), p.v6, port)
    result.add p.v4.fd
    listening(what, hostPort("127.0.0.1", port), p.v4.fd)
    if p.v6.ok:
      result.add p.v6.fd
      listening(what, hostPort("::1", port), p.v6.fd)
    else:
      log(warn, "hashi http" & what & ": no IPv6 loopback, listening on 127.0.0.1 only — " &
                listenError(p.v6, port))
  else:
    let lr = tryListenTcp(port, bindAddr = bindAddr)
    if not lr.ok: cannotListen(what, hostPort(bindAddr, port), lr, port)
    result.add lr.fd
    listening(what, hostPort(bindAddr, port), lr.fd)

proc stopServe*() =
  ## Make `serve` return. Hashi has no server-only stop: this is `stopLoop`,
  ## after which `serve`'s thread shuts the pool down, so it ends EVERY task
  ## in the process, not only the server's. Finish your own tasks first. It
  ## returns at once and may be called from any thread. Once `serve` has
  ## returned, its listening sockets are shut down and closed: a `connect()`
  ## to the port is refused. This is a once-per-process stop.
  stopLoop()

proc serve*(port: uint16; config = serverConfig(); bindAddr = "";
            onBound: nil proc (port: uint16) {.gcsafe.} = nil) =
  ## Serve HTTP/1.1 on `port`: start the loop and block, dispatching each
  ## request through the registered routes (unmatched: 404). Register routes
  ## and handlers before calling it. `config` sets the size caps, timeouts
  ## and socket options (default: whatever `setServerConfig` installed, else
  ## the built-in defaults).
  ##
  ## `bindAddr` is an address literal, never a hostname. "" (the default)
  ## listens on 127.0.0.1 and ::1, so the server is reachable from this host
  ## only; without IPv6 loopback it warns and listens on 127.0.0.1 alone.
  ## "::" is every interface, dual-stack; "0.0.0.0" every IPv4 interface;
  ## any other literal, such as "192.0.2.10", that address alone. See
  ## `tryListenTcp` and `listenLoopbackPair`. Every bound address is logged.
  ##
  ## Once the config is validated `serve` seals the boot registries (routes,
  ## middleware, handlers, `setServerConfig`, `setTrustedProxies`,
  ## `setAllowedOrigins`, `addWsListener`): a registration after that writes a
  ## FATAL line to stderr and aborts.
  ##
  ## A config `validateServerConfig` rejects, or a `setTrustedProxies` entry
  ## `trustedProxyFaults` reports, is logged at error level and the process
  ## exits 1 before anything listens.
  ##
  ## `onBound`, when given, is called once with the port the main listener
  ## actually bound (the kernel's choice for `port` 0), on the calling thread,
  ## after the listeners are open and before any accept task is spawned: no
  ## request is parsed before it returns. It runs after `sealBootConfig()`, so
  ## it may only write atomics; a `publish` (or any boot registration) there
  ## is the documented FATAL abort. Do not block in it.
  ##
  ## `stopServe` ends `serve`: it shuts down and closes every listening
  ## socket, then returns.
  let bad = validateServerConfig(config)
  if bad.len > 0:
    log(LogLevel.error, "hashi http: invalid server config — " & bad)
    quit(1)
  let badProxies = trustedProxyFaults()
  if badProxies.len > 0:
    log(LogLevel.error, "hashi http: invalid trusted proxies — " & badProxies)
    quit(1)
  setServerConfig(config)
  when defined(hashiTls): loadTls()
  sealBootConfig()
  # A slot in the deadline table for every fd the process may hold, so that
  # which connections can be served never depends on their fd numbers.
  let nofile = openFileLimit()
  if nofile > 0: sizeFdTable(nofile)
  let room = if nofile > 0: min(nofile, fdSlots()) else: fdSlots()
  var limit = serverConfigView()[].maxConnections
  if limit <= 0:
    limit = room - room div 8
  elif limit > room:
    log(warn, "hashi http: maxConnections " & $limit & " is more than the " & $room &
              " fds this process may hold; using " & $room)
    limit = room
  setConnectionLimit(limit)
  setLingerCap(limit div 4)
  log(info, "hashi http: at most " & $connectionLimit() & " connections")
  ignoreSigpipe()
  initLoop()
  let mainFds = listenOrQuit(port, bindAddr, "")
  var allFds: seq[cint] = @[]
  var allIdx: seq[int] = @[]
  for i in 0 ..< mainFds.len:
    allFds.add mainFds[i]
    allIdx.add -1
  if onBound != nil: onBound(boundPort(mainFds[0]))
  let extras = view(gExtra)
  for e in 0 ..< extras[].len:
    let extraFds = listenOrQuit(extras[][e].port, extras[][e].bindAddr, " (ws-only)")
    for i in 0 ..< extraFds.len:
      allFds.add extraFds[i]
      allIdx.add e
  when not defined(posix):
    for i in 0 ..< allFds.len:
      let fd = allFds[i]
      let idx = allIdx[i]
      spawnTask acceptLoop(fd, idx)
  if hasBootTask(): spawnTask bootRunner()
  if serverConfigView()[].idleTimeoutMs > 0 or serverConfigView()[].headTimeoutMs > 0 or
     serverConfigView()[].bodyTimeoutMs > 0 or
     serverConfigView()[].wsIdleTimeoutMs > 0:
    log(info, "hashi http: idle reaper on (idle=" & $serverConfigView()[].idleTimeoutMs &
              "ms, head=" & $serverConfigView()[].headTimeoutMs &
              "ms, body=" & $serverConfigView()[].bodyTimeoutMs &
              "ms, ws idle=" & $serverConfigView()[].wsIdleTimeoutMs & "ms)")
    spawnTask reaperLoop()
  when defined(posix):
    acceptUntilStop(allFds, allIdx)
    finishLoop()
  else:
    runLoop()
  # Only `stopServe` gets here. Shut the listeners down before closing: an
  # io_uring accept still pending holds the file, and a bare close would leave
  # the socket in LISTEN.
  for i in 0 ..< allFds.len:
    shutdownListener(allFds[i])
    discard close(allFds[i])
