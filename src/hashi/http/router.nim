## HTTP router: maps (method, request-target) to a handler.
##
## Pure — no I/O, no reactor. The matching logic (`match`/`matchRoute`) and
## the dispatch decision (`dispatch`) are independent of the connection
## driver, so they are unit-testable on their own. `hashi/http/server` owns a
## process-global `Router` that the app fills via the verb helpers (`get`,
## `post`, …), and the connection driver calls `dispatch` per request.
##
## Matching is segment-based (path split on `/`, empty segments dropped so a
## trailing slash is ignored). Per pattern segment:
##   - a literal — must equal the request segment;
##   - `:name`   — matches one segment, captured as a `PathParam`;
##   - `*`       — matches one segment, not captured;
##   - `**`      — catch-all: matches all remaining segments, including none.
## The query string (`?…`) is ignored for matching. Method is a case-sensitive
## token (RFC 9110 §3.1). Matching is on the raw, not percent-decoded, target,
## which must be in `canonicalTarget` form (see `matchRoute`).

import std/[opt, strutils]
import std/errorcodes/errorcodes_http
import hashi/http/request

export errorCodeToHttp

type
  Handler* = proc (req: Request): Response {.nimcall, raises.}
    ## Application request handler. `{.nimcall.}` (no closure) — route state
    ## lives in the `Router`, not captured. `{.raises.}` so a handler may
    ## `raise` an `ErrorCode` (e.g. `raise NameNotFound`); `dispatch` catches it
    ## and maps it to an HTTP status (see `errorCodeToHttp`). NB: Nimony Defects
    ## (index/overflow/nil) are NOT catchable — a handler *bug* still aborts the
    ## process (deploy under a supervisor). See doc/error-handling.md.

  ErrorHandler* = proc (req: Request; err: ErrorCode): Response {.nimcall.}
    ## Optional app hook: turn a raised `ErrorCode` into a custom `Response`
    ## (status/body/logging). Must not itself raise. If unset, `dispatch` uses
    ## `newResponse(errorCodeToHttp(err))`.

  BeforeMiddleware* = proc (req: Request): Opt[Response] {.nimcall.}
    ## Runs before the route handler, in registration order. `some(resp)`
    ## short-circuits — the handler is *not* called and `resp` is used (e.g. an
    ## auth gate returning 401 / a redirect). `none[Response]()` continues to the
    ## next middleware, then the handler. A short-circuit response still flows
    ## through the `after` chain (so e.g. security headers apply to a 401). Not
    ## `{.raises.}`: a guard denies by *returning* a response, it doesn't raise.
    ## NB: runs before route matching, so it sees no `pathParams` (it has the raw
    ## `target`); use it for cross-cutting concerns (auth, rate-limit), not
    ## per-route logic. Under `serve` it also runs before the request body
    ## is read, so `req.body` is empty: decide from the request line and the
    ## header section.

  AfterMiddleware* = proc (req: Request; resp: Response): Response {.nimcall.}
    ## Runs after dispatch (or after a before-chain short-circuit), in
    ## registration order, threading the response through each. Transforms every
    ## response including errors — e.g. add security headers. Must not raise.

  Route* = object
    ## One registered (method, pattern) → handler mapping.
    meth*: string          ## HTTP method, e.g. "GET" (case-sensitive token).
    path*: string          ## The registered pattern, in origin-form.
    segs*: seq[string]     ## `path` split into segments (precomputed).
    handler*: Handler

  Router* = object
    ## Holds the registered routes, error/not-found handlers and middleware
    ## chains. Filled via `addRoute`/`get`/`post`/… and read by `dispatch` or
    ## `dispatchFull`.
    routes*: seq[Route]
    errorHandler*: nil ErrorHandler   ## nil until `setErrorHandler`.
    notFound*: nil Handler            ## nil until `setNotFound`.
    before*: seq[BeforeMiddleware]  ## Pre-dispatch chain; see `dispatchFull`.
    after*: seq[AfterMiddleware]    ## Post-dispatch chain; see `dispatchFull`.

  MatchResult* = object
    ## Outcome of `matchRoute`. `found` → `idx`/`params` are valid;
    ## `methodMismatch` (with `found == false`) means a route's *path* matched
    ## but no method did → the dispatcher answers 405 rather than 404.
    found*: bool
    methodMismatch*: bool
    idx*: int
    params*: seq[PathParam]

proc splitSegments*(path: string): seq[string] =
  ## Split a path on `/`, dropping empty segments (so leading/trailing/double
  ## slashes don't create blanks). `"/"` and `""` → `@[]`.
  result = @[]
  for seg in split(path, '/'):
    if seg.len > 0: result.add seg

proc nextSegment(t: string; pos, pe: int; s, e: var int): bool =
  ## The next non-empty `/`-separated segment of `t[pos ..< pe]`, as
  ## `t[s ..< e]`: the segments `splitSegments` would give, without copying.
  var i = pos
  while i < pe and t[i] == '/': inc i
  if i >= pe: return false
  s = i
  while i < pe and t[i] != '/': inc i
  e = i
  result = true

proc segmentIs(t: string; s, e: int; p: string): bool =
  ## Whether `t[s ..< e]` equals `p`.
  if e - s != p.len: return false
  for k in 0 ..< p.len:
    if t[s + k] != p[k]: return false
  result = true

type Capture = tuple[seg, s, e: int]
  ## A `:name` pattern segment (its index) and the target bytes it captured.

proc tryMatch(pattern: seq[string]; t: string; pe: int; caps: var seq[Capture]): bool =
  ## Match a pattern's segments against the path `t[0 ..< pe]`, recording a
  ## capture per `:name` segment.
  caps.setLen(0)
  var i = 0       # index into pattern
  var pos = 0     # scan position in the path
  var s = 0
  var e = 0
  while true:
    let more = nextSegment(t, pos, pe, s, e)
    if i >= pattern.len:
      return not more                    # a match iff the path is exhausted too
    let p = pattern[i]
    if p == "**":
      return true                        # catch-all: rest matches (incl. none)
    if not more:
      return false                       # pattern wants more, path is out
    if p.len >= 1 and p[0] == ':':
      caps.add (seg: i, s: s, e: e)
    elif p != "*" and not segmentIs(t, s, e, p):
      return false                       # `*` matches any one segment
    i = i + 1
    pos = e

proc pathMatches*(segs: seq[string]; target: string): bool =
  ## Whether the path of `target` (what precedes its `?`) matches the
  ## pattern whose segments are `segs` (see `splitSegments`), by the rules
  ## routes are matched with. The same precondition on `target` as
  ## `matchRoute`.
  let q = find(target, '?')
  var caps: seq[Capture] = @[]
  result = tryMatch(segs, target, (if q < 0: target.len else: q), caps)

proc addRoute*(r: var Router; meth, path: string; h: Handler) =
  ## Register `h` for `meth path`. First registration wins on a match (see
  ## `matchRoute`), so order is significant — register specific routes before
  ## wildcards.
  r.routes.add Route(meth: meth, path: path, segs: splitSegments(path), handler: h)

proc get*(r: var Router; path: string; h: Handler) = addRoute(r, "GET", path, h)
proc post*(r: var Router; path: string; h: Handler) = addRoute(r, "POST", path, h)
proc put*(r: var Router; path: string; h: Handler) = addRoute(r, "PUT", path, h)
proc delete*(r: var Router; path: string; h: Handler) = addRoute(r, "DELETE", path, h)
proc head*(r: var Router; path: string; h: Handler) = addRoute(r, "HEAD", path, h)
proc options*(r: var Router; path: string; h: Handler) = addRoute(r, "OPTIONS", path, h)
proc patch*(r: var Router; path: string; h: Handler) = addRoute(r, "PATCH", path, h)

proc matchRoute*(r: Router; meth, target: string): MatchResult =
  ## First route whose path pattern matches `target` and whose method is `meth`.
  ## If some route's path matches but no method does, `methodMismatch` is set.
  ##
  ## Precondition: `target` has been through `canonicalTarget`, as
  ## `parseRequestHead` guarantees. A `Request` built any other way (a test, a
  ## future HTTP/3 `:path`) must call it first; otherwise the segments matched
  ## here need not be the segments `path()` reports.
  result = MatchResult(found: false, methodMismatch: false, idx: -1, params: @[])
  let q = find(target, '?')
  let pe = if q < 0: target.len else: q   # the path is everything before `?`
  var caps: seq[Capture] = @[]
  for i in 0 ..< r.routes.len:
    if tryMatch(r.routes[i].segs, target, pe, caps):
      if r.routes[i].meth == meth:
        result.found = true
        result.methodMismatch = false
        result.idx = i
        for c in caps:
          result.params.add PathParam(key: substr(r.routes[i].segs[c.seg], 1),
                                      val: substr(target, c.s, c.e - 1))
        return
      else:
        result.methodMismatch = true

proc match*(r: Router; meth, target: string): int =
  ## Index of the first matching route, or -1. (Thin wrapper over `matchRoute`
  ## that drops the captured params — kept for callers that only need the index.)
  let m = matchRoute(r, meth, target)
  result = if m.found: m.idx else: -1

proc setErrorHandler*(r: var Router; h: ErrorHandler) =
  ## Register an app error handler; a raised `ErrorCode` is passed to it for a
  ## custom `Response`. Without one, `dispatch` uses `errorCodeToHttp`.
  r.errorHandler = h

proc setNotFound*(r: var Router; h: Handler) =
  ## Register a fallback handler, invoked when no route matches (and no route's
  ## path matched with a different method — that stays 405). Tried LAST by
  ## construction, independent of registration order: the right home for an SPA
  ## `index.html` fallback, vs a greedy `"/**"` route which shadows any route
  ## registered after it (`matchRoute` returns the first match).
  r.notFound = h

proc addBefore*(r: var Router; m: BeforeMiddleware) =
  ## Append a pre-dispatch middleware (runs in registration order). See
  ## `BeforeMiddleware` and `dispatchFull`.
  r.before.add m

proc addAfter*(r: var Router; m: AfterMiddleware) =
  ## Append a post-dispatch middleware (runs in registration order). See
  ## `AfterMiddleware` and `dispatchFull`.
  r.after.add m

proc setBefore*(r: var Router; m: seq[BeforeMiddleware]) =
  ## Replace the whole pre-dispatch chain (for a builder that installs at once).
  r.before = m

proc setAfter*(r: var Router; m: seq[AfterMiddleware]) =
  ## Replace the whole post-dispatch chain (for a builder that installs at once).
  r.after = m

proc guarded(r: Router; h: Handler; req: Request): Response =
  ## Run `h`; a raised `ErrorCode` becomes the app error handler's response,
  ## or the status `errorCodeToHttp` maps it to.
  try:
    result = h(req)
  except ErrorCode as e:
    if r.errorHandler != nil:
      result = r.errorHandler(req, e)
    else:
      result = newResponse(errorCodeToHttp(e))

proc dispatchIn(r: Router; req: var Request): Response =
  ## `dispatch` on a request the caller owns: the matched route's captured
  ## params are stored in `req.pathParams`, which is left empty otherwise.
  var m = matchRoute(r, req.httpMethod, req.target)
  # HEAD is mandatory for any GET resource (RFC 9110 §9.1): when no explicit
  # HEAD route matched, fall back to the GET handler. The body it returns is
  # suppressed on the wire by `serialize` (the driver passes httpMethod="HEAD").
  if not m.found and req.httpMethod == "HEAD":
    m = matchRoute(r, "GET", req.target)
  req.pathParams.setLen(0)
  if m.found:
    req.pathParams = move m.params
    result = guarded(r, r.routes[m.idx].handler, req)
  elif m.methodMismatch:
    result = newResponse(405)
  else:
    # No route matched → the registered fallback (e.g. SPA index.html), else 404.
    let fallback = r.notFound
    if fallback != nil:
      result = guarded(r, fallback, req)
    else:
      result = newResponse(404)

proc dispatch*(r: Router; req: Request): Response =
  ## Route `req` to its handler (with captured path params), `405 Method Not
  ## Allowed` if the path matched but the method didn't, else `404 Not Found`.
  ## A handler that `raise`s an `ErrorCode` is caught here → the app error
  ## handler if set, else `newResponse(errorCodeToHttp(e))`. (Defects/panics
  ## are not catchable — see `Handler`.) The handler sees a copy of `req`
  ## carrying the params; `route` avoids the copy.
  var rq = req
  result = dispatchIn(r, rq)

proc taken*(claim: sink Opt[Response]): Response =
  ## The response `claim` holds, moved out of it: `get` would copy it, body
  ## and all. An empty `Response` when it holds none.
  case claim
  of Some(val): result = val
  of None(): result = default(Response)

proc runBefore*(r: Router; req: Request): Opt[Response] =
  ## Run the before-chain in order; the first `some(resp)` short-circuits (and is
  ## returned), else `none`. Exposed so the connection driver can interpose an
  ## async route step between `before` and the route handler (see
  ## `hashi/http/server`'s `dispatchAsync`) while sharing this one chain
  ## definition with `dispatchFull`.
  for i in 0 ..< r.before.len:
    let sc = r.before[i](req)
    if sc.isSome:
      return sc
  result = none[Response]()

proc runAfter*(r: Router; req: Request; resp: sink Response): Response =
  ## Thread `resp` through the after-chain in order.
  result = resp
  for i in 0 ..< r.after.len:
    result = r.after[i](req, result)

proc dispatchFull*(r: Router; req: Request): Response =
  ## The full request pipeline: before-middleware (short-circuit aware) → route
  ## `dispatch` → after-middleware. The connection driver calls this per request.
  ## A before-middleware returning `some(resp)` skips dispatch but the response
  ## still passes through the after-chain. With no middleware registered this is
  ## exactly `dispatch` plus two empty-loop checks.
  let sc = runBefore(r, req)
  if sc.isSome:
    result = runAfter(r, req, taken(sc))
  else:
    result = runAfter(r, req, dispatch(r, req))

proc routeGated*(r: Router; req: var Request): Response =
  ## `route` for a request the before-chain has already passed: dispatch
  ## and the after-chain. The connection driver runs the before-chain
  ## itself, ahead of the request body (see `hashi/http/server`).
  req.pathParams.setLen(0)
  result = runAfter(r, req, dispatchIn(r, req))

proc route*(r: Router; req: var Request): Response =
  ## `dispatchFull` for a request the caller owns: rather than copying the
  ## request to attach them, the matched route's params are stored in
  ## `req.pathParams`, and cleared first so a reused request carries none
  ## over. The connection driver serves each request this way.
  req.pathParams.setLen(0)
  let sc = runBefore(r, req)
  if sc.isSome:
    result = runAfter(r, req, taken(sc))
  else:
    result = runAfter(r, req, dispatchIn(r, req))
