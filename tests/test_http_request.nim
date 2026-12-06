## Unit tests for the HTTP/1.1 request-head parser (RFC 9112 §3, §5).
##
## Contract under test (parseRequestHead):
##   - psIncomplete until the terminating CRLFCRLF is present;
##   - then parse the request line + field block, returning psOk with the
##     filled Request (incl. headBytes), or psError if malformed/rejected.
##
## These are written against the stub (which always returns psError), so
## the psOk cases fail until the parser is implemented — that's the point
## (TDD: red before green).

{.feature: "assumeSync".}   # single-threaded: the test's own state, never touched by a worker
import std/[syncio, strutils, uri]
import hashi/http/request
import hashi/http/router
import testkit

const CRLF = "\r\n"

proc parse(data: string): (ParseStatus, Request) =
  var r = default(Request)
  let st = parseRequestHead(data, r)
  result = (st, r)

proc nameAt(r: Request; i: int): string =
  ## Bounds-safe header accessor: returns "" rather than indexing out of
  ## range, so a failing (red) test reports cleanly instead of crashing.
  result = if i < r.headers.len: r.headers[i].name else: ""

proc valueAt(r: Request; i: int): string =
  result = if i < r.headers.len: r.headers[i].value else: ""

# ── request line ──────────────────────────────────────────────────────
section "request line"

block:
  # HTTP/1.0 needs no Host, so this exercises the minimal no-header path.
  let (st, r) = parse("GET / HTTP/1.0" & CRLF & CRLF)
  check st == psOk, "minimal GET parses"
  check r.httpMethod == "GET", "method is GET"
  check r.target == "/", "target is /"
  check r.version == Http10, "version is HTTP/1.0"
  check r.headers.len == 0, "no headers"
  check r.headBytes == 18, "headBytes counts line + CRLFCRLF"

block:
  let (st, r) = parse("GET / HTTP/1.1" & CRLF & "Host: x" & CRLF & CRLF)
  check st == psOk, "minimal HTTP/1.1 request (with required Host) parses"
  check r.version == Http11, "version is HTTP/1.1"
  check r.headers.len == 1, "Host header present"

block:
  let (st, r) = parse("POST /a/b?c=1 HTTP/1.0" & CRLF & CRLF)
  check st == psOk, "POST with query parses"
  check r.httpMethod == "POST", "method is POST"
  check r.target == "/a/b?c=1", "target keeps query"
  check r.version == Http10, "version is HTTP/1.0"

# ── header fields ─────────────────────────────────────────────────────
section "header fields"

block:
  let (st, r) = parse(
    "GET / HTTP/1.1" & CRLF &
    "Host: example.com" & CRLF &
    "Accept: text/plain" & CRLF & CRLF)
  check st == psOk, "two headers parse"
  check r.headers.len == 2, "header count is 2"
  check nameAt(r, 0) == "Host", "first header name"
  check valueAt(r, 0) == "example.com", "first header value"
  check nameAt(r, 1) == "Accept", "second header name preserved in order"
  check valueAt(r, 1) == "text/plain", "second header value"

block:
  # RFC 9112 §5: OWS around the field value must be trimmed.
  let (st, r) = parse("GET / HTTP/1.1" & CRLF & "Host:   example.com   " & CRLF & CRLF)
  check st == psOk, "OWS header parses"
  check valueAt(r, 0) == "example.com", "leading/trailing OWS trimmed from value"

# ── incomplete (need more bytes) ──────────────────────────────────────
section "incomplete"

block:
  let (st, _) = parse("GET / HTTP/1.1")
  check st == psIncomplete, "bare request line (no CRLF) is incomplete"

block:
  let (st, _) = parse("GET / HTTP/1.1" & CRLF & "Host: x" & CRLF)
  check st == psIncomplete, "headers without terminating CRLFCRLF are incomplete"

# ── malformed / rejected (RFC 9112 §3, smuggling defenses §11) ─────────
section "rejected"

block:
  let (st, _) = parse("GET / HTTP/1.1 extra" & CRLF & CRLF)
  check st == psError, "extra token in request line rejected (smuggling defense)"

block:
  let (st, _) = parse("GET /" & CRLF & CRLF)
  check st == psError, "request line missing version rejected"

block:
  let (st, _) = parse("GET / HTTP/2.0" & CRLF & CRLF)
  check st == psError, "unsupported HTTP version rejected"

block:
  let (st, _) = parse("GET / HTAP/1.1" & CRLF & CRLF)
  check st == psError, "malformed version token rejected"

# Field-name must be a token (RFC 9110 §5.6.2: 1*tchar). Found by the
# differential fuzzer vs Mummy — hashi was accepting non-tchar field names.
block:
  let (st, _) = parse("GET / HTTP/1.1" & CRLF & "<: n" & CRLF & CRLF)
  check st == psError, "field-name with non-tchar '<' rejected"

block:
  let (st, _) = parse("GET / HTTP/1.1" & CRLF & "a(b: x" & CRLF & CRLF)
  check st == psError, "field-name with non-tchar '(' rejected"

block:
  let (st, _) = parse("GET / HTTP/1.1" & CRLF & "Host : x" & CRLF & CRLF)
  check st == psError, "whitespace before colon rejected (smuggling defense)"

block:
  # tchar specials must still be accepted as field-name characters. (Host last
  # so the weird header stays at index 0.)
  let (st, r) = parse("GET / HTTP/1.1" & CRLF & "X-Weird.Name`1!~: ok" & CRLF &
                      "Host: x" & CRLF & CRLF)
  check st == psOk, "valid tchar field-name accepted"
  check valueAt(r, 0) == "ok", "value parsed"

# Method must be a token too (RFC 9112 §3.1) — also found by the fuzzer.
block:
  let (st, _) = parse("GE\\T / HTTP/1.1" & CRLF & CRLF)
  check st == psError, "method with non-tchar '\\' rejected"

block:
  let (st, _) = parse("GE;T / HTTP/1.1" & CRLF & CRLF)
  check st == psError, "method with non-tchar ';' rejected"

block:
  let (st, r) = parse("PROPFIND / HTTP/1.1" & CRLF & "Host: x" & CRLF & CRLF)
  check st == psOk, "uncommon but valid token method accepted"
  check r.httpMethod == "PROPFIND", "method preserved"

# A field value holds no control byte but HTAB (RFC 9110 §5.5): CR, LF and
# NUL must be refused or replaced, and the parser refuses every one.
block:
  for bad in ["val\0ue", "val\rue", "val\nue", "abc\x07\x08f", "a\x1Fb", "a\x7Fb"]:
    let (st, _) = parse("GET / HTTP/1.1" & CRLF & "Host: x" & CRLF & "X-Test: " & bad & CRLF & CRLF)
    check st == psError, "a control byte in a field value rejected (" & $bad.len & " bytes)"
  let (st, r) = parse("GET / HTTP/1.1" & CRLF & "X-Test: a\tb \xE9\xFF" & CRLF & "Host: x" & CRLF & CRLF)
  check st == psOk and valueAt(r, 0) == "a\tb \xE9\xFF", "HTAB and obs-text in a field value kept"

# The asterisk form is the target of OPTIONS alone (RFC 9112 §3.2.4).
block:
  let (st, r) = parse("OPTIONS * HTTP/1.1" & CRLF & "Host: x" & CRLF & CRLF)
  check st == psOk and r.target == "*", "OPTIONS * accepted, its target kept"
  for bad in ["GET * HTTP/1.1", "OPTIONS ** HTTP/1.1", "OPTIONS *?a HTTP/1.1", "options * HTTP/1.1"]:
    let (st2, _) = parse(bad & CRLF & "Host: x" & CRLF & CRLF)
    check st2 == psError, "rejected: " & bad

# ── Host header (RFC 9112 §3.2) ────────────────────────────────────────
section "Host validation"

block:
  let (st, _) = parse("GET / HTTP/1.1" & CRLF & CRLF)
  check st == psError, "HTTP/1.1 without Host rejected (400)"

block:
  let (st, _) = parse("GET / HTTP/1.0" & CRLF & CRLF)
  check st == psOk, "HTTP/1.0 without Host accepted (Host not required)"

block:
  let (st, _) = parse("GET / HTTP/1.1" & CRLF & "Host: a" & CRLF & "Host: b" & CRLF & CRLF)
  check st == psError, "duplicate Host rejected (smuggling/ambiguity)"

block:
  let (st, _) = parse("GET / HTTP/1.0" & CRLF & "Host: a" & CRLF & "Host: b" & CRLF & CRLF)
  check st == psError, "duplicate Host rejected even on HTTP/1.0"

# The value is `uri-host [ ":" port ]` and nothing else.
block:
  for good in ["example.com", "example.com:8080", "127.0.0.1:8080", "[::1]", "[2001:db8::1]:443",
               "a_b.example", "host:", "xn--bcher-kva.example", "%41.example"]:
    let (st, _) = parse("GET / HTTP/1.1" & CRLF & "Host: " & good & CRLF & CRLF)
    check st == psOk, "Host accepted: " & good
  for bad in ["", "user@127.0.0.1:8080", "127.0.0.1:8080/path", "127.0.0.1:8080, other.example.com",
              "a,b", "a b", "example.com:80a", "example.com:80:81", "[::1", "[::1]x", "[]", "[::g]",
              "http://example.com", "a%zz", "a?b", "a#b"]:
    let (st, _) = parse("GET / HTTP/1.1" & CRLF & "Host: " & bad & CRLF & CRLF)
    check st == psError, "Host rejected: '" & bad & "'"
  let (st, _) = parse("GET / HTTP/1.0" & CRLF & "Host: a@b" & CRLF & CRLF)
  check st == psError, "an invalid Host rejected on HTTP/1.0 too"

# ── eqIgnoreCase: cmpIgnoreCase(a, b) == 0, rejecting on length first ──
var gSeed = 0x9E3779B9'u32
proc rnd(n: int): int =
  ## xorshift32: a fixed, reproducible sequence.
  gSeed = gSeed xor (gSeed shl 13)
  gSeed = gSeed xor (gSeed shr 17)
  gSeed = gSeed xor (gSeed shl 5)
  int(gSeed mod uint32(n))

proc word(n: int): string =
  const alphabet = "aAbB-zZ@[`{0"
  result = ""
  for i in 0 ..< n: result.add alphabet[rnd(alphabet.len)]

section "eqIgnoreCase agrees with cmpIgnoreCase"
block:
  var mismatches = 0
  for round in 0 ..< 4000:
    let a = word(rnd(6))
    # Half the pairs are `a` re-cased, so equal-length matches are common.
    var b = ""
    if rnd(2) == 0:
      for c in a: b.add (if rnd(2) == 0: toUpperAscii(c) else: toLowerAscii(c))
    else:
      b = word(rnd(6))
    if eqIgnoreCase(a, b) != (cmpIgnoreCase(a, b) == 0): inc mismatches
  check mismatches == 0, $mismatches & " mismatches in 4000 random pairs"
  check eqIgnoreCase("Content-Length", "content-length"), "names match across case"
  check not eqIgnoreCase("Host", "Hosts"), "a prefix is not a match"
  check not eqIgnoreCase("@", "`"), "only A-Z fold: '@' and '`' differ"

# ── clear and in-place parsing: a reused Request carries nothing over ──
section "a reused Request"

block:
  var r = default(Request)
  r.httpMethod = "POST"
  r.target = "/t"
  r.version = Http10
  r.headers = @[Header(name: "A", value: "1"), Header(name: "B", value: "2")]
  r.headBytes = 99
  r.body = "body"
  r.pathParams = @[PathParam(key: "id", val: "7")]
  r.remoteAddress = "10.0.0.1"
  r.startNanos = 5
  setAttr(r, "user", "u1")
  clear(r)
  check r.httpMethod == "" and r.target == "" and r.version == default(HttpVersion) and
        r.headers.len == 0 and r.headBytes == 0 and r.body == "" and
        r.pathParams.len == 0 and r.remoteAddress == "" and r.startNanos == 0 and
        r.attrs.len == 0,
    "clear leaves every field at its default"

# ── attributes: what middleware attaches to a request ──
section "request attributes"

block:
  var r = default(Request)
  check attr(r, "user") == "" and not hasAttr(r, "user"), "an attribute that was never set reads as empty"
  setAttr(r, "user", "u1")
  setAttr(r, "roles", "")
  check attr(r, "user") == "u1" and hasAttr(r, "user"), "a set attribute reads back"
  check attr(r, "roles") == "" and hasAttr(r, "roles"), "one set to the empty string is present"
  setAttr(r, "user", "u2")
  check attr(r, "user") == "u2" and r.attrs.len == 2, "setting a name again replaces its value"
  check not hasAttr(r, "User"), "names are case-sensitive"
  check parseRequestHead("GET / HTTP/1.1\r\nHost: h\r\nuser: forged\r\n\r\n", r) == psOk and
        attr(r, "user") == "u2" and header(r, "user") == "forged",
    "a header of the same name is not an attribute"

block:
  var r = default(Request)
  check parseRequestHead("GET /a HTTP/1.1\r\nHost: h\r\nX-One: 1\r\nX-Two: 2\r\n\r\n", r) == psOk,
    "a first request parses"
  clear(r)
  check parseRequestHead("GET /b HTTP/1.1\r\nHost: h\r\n\r\n", r) == psOk, "the next parses"
  check r.headers.len == 1 and nameAt(r, 0) == "Host" and r.target == "/b",
    "only the second request's headers remain"

# ── request-line splitting: exactly two single spaces, known versions ──
section "request-line edge cases"
block:
  const cases = [
    ("GET / HTTP/1.1", psOk, "GET", "/", Http11),
    ("GET / HTTP/1.0", psOk, "GET", "/", Http10),
    ("GET  / HTTP/1.1", psError, "", "", HttpUnknown),
    (" GET / HTTP/1.1", psError, "", "", HttpUnknown),
    ("GET / HTTP/1.1 ", psError, "", "", HttpUnknown),
    ("GET\t/ HTTP/1.1", psError, "", "", HttpUnknown),
    ("GET / HTTP/1.10", psError, "", "", HttpUnknown),
    ("GET / HTTP/1.", psError, "", "", HttpUnknown),
    ("GET / http/1.1", psError, "", "", HttpUnknown),
    ("GET  HTTP/1.1", psError, "", "", HttpUnknown),
    ("G@T / HTTP/1.1", psError, "", "", HttpUnknown),
    ("PROPFIND /a/b?c=d HTTP/1.1", psOk, "PROPFIND", "/a/b?c=d", Http11)]
  var wrong = 0
  for (line, want, meth, target, ver) in cases:
    let (st, r) = parse(line & "\r\nHost: h\r\n\r\n")
    if st != want or (st == psOk and (r.httpMethod != meth or r.target != target or r.version != ver)):
      inc wrong
      echo "  unexpected for '", line, "': ", st
  check wrong == 0, "every request line parses as RFC 9112 §3 says"

# ── request-target canonicalisation: one form for router, path() and checks ──
section "request-target canonicalisation"

proc hA(req: Request): Response {.nimcall, raises.} = newResponse(200, "a")
proc hUser(req: Request): Response {.nimcall, raises.} = newResponse(200, "user")
proc hStatic(req: Request): Response {.nimcall, raises.} = newResponse(200, "static")
proc hRoot(req: Request): Response {.nimcall, raises.} = newResponse(200, "root")

var canonRouter = default(Router)
canonRouter.get("/a", hA)              # 0
canonRouter.get("/users/:id", hUser)  # 1
canonRouter.get("/static/**", hStatic)  # 2
canonRouter.get("/", hRoot)             # 3

proc rawPathOf(t: string): string =
  let q = find(t, '?')
  result = if q < 0: t else: substr(t, 0, q - 1)

proc segmentsAgree(target, decodedPath: string): bool =
  ## The router's raw segments of `target`, each percent-decoded and joined
  ## with `/`, rebuild `decodedPath`; no segment is empty, a dot segment, or
  ## decodes to a `/`, NUL or `\`.
  let raw = rawPathOf(target)
  if find(raw, "//") >= 0: return false
  if raw.len > 1 and raw[raw.len - 1] == '/': return false
  var rebuilt = ""
  for seg in splitSegments(raw):
    var d = ""
    if not decodeUrl(toOpenArray(seg, 0, seg.len - 1), d): return false
    if d.len == 0 or d == "." or d == "..": return false
    if find(d, {'/', '\0', '\\'}) >= 0: return false
    rebuilt.add '/'
    rebuilt.add d
  if rebuilt.len == 0: rebuilt = "/"
  result = rebuilt == decodedPath

block:
  # (target, canonical target, path(), route index or -1, captured :id)
  const accepted = [
    ("/", "/", "/", 3, ""),
    ("/?x=1", "/?x=1", "/", 3, ""),
    ("/a", "/a", "/a", 0, ""),
    ("/a/", "/a", "/a", 0, ""),
    ("/a/?x", "/a?x", "/a", 0, ""),
    ("/users/X/", "/users/X", "/users/X", 1, "X"),
    ("/users/%58", "/users/X", "/users/X", 1, "X"),
    ("/static/", "/static", "/static", 2, ""),
    ("/static/x/y/", "/static/x/y", "/static/x/y", 2, ""),
    ("/%41", "/A", "/A", -1, ""),
    ("/%7e%2D%5f%2e%30", "/~-_.0", "/~-_.0", -1, ""),
    ("/a%2a", "/a%2A", "/a*", -1, ""),
    ("/%252e%252e", "/%252e%252e", "/%2e%2e", -1, ""),
    ("/a%20b", "/a%20b", "/a b", -1, ""),
    ("/a%c3%a9", "/a%C3%A9", "/a\xC3\xA9", -1, ""),
    ("/a?x=//y", "/a?x=//y", "/a", 0, ""),
    ("/a?q=\xC4\x81", "/a?q=\xC4\x81", "/a", 0, ""),
    ("/a?x=%zz/../", "/a?x=%zz/../", "/a", 0, ""),
    ("/..a", "/..a", "/..a", -1, ""),
    ("/a..", "/a..", "/a..", -1, ""),
    ("/...", "/...", "/...", -1, "")]
  var wrong = 0
  for (target, canon, wantPath, route, id) in accepted:
    let (st, r) = parse("GET " & target & " HTTP/1.1\r\nHost: h\r\n\r\n")
    if st != psOk:
      inc wrong
      echo "  rejected '", target, "': ", st
      continue
    if r.target != canon or path(r) != wantPath:
      inc wrong
      echo "  '", target, "' gave target '", r.target, "' path '", path(r), "'"
    var again = r.target
    if not canonicalTarget(again) or again != r.target:
      inc wrong
      echo "  not idempotent on '", r.target, "': '", again, "'"
    let m = matchRoute(canonRouter, "GET", r.target)
    let gotRoute = if m.found: m.idx else: -1
    if gotRoute != route:
      inc wrong
      echo "  '", target, "' routed to ", gotRoute, ", want ", route
    elif route == 1 and (m.params.len != 1 or m.params[0].val != id):
      inc wrong
      echo "  '", target, "' captured the wrong :id"
    if not segmentsAgree(r.target, path(r)):
      inc wrong
      echo "  router segments of '", r.target, "' disagree with path() '", path(r), "'"
  check wrong == 0, "every accepted target canonicalises, routes and decodes as one form"

block:
  const rejected = [
    "//a", "/a//b", "/a/b//", "//",
    "/a/%2F/b", "/a/%2f/b", "/a%2fb",
    "/a/./b", "/a/../b", "/a/.", "/a/..", "/a/../", "/a/./", "/.", "/..",
    "/%2e", "/.%2E/", "/%2e%2e/", "/a/%2E%2e",
    "/a%", "/a%2", "/a%2g", "/a%2?x", "/a%/2F",
    "/a/%7F", "/a/%00", "/a%1f", "/a%5c", "/a%5C",
    "/a\\b", "/a#b", "/a?b#c", "/a\x7Fb", "/a\tb", "/a\x01", "/a?b\x7F",
    "*", "http://h/a", "users/X", "?x",
    "/caf\xC3\xA9"]
  var wrong = 0
  for target in rejected:
    let (st, r) = parse("GET " & target & " HTTP/1.1\r\nHost: h\r\n\r\n")
    if st != psError:
      inc wrong
      echo "  accepted '", target, "' as '", r.target, "'"
  check wrong == 0, "every non-canonicalisable target is rejected (400)"

block:
  var t = "/a/%2a/"
  check canonicalTarget(t) and t == "/a/%2A", "canonicalTarget rewrites in place"
  var bad = "/a/../b"
  check not canonicalTarget(bad), "canonicalTarget refuses a dot segment"
  var empty = ""
  check not canonicalTarget(empty), "canonicalTarget refuses an empty target"

# ── head facts: what the header section says about the connection ──
section "head facts"
block:
  proc facts(fields: string; st: var ParseStatus; version = "HTTP/1.1"): HeadFacts =
    var r = default(Request)
    result = default(HeadFacts)
    st = parseRequestHead("POST /x " & version & CRLF & "Host: h" & CRLF & fields & CRLF, r, result)

  var st = psError
  var f = facts("", st)
  check st == psOk and f.framing.kind == bkNone and f.persistence == cpDefault and not f.upgrade,
    "no framing, Connection or Upgrade field: all defaults"
  f = facts("Content-Length: 12" & CRLF, st)
  check st == psOk and f.framing.kind == bkLength and f.framing.length == 12, "Content-Length"
  f = facts("transfer-encoding: Chunked" & CRLF, st)
  check st == psOk and f.framing.kind == bkChunked, "Transfer-Encoding: chunked, any case"
  f = facts("Content-Length: 1" & CRLF & "Transfer-Encoding: chunked" & CRLF, st)
  check st == psOk and f.framing.kind == bkError, "both framing fields is an error"
  f = facts("Content-Length: 1" & CRLF & "Content-Length: 1" & CRLF, st)
  check st == psOk and f.framing.kind == bkError, "a repeated Content-Length is an error"
  f = facts("Content-Length: 1x" & CRLF, st)
  check st == psOk and f.framing.kind == bkError, "a non-digit Content-Length is an error"
  for bad in ["005", "00", "0200"]:
    f = facts("Content-Length: " & bad & CRLF, st)
    check st == psOk and f.framing.kind == bkError, "a Content-Length with a leading zero is an error: " & bad
  f = facts("Content-Length: 0" & CRLF, st)
  check st == psOk and f.framing.kind != bkError, "a Content-Length of 0 is not"
  for bad in ["Content_Length: 99", "content_length: 1", "Transfer_Encoding: chunked", "TRANSFER_ENCODING: x"]:
    discard facts(bad & CRLF, st)
    check st == psError, "a framing field name spelt with an underscore is rejected: " & bad
  block:
    const head = "GET / HTTP/1.1\r\nHost: h\r\nX_Custom: 1\r\nX-Kept: 2\r\nContent_Type: x\r\n\r\n"
    var r = default(Request)
    var hf = default(HeadFacts)
    check parseRequestHead(head, r, hf) == psOk and r.headers.len == 2 and
          header(r, "X_Custom") == "" and header(r, "Content_Type") == "" and header(r, "X-Kept") == "2",
      "any other field whose name has an underscore is dropped"
    check parseRequestHead(head, r, hf, underscores = true) == psOk and r.headers.len == 4 and
          header(r, "X_Custom") == "1",
      "and kept when underscores are allowed"
    check parseRequestHead("GET / HTTP/1.1\r\nHost: h\r\nContent_Length: 1\r\n\r\n", r, hf, underscores = true) == psError,
      "the framing names are rejected even then"
    check parseRequestHead("GET / HTTP/1.1\r\nHost: h\r\nX_Bad: a\x00b\r\n\r\n", r, hf) == psError,
      "a dropped field is still held to the grammar"
  f = facts("Connection: close" & CRLF, st)
  check st == psOk and f.persistence == cpClose, "Connection: close"
  f = facts("CONNECTION: Keep-Alive" & CRLF, st)
  check st == psOk and f.persistence == cpKeepAlive, "Connection: keep-alive, any case"
  f = facts("Connection: Upgrade" & CRLF & "Connection: close" & CRLF, st)
  check st == psOk and f.persistence == cpClose, "close in a later Connection field"
  f = facts("Connection: keep-alive" & CRLF & "Connection: close" & CRLF, st)
  check st == psOk and f.persistence == cpClose, "close decides, whatever came before it"
  f = facts("Connection: close" & CRLF & "Connection: keep-alive" & CRLF, st)
  check st == psOk and f.persistence == cpClose, "or after it"
  f = facts("Connection: close, TE" & CRLF, st)
  check st == psOk and f.persistence == cpClose, "close as the first of several options"
  f = facts("Connection: TE ,\tCLOSE" & CRLF, st)
  check st == psOk and f.persistence == cpClose, "as the last, any case, with whitespace about it"
  f = facts("Connection: keep-alive, close" & CRLF, st)
  check st == psOk and f.persistence == cpClose, "close beside keep-alive in one field"
  f = facts("Connection: Upgrade, Keep-Alive" & CRLF, st)
  check st == psOk and f.persistence == cpKeepAlive, "keep-alive among other options"
  f = facts("Connection: closed, xclose, close-x,," & CRLF, st)
  check st == psOk and f.persistence == cpDefault, "an option that only contains close is not close"
  f = facts("User-Agent: x" & CRLF, st)
  check st == psOk and f.persistence == cpDefault and not f.upgrade,
    "a field as long as Connection is not Connection"
  f = facts("upgrade: websocket" & CRLF, st)
  check st == psOk and f.upgrade, "an Upgrade field, any case"
  check f.expect == exNone, "no Expect field"
  f = facts("eXpect: 100-Continue" & CRLF, st)
  check st == psOk and f.expect == exContinue, "Expect: 100-continue, any case"
  f = facts("Accept: text/plain" & CRLF, st)
  check st == psOk and f.expect == exNone, "a field as long as Expect is not Expect"
  f = facts("Expect: something-else" & CRLF, st)
  check st == psOk and f.expect == exOther, "an expectation that is not 100-continue"
  f = facts("Expect: 100-continue, something-else" & CRLF, st)
  check st == psOk and f.expect == exOther, "one beside 100-continue in the same field"
  f = facts("Expect: 100-continue" & CRLF & "Expect: something-else" & CRLF, st)
  check st == psOk and f.expect == exOther, "one in a second Expect field"
  f = facts("Expect: something-else" & CRLF & "Expect: 100-continue" & CRLF, st)
  check st == psOk and f.expect == exOther, "one in the first of two"
  f = facts("Expect: 100-continue , 100-continue" & CRLF, st)
  check st == psOk and f.expect == exContinue, "100-continue twice is 100-continue"
  var r0 = default(Request)
  st = parseRequestHead("GET / HTTP/1.0\r\nupgrade: websocket\r\n\r\n", r0, f)
  check st == psOk and not f.upgrade, "an Upgrade field in an HTTP/1.0 request is ignored"

  # A reused HeadFacts holds only the latest head's facts.
  var r = default(Request)
  var g = default(HeadFacts)
  check parseRequestHead("POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n" &
                         "Connection: close\r\nUpgrade: x\r\n\r\n", r, g) == psOk, "a first head"
  check parseRequestHead("GET / HTTP/1.1\r\nHost: h\r\n\r\n", r, g) == psOk, "a second head"
  check g.framing.kind == bkNone and g.persistence == cpDefault and not g.upgrade,
    "facts from the earlier head are gone"

finish()
