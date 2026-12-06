## HTTP/1.1 request parser (RFC 9112). Pure: bytes in, `Request` out — no
## I/O, no allocation policy, no connection state. The reactor feeds it a
## buffer; it reports how much it consumed, or that it needs more.
##
## Spec: RFC 9112 (HTTP/1.1 message syntax). Read before changing:
##   - §3   request line: method SP request-target SP HTTP-version CRLF
##   - §5   field lines: name ":" OWS field-value OWS CRLF
##   - §2.2 message framing; the head ends at the first CRLFCRLF
##
## `parseRequestHead` parses the head only: request line and fields. Body
## framing (Content-Length / Transfer-Encoding) and the request-smuggling
## checks of RFC 9112 §11.2 are `bodyFraming` and `decodeChunked`, below.
##
## Data layout is array-of-structs: `Request` is built once and handed to
## one handler, never bulk-iterated, so a struct-of-arrays layout would be
## premature here. The reactor's connection table is the hot, SoA-candidate
## structure, not this.

import std/[strutils, uri, times]
import hashi/buffer
import std/http/[httpdate, httpwire]

type
  HttpVersion* = enum
    HttpUnknown   ## Unset / not yet parsed.
    Http10        ## HTTP/1.0
    Http11        ## HTTP/1.1

  ParseStatus* = enum
    ## Result of `parseRequestHead` / `decodeChunked`.
    psError       ## Malformed or rejected; the connection must close.
    psIncomplete  ## No CRLFCRLF yet; read more bytes and retry.
    psOk          ## Complete request head parsed; `req` is filled.

  Header* = object
    ## One field line.
    name*: string   ## Field name as received; compare case-insensitively.
    value*: string  ## Field value with surrounding OWS trimmed.

  PathParam* = object
    ## A named path-segment capture (e.g. `:id` in `/users/:id`). Filled by the
    ## router on a match and read by the handler via `pathParam`.
    key*: string
    val*: string

  QueryParam* = object
    ## One decoded `key=value` pair from a query string.
    key*: string
    val*: string

  Request* = object
    ## A parsed HTTP request, as handed to a `Handler`.
    httpMethod*: string      ## e.g. "GET" (token, case-sensitive per spec).
    target*: string          ## The request-target, in the origin-form
                             ## `canonicalTarget` produces.
    version*: HttpVersion
    headers*: seq[Header]
    headBytes*: int          ## Bytes consumed: request-line + fields + CRLFCRLF.
    body*: string            ## Decoded message body (Content-Length or chunked).
    pathParams*: seq[PathParam]  ## Router-captured `:name` segments; see `pathParam`.
    remoteAddress*: string   ## Client IP (dotted-quad or IPv6); set by the server.
    startNanos*: int64       ## Monotonic request-start instant (`getMonoTime().ticks`),
                             ## stamped by the driver before dispatch. Per-request,
                             ## so it survives a `.passive` suspension via the CPS
                             ## continuation: after-middleware can measure latency
                             ## without a threadvar a concurrent request would clobber.
    attrs*: seq[Header]      ## What the application attached to this request with
                             ## `setAttr`. Never filled from what the client sent.

  BodyKind* = enum
    bkNone        ## No body (no Content-Length, no Transfer-Encoding).
    bkLength      ## Content-Length framing; `length` bytes follow the head.
    bkChunked     ## Transfer-Encoding: chunked.
    bkError       ## Ambiguous or illegal framing; reject (smuggling defense).

  BodyInfo* = object
    ## Result of `bodyFraming`.
    kind*: BodyKind
    length*: int             ## Valid when `kind == bkLength`.

  Persistence* = enum
    ## What a request's `Connection` fields ask of the connection.
    cpDefault     ## Nothing decisive; the HTTP version's default applies.
    cpClose       ## `close` is among their options.
    cpKeepAlive   ## `keep-alive` is, and `close` is not.

  Expectation* = enum
    ## What a request's `Expect` fields ask (RFC 9110 §10.1.1).
    exNone        ## Nothing.
    exContinue    ## `100-continue`, and nothing else.
    exOther       ## Something other than `100-continue`, with it or without.

  HeadFacts* = object
    ## What a request's header section says about the connection, gathered
    ## by `parseRequestHead` as it reads the fields.
    framing*: BodyInfo         ## What `bodyFraming` reports for the request.
    persistence*: Persistence  ## From the options of every `Connection` field.
    upgrade*: bool             ## An `Upgrade` field is present, in an HTTP/1.1 request.
    expect*: Expectation       ## From the members of every `Expect` field.

  Response* = object
    ## A response message, built by a `Handler` and turned into wire bytes by
    ## `serialize`. Lives in this module beside `Request` so a handler needs
    ## only one import.
    status*: int             ## Status code, e.g. 200.
    reason*: string          ## Reason phrase, e.g. "OK".
    headers*: seq[Header]    ## Response field lines, in order.
    body*: string            ## Response body.

const MaxRequestHead* = 64 * 1024
  ## Largest accepted request head (request-line + field block, up to and
  ## including the terminating CRLFCRLF). The connection driver answers 431
  ## and closes when it buffers this many bytes without completing a head, or
  ## when a complete head is longer than this — a header-flood guard. The
  ## default for `ServerConfig.maxRequestHead`, which the driver enforces.

const MaxBodySize* = 64 * 1024 * 1024
  ## Largest accepted request body — for Content-Length *and* the assembled
  ## chunked body. A DoS guard mirroring the WebSocket layer's
  ## MaxWsPayload/MaxWsMessage. A Content-Length above this is rejected by the
  ## driver (413); a chunk-size or cumulative chunked body above this is
  ## rejected here in `decodeChunked` (psError, with `ChunkProgress.overLimit`
  ## set where there is one → the driver replies 413) *before*
  ## any allocation or `dataStart + size` arithmetic. A chunk-size no integer
  ## holds is rejected as malformed (the driver replies 400).

proc isOWS(c: char): bool =
  ## RFC 9110 OWS: optional whitespace = space or horizontal tab.
  result = c == ' ' or c == '\t'

proc versionAt(data: string; a, b: int): HttpVersion =
  ## Map the HTTP-version token `data[a ..< b]` to the supported set;
  ## HttpUnknown if not.
  result = HttpUnknown
  if b - a == 8 and data[a] == 'H' and data[a+1] == 'T' and data[a+2] == 'T' and
      data[a+3] == 'P' and data[a+4] == '/' and data[a+5] == '1' and data[a+6] == '.':
    if data[a+7] == '1': result = Http11
    elif data[a+7] == '0': result = Http10

const
  Tchars = {'a'..'z', 'A'..'Z', '0'..'9', '!', '#', '$', '%', '&', '\'', '*', '+', '-',
            '.', '^', '_', '`', '|', '~'}
    ## RFC 9110 §5.6.2 token characters: ALPHA / DIGIT / "!#$%&'*+-.^_`|~".
  ValueCtls = {'\x00'..'\x08', '\x0A'..'\x1F', '\x7F'}
    ## The control bytes a field value may not hold (RFC 9110 §5.5): every
    ## one but HTAB.
  RegNameChars = {'a'..'z', 'A'..'Z', '0'..'9', '-', '.', '_', '~',
                  '!', '$', '&', '\'', '(', ')', '*', '+', ';', '='}
    ## The bytes of a reg-name (RFC 3986 §3.2.2) other than those of a
    ## percent-encoding: unreserved and sub-delims, less the comma.

proc isTchar(c: char): bool {.inline.} =
  ## Whether `c` is a token character. A set test, so no branch depends on
  ## which character it is.
  result = c in Tchars

type
  Bytes = ptr UncheckedArray[char]
    ## The bytes of a string that outlives the view and is not written
    ## meanwhile (`readRawData`). Indexing is unchecked: every routine that
    ## takes one states the range it may read.

  FieldSpan = object
    ## Where the parts of one field line lie; see `scanField`.
    colon: int          ## the colon that ends the field name
    vs, ve: int         ## the field value, trimmed: bytes `vs ..< ve`
    stop: int           ## where the scan ended
    underscore: bool    ## the field name holds an underscore

proc isTokenAt(data: string; a, b: int): bool =
  ## Whether `data[a ..< b]` is a token. RFC 9110 §5.6.2: token = 1*tchar
  ## (non-empty).
  if b <= a: return false
  for i in a ..< b:
    if not isTchar(data[i]): return false
  result = true

proc scanField(p: Bytes; a, hi: int; f: var FieldSpan): bool =
  ## Read one field line from `p[a]`, never reading at or past `p[hi]`;
  ## the caller guarantees `0 <= a <= hi` and that `hi` bytes are there.
  ## RFC 9112 §5: `field-name ":" OWS field-value OWS`, where field-name is
  ## a token (RFC 9110 §5.6.2: 1*tchar), so no whitespace (smuggling
  ## defense) and no other non-tchar byte comes before the colon. False
  ## when the name is no token or no colon follows it.
  ##
  ## The value runs to `f.stop`: the first control byte other than HTAB
  ## (RFC 9110 §5.5 allows a value no other), or `hi`. The caller decides
  ## whether the line may end there.
  var i = a
  var underscore = false
  while i < hi and isTchar(p[i]):
    if p[i] == '_': underscore = true
    inc i
  if i == a or i >= hi or p[i] != ':':
    return false                      # empty name, non-token byte, or no colon
  f.colon = i
  inc i
  while i < hi and isOWS(p[i]): inc i
  f.vs = i
  var ve = i
  while i < hi:
    let c = p[i]
    if c in ValueCtls: break
    inc i
    if c != ' ' and c != '\t': ve = i
  f.ve = ve
  f.stop = i
  f.underscore = underscore
  result = true

proc eqIgnoreCase*(a, b: string): bool =
  ## `cmpIgnoreCase(a, b) == 0`: equal up to ASCII case, which is how field
  ## names and tokens compare. Strings of different length differ at once.
  if a.len != b.len: return false
  for i in 0 ..< a.len:
    if a[i] != b[i] and toLowerAscii(a[i]) != toLowerAscii(b[i]): return false
  result = true

proc parseField(data: string; a: Natural; b: int; h: var Header): bool =
  ## Parse the field line `data[a ..< b]` (see `scanField`): a field name
  ## that is a token, and a value holding no control byte but HTAB, so no
  ## NUL and no bare CR or LF. Returns false on a malformed line.
  result = false
  if b > data.len or b <= a: return
  var f = default(FieldSpan)
  if scanField(cast[Bytes](readRawData(data, 0)), a, b, f) and f.stop == b:
    h = Header(name: substr(data, a, f.colon - 1), value: substr(data, f.vs, f.ve - 1))
    result = true

proc clear*(req: var Request) =
  ## Reset `req` to `default(Request)` for the next request on a connection,
  ## keeping the storage `headers` has grown so that parsing refills it
  ## rather than allocating again.
  var keep = move req.headers
  req = default(Request)
  keep.setLen(0)
  req.headers = move keep

proc hexDigit(c: char): int =
  ## The value of hex digit `c`, or -1.
  if c >= '0' and c <= '9': result = ord(c) - ord('0')
  elif c >= 'a' and c <= 'f': result = ord(c) - ord('a') + 10
  elif c >= 'A' and c <= 'F': result = ord(c) - ord('A') + 10
  else: result = -1

proc isUnreserved(c: char): bool =
  ## RFC 3986 §2.3 unreserved: ALPHA / DIGIT / "-" / "." / "_" / "~".
  result = (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or
           (c >= '0' and c <= '9') or c == '-' or c == '.' or c == '_' or c == '~'

proc hostOk(p: Bytes; a, b: int): bool =
  ## Whether `p[a ..< b]`, which the caller guarantees is there, is a Host
  ## field value (RFC 9110 §7.2): `uri-host [ ":" port ]`
  ## with a non-empty host, which an "http" URI requires (§4.2.1). The host
  ## is an IP-literal in brackets, or unreserved, percent-encoded and
  ## sub-delim bytes; a comma, though a sub-delim, is refused, since it
  ## reads as a list of hosts. So no userinfo, path, query or whitespace.
  var i = a
  if a < b and p[a] == '[':
    i = a + 1
    while i < b and p[i] != ']':
      let c = p[i]
      if hexDigit(c) < 0 and c != ':' and c != '.': return false
      inc i
    if i >= b or i == a + 1: return false   # unclosed, or empty brackets
    inc i
  else:
    while i < b and p[i] != ':':
      if p[i] notin RegNameChars:
        if p[i] != '%' or i + 2 >= b or hexDigit(p[i+1]) < 0 or hexDigit(p[i+2]) < 0:
          return false
        i = i + 2
      inc i
    if i == a: return false                 # empty host
  if i < b:
    if p[i] != ':': return false
    inc i
    while i < b:
      if p[i] < '0' or p[i] > '9': return false
      inc i
  result = true

proc canonicalTarget*(target: var string): bool =
  ## Validate request-target `target` and rewrite it in place to its single
  ## canonical form, or return false to reject it (the server answers 400).
  ## The path `P` is the target up to the first `?`; the query `Q` is the rest,
  ## from the `?` on.
  ##
  ## - The target must start with `/` (origin-form). The asterisk form
  ##   (which `parseRequestHead` accepts for OPTIONS without calling this)
  ##   and, deliberately, the absolute form of RFC 9112 §3.2.2 are rejected.
  ## - `P` bytes are 0x21..0x7E except `#` and `\`; `Q` bytes are 0x21..0x7E
  ##   or 0x80..0xFF except `#`.
  ## - `P` of exactly `/` is kept. One trailing `/` after a non-empty segment
  ##   is dropped (`/a/?x` → `/a?x`). Any other empty segment is rejected.
  ## - Every `%` in `P` must be followed by two hex digits. An escaped
  ##   unreserved byte (RFC 3986 §6.2.2.2) is decoded (`%41` → `A`); an
  ##   escaped `/`, `\`, control byte (< 0x20) or 0x7F is rejected; any other
  ##   escape is kept with its hex digits uppercased (`%2a` → `%2A`).
  ## - After that decoding, a segment of exactly `.` or `..` is rejected, so
  ##   `%2e` and `.%2E` count as dot segments.
  ## - `Q` is only checked, never decoded or rewritten.
  ##
  ## For an accepted target, the router's `/`-separated segments of `P`
  ## percent-decode one-to-one to the segments of `path()`: none is empty or a
  ## dot segment, and none decodes to a `/`, NUL or `\`. Double encoding is
  ## left alone (`%252e` stays, and decodes to `%2e`). The function is
  ## idempotent. Its output is the precondition for `matchRoute` and `path()`:
  ## `parseRequestHead` applies it, and a `Request` built any other way must
  ## pass its target through it first.
  let n = target.len
  if n == 0 or target[0] != '/': return false
  # Until `dirty`, the output is `target[0 ..< i]` and nothing is copied; the
  # first rewrite copies that prefix into `o`, and the rest is built there.
  var o = ""
  var dirty = false
  var segLen = 0        # output bytes in the current segment
  var segDots = 0       # how many of them are '.'
  var i = 1
  while i < n and target[i] != '?':
    let c = target[i]
    if c == '/':
      if segLen == 0: return false                       # empty segment
      if segLen == segDots and segLen <= 2: return false  # dot segment
      if dirty: o.add c
      segLen = 0
      segDots = 0
      i = i + 1
    elif c == '%':
      if i + 2 >= n: return false
      let h1 = target[i + 1]
      let h2 = target[i + 2]
      let hi = hexDigit(h1)
      let lo = hexDigit(h2)
      if hi < 0 or lo < 0: return false
      let b = char(hi * 16 + lo)
      if b == '/' or b == '\\' or b < ' ' or b == '\x7F': return false
      let lower = (h1 >= 'a' and h1 <= 'f') or (h2 >= 'a' and h2 <= 'f')
      if not dirty and (lower or isUnreserved(b)):
        o = newStringOfCap(n)
        appendBytes(o, readRawData(target, 0), i)
        dirty = true
      if isUnreserved(b):
        o.add b
        if b == '.': segDots = segDots + 1
      elif dirty:
        o.add '%'
        o.add toUpperAscii(h1)
        o.add toUpperAscii(h2)
      segLen = segLen + 1
      i = i + 3
    elif c < '!' or c > '~' or c == '#' or c == '\\':
      return false
    else:
      if dirty: o.add c
      if c == '.': segDots = segDots + 1
      segLen = segLen + 1
      i = i + 1
  let pe = i
  if segLen == segDots and segLen > 0 and segLen <= 2: return false  # dot segment
  if segLen == 0 and pe > 1:
    # P ends in one '/' after a non-empty segment (a second one was refused
    # above): drop it.
    if dirty: o.setLen(o.len - 1)
    else:
      o = newStringOfCap(n)
      appendBytes(o, readRawData(target, 0), pe - 1)
      dirty = true
  while i < n:
    let c = target[i]
    if c < '!' or c == '\x7F' or c == '#': return false
    i = i + 1
  if dirty:
    if n > pe: appendBytes(o, readRawData(target, pe), n - pe)
    target = move o
  result = true

proc parseContentLength(s: string): int =
  ## ASCII digits only — no sign, no spaces, no comma-lists, and no leading
  ## zero, which a parser reading octal would count differently. Returns -1
  ## on anything invalid (incl. empty), and on absurd lengths (>18 digits)
  ## to avoid int overflow.
  if s.len == 0 or s.len > 18 or (s.len > 1 and s[0] == '0'):
    return -1
  var n = 0
  for c in s:
    if c < '0' or c > '9':
      return -1
    n = n * 10 + (c.ord - '0'.ord)
  result = n

type
  FramingFields = object
    ## The Content-Length and Transfer-Encoding fields seen so far.
    clCount, clValue, teCount: int
    teChunked, teOther: bool

proc note(f: var FramingFields; h: Header) =
  ## Count `h` if it is a framing field.
  if h.name.len == 14:
    if eqIgnoreCase(h.name, "Content-Length"):
      inc f.clCount
      f.clValue = parseContentLength(h.value)
  elif h.name.len == 17:
    if eqIgnoreCase(h.name, "Transfer-Encoding"):
      inc f.teCount
      if eqIgnoreCase(h.value, "chunked"):
        f.teChunked = true
      else:
        f.teOther = true

proc nextMember(value: string; at: var int; m: var (int, int)): bool =
  ## The next non-empty member of the comma-separated list `value` from
  ## `at` on (RFC 9110 §5.6.1): `m` becomes where it starts and where it
  ## ends, without the whitespace about it, and `at` moves past it. False
  ## when there is none.
  result = false
  while not result and at < value.len:
    var a = at
    while a < value.len and (value[a] == ' ' or value[a] == '\t'): inc a
    var b = a
    while b < value.len and value[b] != ',': inc b
    at = b + 1
    while b > a and (value[b - 1] == ' ' or value[b - 1] == '\t'): dec b
    if b > a:
      m = (a, b)
      result = true

proc memberIs(value: string; m: (int, int); want: string): bool =
  ## Whether the member `m` of `value` is `want`, which is in lower case,
  ## without regard to case.
  result = m[1] - m[0] == want.len
  if result:
    for i in 0 ..< want.len:
      if toLowerAscii(value[m[0] + i]) != want[i]: return false

proc framingLookalike(name: string): bool =
  ## Whether `name` is Content-Length or Transfer-Encoding spelt with an
  ## underscore for the hyphen. It is a valid field name and frames
  ## nothing here, but software that maps the two characters to one (CGI
  ## variables do) would read it as the framing field.
  result = false
  let want = if name.len == 14: "content-length" else: "transfer-encoding"
  if name.len == want.len:
    var underscore = false
    for i in 0 ..< name.len:
      if name[i] == '_' and want[i] == '-': underscore = true
      elif toLowerAscii(name[i]) != want[i]: return false
    result = underscore

proc framing(f: FramingFields): BodyInfo =
  ## The framing the noted fields give; see `bodyFraming`.
  # CL and TE together, or either appearing more than once: ambiguous → reject.
  if f.clCount > 0 and f.teCount > 0:
    return BodyInfo(kind: bkError, length: 0)
  if f.teCount > 0:
    if f.teCount == 1 and f.teChunked and not f.teOther:
      return BodyInfo(kind: bkChunked, length: 0)
    return BodyInfo(kind: bkError, length: 0)
  if f.clCount > 1:
    return BodyInfo(kind: bkError, length: 0)
  if f.clCount == 1:
    if f.clValue < 0:
      return BodyInfo(kind: bkError, length: 0)
    return BodyInfo(kind: bkLength, length: f.clValue)
  result = BodyInfo(kind: bkNone, length: 0)

proc parseRequestHead*(data: string; req: var Request; facts: var HeadFacts;
                       underscores = false): ParseStatus =
  ## Parse the request line and field block from the front of `data`.
  ##
  ## Returns `psOk` and fills `req` (including `headBytes`, the length of
  ## the consumed head up to and including the terminating CRLFCRLF) when
  ## the full head is present; `psIncomplete` if the terminating CRLFCRLF
  ## has not arrived yet; `psError` if the bytes seen so far are already
  ## invalid (bad method/target/version, malformed field line, etc.). On
  ## `psError`, `req.headers` may hold the fields parsed before the error.
  ## `req.target` is the target in `canonicalTarget` form; a target it
  ## rejects is `psError`. The one exception is `*`, kept as it is for an
  ## OPTIONS request and `psError` for any other method. `facts` is reset, and on `psOk` describes this
  ## head's fields.
  ##
  ## A field whose name holds an underscore is checked like any other and
  ## then left out of `req.headers`, unless `underscores` is set: the name
  ## is a valid token, but software that maps a header to a variable (CGI
  ## does) cannot tell `X_Name` from `X-Name`, so one could stand in for a
  ## header a proxy in front has removed or set. `Content_Length` and
  ## `Transfer_Encoding` are `psError` either way.
  result = psError
  facts = default(HeadFacts)

  let headEnd = findCrlfCrlf(data, 0)
  if headEnd < 0:
    return psIncomplete               # no CRLFCRLF yet — caller reads more

  # `data` holds `headEnd + 4` bytes and is not written here: `p` reads
  # below index `headEnd + 4` only.
  let p = cast[Bytes](readRawData(data, 0))

  # Request line: method SP request-target SP HTTP-version (§3).
  let lineEnd = findCrlf(data, 0, headEnd + 1)
  if lineEnd < 0:
    return psError
  # Exactly two single SPs split the three tokens; any other count (extra
  # token, missing version, embedded space) is rejected — also a request-
  # smuggling defense (RFC 9112 §11).
  var sp1 = -1
  var sp2 = -1
  var spCount = 0
  for i in 0 ..< lineEnd:
    if p[i] == ' ':
      inc spCount
      if sp1 < 0: sp1 = i
      elif sp2 < 0: sp2 = i
  if spCount != 2:
    return psError
  let version = versionAt(data, sp2 + 1, lineEnd)
  if not isTokenAt(data, 0, sp1) or version == HttpUnknown:
    return psError                     # method must be a token (§3.1)
  var target = substr(data, sp1 + 1, sp2 - 1)
  if target == "*":
    # The asterisk form asks about the server as a whole, and only OPTIONS
    # may use it (§3.2.4).
    if sp1 != 7 or not startsWith(data, "OPTIONS"): return psError
  elif not canonicalTarget(target):
    return psError                     # see `canonicalTarget`

  # Field block: lines between the request line and the CRLFCRLF (§5),
  # parsed into `req.headers` in place so a reused request keeps its storage.
  # Each line is read once, and ends at a CRLF or at the end of the block.
  req.headers.setLen(0)
  var hostCount = 0
  var fr = default(FramingFields)
  var pos = lineEnd + 2
  var f = default(FieldSpan)
  while pos < headEnd:
    if not scanField(p, pos, headEnd, f):
      return psError
    if f.stop < headEnd and (p[f.stop] != '\r' or p[f.stop + 1] != '\n'):
      return psError                   # a control byte in the field value
    var h = Header(name: substr(data, pos, f.colon - 1), value: substr(data, f.vs, f.ve - 1))
    case f.colon - pos
    of 4:
      if eqIgnoreCase(h.name, "Host"):
        inc hostCount
        if not hostOk(p, f.vs, f.ve): return psError
    of 6:
      if eqIgnoreCase(h.name, "Expect"):
        var m = (0, 0)
        var at = 0
        while nextMember(h.value, at, m):
          if not memberIs(h.value, m, "100-continue"): facts.expect = exOther
          elif facts.expect == exNone: facts.expect = exContinue
    of 7:
      if eqIgnoreCase(h.name, "Upgrade"): facts.upgrade = true
    of 10:
      if facts.persistence != cpClose and eqIgnoreCase(h.name, "Connection"):
        var m = (0, 0)
        var at = 0
        while nextMember(h.value, at, m):
          if memberIs(h.value, m, "close"): facts.persistence = cpClose
          elif memberIs(h.value, m, "keep-alive") and facts.persistence == cpDefault:
            facts.persistence = cpKeepAlive
    of 14, 17:
      if framingLookalike(h.name): return psError
      note(fr, h)
    else: discard
    if underscores or not f.underscore: req.headers.add h
    pos = f.stop + 2

  # Host (RFC 9112 §3.2): an HTTP/1.1 request must carry exactly one; more
  # than one is invalid — a request-routing ambiguity / smuggling vector.
  # A value that is no `uri-host [ ":" port ]` was refused above.
  if hostCount > 1: return psError
  if version == Http11 and hostCount == 0: return psError

  if version == Http10: facts.upgrade = false   # ignored (RFC 9110 §7.8)
  req.httpMethod = substr(data, 0, sp1 - 1)
  req.target = target
  req.version = version
  req.headBytes = headEnd + 4
  facts.framing = framing(fr)
  result = psOk

proc parseRequestHead*(data: string; req: var Request): ParseStatus =
  ## `parseRequestHead` without the facts.
  var facts = default(HeadFacts)
  result = parseRequestHead(data, req, facts)

const CRLF = "\r\n"

proc pathParam*(req: Request; key: string): string =
  ## The captured value for a named path segment (`:key`), or "" if absent.
  ## Case-sensitive on `key` (it's the literal name from the route pattern).
  result = ""
  for p in req.pathParams:
    if p.key == key: return p.val

proc rawPath(target: string): string =
  ## The request-target up to the first `?`.
  let q = find(target, '?')
  result = if q < 0: target else: substr(target, 0, q - 1)

proc path*(req: Request): string =
  ## The percent-decoded path (query string stripped). `/a%20b?x=1` → `/a b`.
  ## A malformed escape (`%` not followed by two hex digits) is not a URI
  ## and decodes to ""; `+` stays literal, as it is in a path. For a parsed
  ## request the target is in `canonicalTarget` form, so this agrees segment
  ## for segment with the segments the router matched.
  result = ""
  discard decodeUrl(rawPath(req.target), result)

proc query*(req: Request): string =
  ## The raw query string (after `?`), undecoded. "" if none.
  let q = find(req.target, '?')
  result = if q < 0: "" else: substr(req.target, q + 1)

proc queryParams*(req: Request): seq[QueryParam] =
  ## The query's `key=value` pairs, each side percent-decoded with `+` as a
  ## space (`std/uri.decodeQuery`): a bare key has an empty value, empty
  ## pairs are dropped, a pair with a malformed escape is skipped, and
  ## repeated keys are kept in order.
  result = @[]
  for (k, v) in decodeQuery(query(req)):
    result.add QueryParam(key: k, val: v)

proc queryParam*(req: Request; key: string): string =
  ## First value for query key `key`, or "" if absent.
  result = ""
  for (k, v) in decodeQuery(query(req)):
    if k == key: return v

proc header*(req: Request; name: string): string =
  ## First header value for `name` (case-insensitive), or "" if absent.
  result = ""
  for h in req.headers:
    if eqIgnoreCase(h.name, name): return h.value

proc setAttr*(req: var Request; name, value: string) =
  ## Attach `value` to this request under `name`, replacing what `name`
  ## held. For a passive before-middleware to hand what it resolved (the
  ## signed-in user, a tenant) to the middleware and handler that follow.
  ## The attribute lives as long as the request: every handler of this
  ## request sees it, whichever worker runs it, and no other request does.
  for a in mitems(req.attrs):
    if a.name == name:
      a.value = value
      return
  req.attrs.add Header(name: name, value: value)

proc attr*(req: Request; name: string): string =
  ## The attribute `name` (case-sensitive), or "" when it was not set.
  result = ""
  for a in req.attrs:
    if a.name == name: return a.value

proc hasAttr*(req: Request; name: string): bool =
  ## Whether the attribute `name` was set, to any value.
  result = false
  for a in req.attrs:
    if a.name == name: return true

proc headers*(req: Request; name: string): seq[string] =
  ## All header values for `name` (case-insensitive), in received order.
  result = @[]
  for h in req.headers:
    if eqIgnoreCase(h.name, name): result.add h.value

proc hasHeader*(req: Request; name: string): bool =
  ## Whether a header named `name` (case-insensitive) is present.
  result = false
  for h in req.headers:
    if eqIgnoreCase(h.name, name): return true

proc newResponse*(status: int; body = ""): Response =
  ## A response with the conventional reason phrase for `status` and no
  ## headers.
  result = default(Response)
  result.status = status
  result.reason = reasonPhrase(status)
  result.body = body

proc isBodylessStatus(status: int): bool =
  ## RFC 9110 §6.4.1 / §15.3.5 / §15.4.5: 1xx, 204 and 304 never carry a
  ## message body (and so must not get a fabricated Content-Length).
  result = (status >= 100 and status < 200) or status == 204 or status == 304

proc sanitizeFieldText(s: string): string =
  ## Strip CR/LF from a field name or value — a response-splitting guard at
  ## the handler seam (RFC 9110 §5.5: field values are visible-ASCII + OWS,
  ## never CR/LF). Without this, attacker-influenced header data could inject
  ## extra header lines or a body.
  result = ""
  for c in s:
    if c != '\r' and c != '\n':
      result.add c

var tClockTime {.threadvar.}: Time
var tClockFrom {.threadvar.}: int64
var tClockUntil {.threadvar.}: int64

proc dateClock*(monoNanos: int64): Time =
  ## The wall-clock time for the `Date` of a response to a request that
  ## began at the monotonic instant `monoNanos` (`Request.startNanos`).
  ## The clock is read once for each second and thread: within the second
  ## of the last reading, that reading is the answer, which names the same
  ## HTTP-date. With `monoNanos` 0 the clock is read. The instant is the
  ## request's start, so the `Date` of a response a handler took seconds
  ## over is early by that long.
  if monoNanos <= 0'i64 or monoNanos < tClockFrom or monoNanos >= tClockUntil:
    tClockTime = getTime()
    tClockFrom = monoNanos
    tClockUntil = if monoNanos <= 0'i64: 0'i64
                  else: monoNanos + 1_000_000_000'i64 - int64(tClockTime.nanosecond)
  result = tClockTime

var tDateSec {.threadvar.}: int64
var tDateLine {.threadvar.}: string
  ## This thread's last `Date` field line and the second it is for: an
  ## HTTP-date has one-second resolution, so the line is formatted once a
  ## second per thread rather than per response.

const HeadCap* = 4096
  ## The largest response head `serializeHead` writes in place.

type
  HeadBuf* = object
    ## A response head written into fixed storage by `serializeHead`, so a
    ## connection can reuse one buffer for every response instead of
    ## building a string each time. `data[0 ..< len]` is the head.
    data*: array[HeadCap, char]
    len*: int
    full: bool                 ## something did not fit

proc add(b: var HeadBuf; s: string) =
  if b.full: return
  if b.len + s.len > HeadCap:
    b.full = true
    return
  copyOut(addr b.data[b.len], s, 0, s.len)
  b.len = b.len + s.len

proc add(b: var HeadBuf; c: char) =
  if b.full: return
  if b.len >= HeadCap:
    b.full = true
    return
  b.data[b.len] = c
  b.len = b.len + 1

template addDecimal(w: untyped; n: int) {.untyped.} =
  ## Append the decimal digits of `n` >= 0, without an intermediate string.
  var digits {.noinit.}: array[20, char]
  var k = 0
  var x = n
  while true:
    digits[k] = char(ord('0') + x mod 10)
    k = k + 1
    x = x div 10
    if x == 0: break
  while k > 0:
    k = k - 1
    w.add digits[k]

template addDateLine(w: untyped; now: Time) {.untyped.} =
  ## Append `Date: <IMF-fixdate of now>` CRLF.
  let sec = now.toUnix
  if tDateLine.len == 0 or sec != tDateSec:
    tDateLine = "Date: " & formatHttpDate(now) & CRLF
    tDateSec = sec
  w.add tDateLine

template addFieldText(w: untyped; t: string) {.untyped.} =
  ## Append `t` through `sanitizeFieldText`'s guard, copying it whole when
  ## there is no CR or LF to strip.
  if find(t, {'\r', '\n'}) < 0: w.add t
  else: w.add sanitizeFieldText(t)

proc sendsBody*(resp: Response; httpMethod: string): bool =
  ## Whether `resp.body` follows the head on the wire: not for a 1xx, 204 or
  ## 304 response, nor for a response to HEAD.
  not isBodylessStatus(resp.status) and httpMethod != "HEAD"

template writeHead(w: untyped; resp: Response; now: Time; withDate, closing: bool) {.untyped.} =
  ## The status-line and field lines of `resp`, then the terminating CRLF.
  ## See `serialize` for what is added and why.
  let bodyless = isBodylessStatus(resp.status)
  w.add "HTTP/1.1 "
  w.addDecimal resp.status
  w.add ' '
  w.add resp.reason
  w.add CRLF
  var hasCL = false
  var hasDate = false
  var hasServer = false
  var hasConn = false
  for h in resp.headers:
    if eqIgnoreCase(h.name, "Content-Length"): hasCL = true
    if eqIgnoreCase(h.name, "Date"): hasDate = true
    if eqIgnoreCase(h.name, "Server"): hasServer = true
    if eqIgnoreCase(h.name, "Connection"): hasConn = true
  if withDate and not hasDate:
    w.addDateLine(now)
  if not hasServer:
    w.add "Server: hashi\r\n"
  if closing and not hasConn:
    w.add "Connection: close\r\n"
  for h in resp.headers:
    w.addFieldText h.name
    w.add ": "
    w.addFieldText h.value
    w.add CRLF
  if not hasCL and not bodyless:
    # Content-Length is the body's length even for HEAD (the would-be GET body).
    w.add "Content-Length: "
    w.addDecimal resp.body.len
    w.add CRLF
  w.add CRLF

proc serialize*(resp: Response; httpMethod = ""; now = getTime();
                withDate = true; closing = false): string =
  ## Serialize `resp` to HTTP/1.1 wire bytes: status-line, field lines, the
  ## terminating CRLF, then the body. We are an HTTP/1.1 server, so the
  ## status-line version is always `HTTP/1.1`. The caller may supply the
  ## clock (`now`) and the request method, so this stays testable.
  ##
  ## Conformance applied here:
  ##   - `Date` (RFC 9110 §6.6.1) is added from `now` when `withDate` and the
  ##     handler set none.
  ##   - `Server` (RFC 9110 §10.2.4) defaults to the bare product token `hashi`
  ##     when the handler set none. A bare token (no version) identifies the
  ##     transport for debugging without the fingerprinting surface of a
  ##     version string; a handler may override it (e.g. an app's own name).
  ##   - 1xx/204/304 carry no body and get no fabricated Content-Length
  ##     (guards keep-alive framing against a stray handler body).
  ##   - a HEAD response keeps the Content-Length it would send for GET but
  ##     omits the body (RFC 9110 §9.3.2).
  ##   - `closing` adds `Connection: close` (RFC 9112 §9.6) when the handler
  ##     set no Connection header: the server will close after this response.
  ##   - CR/LF are stripped from field names/values (response-splitting guard).
  result = newStringOfCap(160 + resp.body.len)
  writeHead(result, resp, now, withDate, closing)
  if sendsBody(resp, httpMethod):
    result.add resp.body

proc serializeHead*(hb: var HeadBuf; resp: Response; httpMethod = "";
                    now = getTime(); withDate = true; closing = false): int =
  ## Write the head `serialize` would produce into `hb` and return its
  ## length, or -1 when it does not fit in `HeadCap` bytes. The body, when
  ## `sendsBody`, follows it on the wire unchanged.
  hb.len = 0
  hb.full = false
  writeHead(hb, resp, now, withDate, closing)
  result = if hb.full: -1 else: hb.len

proc bodyFraming*(req: Request): BodyInfo =
  ## Decide how the request body is framed from its headers:
  ##   - `bkLength` with `length` from a single valid Content-Length;
  ##   - `bkChunked` if Transfer-Encoding is exactly chunked;
  ##   - `bkNone` if neither header is present;
  ##   - `bkError` for anything ambiguous or illegal (Content-Length *and*
  ##     Transfer-Encoding together, duplicate Content-Length, non-digit
  ##     Content-Length, a non-chunked or repeated Transfer-Encoding) — the
  ##     request-smuggling defenses of RFC 9112 §11.
  var f = default(FramingFields)
  for h in req.headers: note(f, h)
  result = framing(f)

proc hexVal(c: char): int =
  if c >= '0' and c <= '9': return c.ord - '0'.ord
  if c >= 'a' and c <= 'f': return c.ord - 'a'.ord + 10
  if c >= 'A' and c <= 'F': return c.ord - 'A'.ord + 10
  result = -1

const MaxChunkLine* = 4096
  ## The most bytes a chunk-size line, with its extensions, or one trailer
  ## field line may hold, CRLF excluded. A trailer section is held to
  ## `MaxRequestHead` in all.

proc hasLf(data: string; start: int): bool =
  for i in start ..< data.len:
    if data[i] == '\n': return true
  result = false

proc chunkExtOk(data: string; a, b: int): bool =
  ## Whether `data[a ..< b]`, what follows a chunk-size on its line, is a
  ## chunk-ext (RFC 9112 §7.1.1):
  ##   chunk-ext = *( BWS ";" BWS chunk-ext-name [ BWS "=" BWS chunk-ext-val ] )
  ## with a token name and a token or quoted-string value.
  var i = a
  while i < b:
    while i < b and isOWS(data[i]): inc i
    if i >= b or data[i] != ';': return false
    inc i
    while i < b and isOWS(data[i]): inc i
    let nameStart = i
    while i < b and isTchar(data[i]): inc i
    if i == nameStart: return false       # no extension name
    var j = i
    while j < b and isOWS(data[j]): inc j
    if j < b and data[j] == '=':
      i = j + 1
      while i < b and isOWS(data[i]): inc i
      if i < b and data[i] == '"':
        inc i
        var closed = false
        while i < b and not closed:
          let c = data[i]
          if c == '"': closed = true
          elif c == '\\':
            inc i                         # quoted-pair
            if i >= b or (data[i] < ' ' and data[i] != '\t') or data[i] == '\x7F': return false
          elif (c < ' ' and c != '\t') or c == '\x7F': return false
          inc i
        if not closed: return false
      else:
        let valStart = i
        while i < b and isTchar(data[i]): inc i
        if i == valStart: return false    # no extension value
  result = true

type ChunkProgress* = object
  ## Where the decoding of a chunked body stands between two calls of the
  ## `decodeChunked` that takes chunk-data as it arrives.
  inData*: bool    ## Inside a chunk: `left` bytes of its data come next,
                   ## then its CRLF.
  left*: int       ## See `inData`.
  overLimit*: bool   ## The decoding ended in `psError` because the body is
                     ## longer than the limit, not because it is malformed.
                     ## A chunk-size no integer holds is malformed.
  inTrailers*: bool  ## Past the last chunk, in the trailer section.
  trailerSeen*: int  ## How much of the trailer section has been consumed,
                     ## from the CRLF of the last-chunk line on.

proc trailersAt(data: string; start, first, origin, lastChunk: int;
                at: var ChunkProgress; partial: bool): (ParseStatus, int) =
  ## The trailer section of a chunked body, from `first`. `origin` is where
  ## the CRLF of the last-chunk line stands, which is before `start` once
  ## part of the section has been consumed, and `lastChunk` where that line
  ## begins. With `partial` the lines that are whole are consumed as they
  ## are checked; without, an unfinished section reports none of it
  ## consumed, nor the last chunk.
  var tpos: Natural = max(first, 0)
  while true:
    let tEnd = findCrlf(data, tpos)
    if tEnd < 0:
      if hasLf(data, tpos) or data.len - tpos > MaxChunkLine + 1 or
         data.len - 1 - origin > MaxRequestHead:
        return (psError, 0)               # a bare LF ends no line; nor is it this long
      if not partial:
        return (psIncomplete, lastChunk - start)
      at.inTrailers = true
      at.trailerSeen = tpos - origin
      return (psIncomplete, tpos - start)
    if tEnd - tpos > MaxChunkLine or tEnd - origin > MaxRequestHead:
      return (psError, 0)
    if tEnd == tpos:                      # empty line ends the trailers
      return (psOk, tEnd + 2 - start)
    var field = default(Header)
    if not parseField(data, tpos, tEnd, field):
      return (psError, 0)                 # a trailer line that is no field
    tpos = tEnd + 2                       # skip a trailer field line

proc decodeChunkedAt(data: string; start: int; body: var string; maxBody: int;
                     at: var ChunkProgress; partial: bool): (ParseStatus, int) =
  ## Both forms of `decodeChunked`: with `partial`, a chunk whose data is
  ## not all here is taken as far as it goes and `at` says what is owed.
  var pos = start
  if at.inTrailers:
    return trailersAt(data, start, start, start - at.trailerSeen, start, at, partial)
  if at.inData:
    let avail = min(at.left, data.len - pos)
    if avail > 0:
      appendBytes(body, readRawData(data, pos), avail)
      pos = pos + avail
      at.left = at.left - avail
    if at.left > 0 or data.len - pos < 2:
      return (psIncomplete, pos - start)
    if data[pos] != '\r' or data[pos + 1] != '\n':
      return (psError, 0)                 # chunk-data not CRLF-terminated
    pos = pos + 2
    at.inData = false
  while true:
    let lineEnd = findCrlf(data, pos)
    if lineEnd < 0:
      if hasLf(data, pos) or data.len - pos > MaxChunkLine + 1:
        return (psError, 0)               # a bare LF ends no line; nor is it this long
      return (psIncomplete, pos - start)  # size line not fully here yet
    if lineEnd - pos > MaxChunkLine:
      return (psError, 0)
    # chunk-size = 1*HEXDIG, up to the chunk-ext or CRLF
    var size = 0
    var k = pos
    var any = false
    while k < lineEnd:
      let v = hexVal(data[k])
      if v < 0:
        if any and chunkExtOk(data, k, lineEnd): break
        return (psError, 0)
      if size > (high(int) - v) div 16:
        return (psError, 0)               # no integer holds it
      size = size * 16 + v
      any = true
      k = k + 1
    if not any:
      return (psError, 0)                 # missing chunk-size
    if size == 0:
      return trailersAt(data, start, lineEnd + 2, lineEnd, pos, at, partial)
    else:
      if size > maxBody - body.len:
        at.overLimit = true
        return (psError, 0)               # cumulative chunked body over cap (DoS guard)
      let dataStart = lineEnd + 2
      if size > data.len - dataStart - 2:
        if not partial:
          return (psIncomplete, pos - start)  # need chunk-data + its CRLF
        let avail = min(size, data.len - dataStart)
        if avail > 0: appendBytes(body, readRawData(data, dataStart), avail)
        at.inData = true
        at.left = size - avail
        return (psIncomplete, dataStart + avail - start)
      let dataEnd = dataStart + size
      if data[dataEnd] != '\r' or data[dataEnd + 1] != '\n':
        return (psError, 0)               # chunk-data not CRLF-terminated
      appendBytes(body, readRawData(data, dataStart), size)
      pos = dataEnd + 2

proc decodeChunked*(data: string; start: int; body: var string;
                    maxBody = MaxBodySize): (ParseStatus, int) =
  ## Decode a chunked body from `data[start ..]` (RFC 9112 §7.1):
  ##   chunked-body = *chunk last-chunk trailer-section CRLF
  ##   chunk        = chunk-size [chunk-ext] CRLF chunk-data CRLF
  ## Decoded chunk data is appended to `body`, never reset — a driver that
  ## feeds the body in across several reads resumes at `start + k` with the
  ## same `body`, so the total work stays linear in the body. Returns
  ## `(psOk, consumed)` with `consumed` the bytes from `start` through the
  ## terminating CRLF, or `(psIncomplete, k)` with `k` the bytes consumed up
  ## to (exclusive) the first chunk it could not complete — calling again
  ## at `start + k` continues exactly there. `(psError, 0)` if malformed;
  ## `body` may then hold the prefix decoded so far. chunk-ext and trailer
  ## fields are checked against their grammar and then skipped (not
  ## surfaced). Lines end in CRLF: a bare LF where a line should end is
  ## `psError`, never a wait for more bytes. A chunk-size line or trailer
  ## line over `MaxChunkLine` bytes, and a trailer section over
  ## `MaxRequestHead`, are `psError` as soon as that many bytes are here.
  var whole = default(ChunkProgress)
  result = decodeChunkedAt(data, start, body, maxBody, whole, partial = false)

proc decodeChunked*(data: string; start: int; body: var string;
                    at: var ChunkProgress; maxBody = MaxBodySize): (ParseStatus, int) =
  ## `decodeChunked` for a body taken as it arrives. A chunk whose data is
  ## not all in `data` is decoded as far as it goes, and `at` records what
  ## is owed: the answer is then `(psIncomplete, k)` with `k` reaching the
  ## end of `data`, and the next call, with the same `at` and `body`,
  ## begins at `start + k` on the rest of that data. So no more of a chunk
  ## need be held than has arrived since the last call, and a caller may
  ## put the `at.left` bytes owed onto `body` itself, setting `at.left` to
  ## what it leaves. The trailer section is consumed a line at a time in
  ## the same way, so no line of it is checked twice. `at` starts as
  ## `default(ChunkProgress)`. The answers are otherwise those of the other
  ## form, whatever the pieces.
  result = decodeChunkedAt(data, start, body, maxBody, at, partial = true)
