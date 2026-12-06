## Fuzzer for parseRequestHead (RFC 9112 §3/§5). Arms:
##   1. invariants on random/malformed bytes — must never crash, over-read, or
##      return an inconsistent result;
##   2. round-trip on well-formed requests — must parse back to the exact
##      method/version/headers, with the target as `refCanonical` gives it, or
##      be rejected exactly when `refCanonical` rejects the target;
##   3. `canonicalTarget` over targets drawn from `/ . % 2 e E f F 5 c 0 ? # a A`:
##      agreement with `refCanonical`, idempotence, and the segment invariant
##      the router and `path()` rely on.
##
## The generators are `tests/fuzzkit`, seeded so a failure reproduces.
##
##   ../nimony/bin/nimony c -r tests/fuzz_request.nim

import std/[syncio, strutils, uri]
import hashi/http/request
import testkit
import fuzzkit

seedFuzz(0x2545F4914F6CDD1D'i64)

# ── helpers to check parser invariants ─────────────────────────────────
const iterations = 4000


proc endsWithCRLFCRLF(s: string; n: int): bool =
  ## Does s[0..<n] end with CRLFCRLF (n is headBytes)?
  if n < 4 or n > s.len: return false
  result = s[n-4] == '\r' and s[n-3] == '\n' and s[n-2] == '\r' and s[n-1] == '\n'

# ── reference canonicaliser: deliberately naive split / decode / join ──
proc refHex(c: char): int =
  if c >= '0' and c <= '9': result = ord(c) - ord('0')
  elif c >= 'a' and c <= 'f': result = ord(c) - ord('a') + 10
  elif c >= 'A' and c <= 'F': result = ord(c) - ord('A') + 10
  else: result = -1

proc refUnreserved(c: char): bool =
  result = c in {'a'..'z', 'A'..'Z', '0'..'9', '-', '.', '_', '~'}

proc refCanonical(t: string; ok: var bool): string =
  ## The canonical form of request-target `t` (see `canonicalTarget`), with
  ## `ok` false when `t` is rejected. Written independently of it.
  ok = false
  result = ""
  if t.len == 0 or t[0] != '/': return
  let q = find(t, '?')
  let p = if q < 0: t else: substr(t, 0, q - 1)
  let qs = if q < 0: "" else: substr(t, q)
  for c in qs:
    if c == '#' or c < '!' or c == '\x7F': return
  for c in p:
    if c == '#' or c == '\\' or c < '!' or c > '~': return
  if p == "/":
    ok = true
    return p & qs
  var parts = split(substr(p, 1), '/')
  if parts.len > 1 and parts[parts.len - 1] == "":
    parts.setLen(parts.len - 1)                 # one trailing slash
  var outSegs: seq[string] = @[]
  for seg in parts:
    if seg.len == 0: return                     # empty segment
    var o = ""
    var i = 0
    while i < seg.len:
      if seg[i] == '%':
        if i + 2 >= seg.len: return
        let hi = refHex(seg[i + 1])
        let lo = refHex(seg[i + 2])
        if hi < 0 or lo < 0: return
        let b = char(hi * 16 + lo)
        if b == '/' or b == '\\' or b < ' ' or b == '\x7F': return
        if refUnreserved(b):
          o.add b
        else:
          o.add '%'
          o.add toUpperAscii(seg[i + 1])
          o.add toUpperAscii(seg[i + 2])
        i = i + 3
      else:
        o.add seg[i]
        i = i + 1
    if o == "." or o == "..": return            # dot segment
    outSegs.add o
  ok = true
  result = "/" & join(outSegs, "/") & qs

# ── arm 1: invariants on arbitrary bytes ───────────────────────────────
section "invariants (random bytes)"

block:
  var okCount = 0
  var incCount = 0
  var errCount = 0
  var bad = 0
  var it = 0
  while it < iterations:
    # Mix: pure random bytes, and "shaped" near-requests, to reach more paths.
    var data = ""
    if rnd(2) == 0:
      data = randomBytes(220)
    else:
      data = randomToken(8) & " " & (if rnd(2) == 0: "/" else: "") &
             randomToken(12) & " HTTP/1." & $rnd(3)
      if rnd(2) == 0: data.add "\r\n"
      if rnd(2) == 0: data.add randomBytes(40)
      if rnd(2) == 0: data.add "\r\n\r\n"
    var req = default(Request)
    let st = parseRequestHead(data, req)
    if st == psOk:
      okCount = okCount + 1
      if not (req.headBytes > 0 and req.headBytes <= data.len): bad = bad + 1
      if not endsWithCRLFCRLF(data, req.headBytes): bad = bad + 1
      if req.httpMethod.len == 0 or req.target.len == 0: bad = bad + 1
      if req.version == HttpUnknown: bad = bad + 1
    elif st == psIncomplete:
      incCount = incCount + 1
      if hasCRLFCRLF(data): bad = bad + 1   # incomplete ⇒ no terminator yet
    else:
      errCount = errCount + 1
    it = it + 1
  check bad == 0, "no invariant violations over " & $iterations & " random inputs"
  echo "  (ok=", $okCount, " incomplete=", $incCount, " error=", $errCount, ")"

proc randomHost(maxLen: int): string =
  ## 1 .. maxLen bytes a reg-name may hold.
  const alphabet = "abcxyzABC019-._~!$&'()*+;="
  result = ""
  for i in 0 ..< 1 + rnd(maxLen): result.add alphabet[rnd(alphabet.len)]

# ── arm 2: round-trip on well-formed requests ──────────────────────────
section "round-trip (well-formed)"

block:
  const CRLF = "\r\n"
  var bad = 0
  var rejected = 0
  var it = 0
  while it < iterations:
    let meth = randomTchar(8)
    let target = "/" & randomToken(20)
    let ver = if rnd(2) == 0: "HTTP/1.0" else: "HTTP/1.1"
    var names = default(seq[string])
    var values = default(seq[string])
    # HTTP/1.1 requires exactly one Host (RFC 9112 §3.2); include it so the
    # generated request is well-formed. (A random 12-char field-name can't
    # collide with "Host", so this stays the only Host header.)
    if ver == "HTTP/1.1":
      names.add "Host"
      values.add "h." & randomHost(6)
    let nh = rnd(8)
    var j = 0
    while j < nh:
      names.add randomTchar(12)        # field-name must be a valid token
      values.add randomToken(20)
      j = j + 1
    var data = meth & " " & target & " " & ver & CRLF
    var sent = default(seq[string])
    var sentValues = default(seq[string])
    var hi = 0
    while hi < names.len:
      data.add names[hi] & ": " & values[hi] & CRLF
      if find(names[hi], '_') < 0:     # a name with an underscore is dropped
        sent.add names[hi]
        sentValues.add values[hi]
      hi = hi + 1
    names = sent
    values = sentValues
    data.add CRLF
    var req = default(Request)
    let st = parseRequestHead(data, req)
    var refOk = false
    let want = refCanonical(target, refOk)
    if not refOk:
      rejected = rejected + 1
      if st != psError: bad = bad + 1
    elif st != psOk: bad = bad + 1
    elif req.httpMethod != meth: bad = bad + 1
    elif req.target != want: bad = bad + 1
    elif req.headers.len != names.len: bad = bad + 1
    else:
      var k = 0
      while k < names.len:
        if req.headers[k].name != names[k] or req.headers[k].value != values[k]:
          bad = bad + 1
        k = k + 1
    it = it + 1
  check bad == 0, "all " & $iterations & " well-formed requests round-trip, or are rejected, as refCanonical says"
  echo "  (rejected=", $rejected, " of ", $iterations, ")"

# ── arm 3: canonicalTarget on structured targets ───────────────────────
section "canonicalTarget (structured alphabet)"

block:
  const alphabet = "/.%2eEfF5c0?#aA"
  var bad = 0
  var accepted = 0
  var rewritten = 0
  var shown = 0
  var it = 0
  while it < 20000:
    var target = if rnd(8) == 0: "" else: "/"
    let n = rnd(14)
    var k = 0
    while k < n:
      target.add alphabet[rnd(alphabet.len)]
      k = k + 1
    var refOk = false
    let want = refCanonical(target, refOk)
    var got = target
    let ok = canonicalTarget(got)
    if ok != refOk or (ok and got != want):
      bad = bad + 1
      shown = shown + 1
      if shown <= 20: echo "  '", target, "': canonicalTarget ", ok, " '", got, "', reference ", refOk, " '", want, "'"
    if ok:
      accepted = accepted + 1
      if got != target: rewritten = rewritten + 1
      var again = got
      if not canonicalTarget(again) or again != got:
        bad = bad + 1
        shown = shown + 1
        if shown <= 20: echo "  not idempotent: '", got, "' -> '", again, "'"
      let q = find(got, '?')
      let raw = if q < 0: got else: substr(got, 0, q - 1)
      var joined = ""
      if raw != "/":
        if raw.len < 2 or raw[0] != '/': bad = bad + 1
        for seg in split(substr(raw, 1), '/'):
          var d = ""
          if seg.len == 0 or not decodeUrl(toOpenArray(seg, 0, seg.len - 1), d):
            bad = bad + 1                       # empty or undecodable segment
          elif d == "." or d == ".." or find(d, {'/', '\0', '\\'}) >= 0:
            bad = bad + 1                       # dot segment, or a hidden separator
          joined.add '/'
          joined.add d
      else:
        joined = "/"
      var req = default(Request)
      req.target = got
      if path(req) != joined:
        bad = bad + 1
        shown = shown + 1
        if shown <= 20: echo "  path() of '", got, "' is '", path(req), "', segments give '", joined, "'"
    it = it + 1
  check bad == 0, "canonicalTarget agrees with refCanonical and keeps the segment invariant over 20000 targets"
  echo "  (accepted=", $accepted, " rewritten=", $rewritten, ")"

# ── arm 4: head facts agree with the per-field lookups ─────────────────
proc members(value: string): seq[string] =
  ## The members of a comma-separated field value, in lower case, without
  ## the whitespace about them or the empty ones.
  result = @[]
  var cur = ""
  for i in 0 .. value.len:
    if i == value.len or value[i] == ',':
      let m = toLowerAscii(strip(cur))
      if m.len > 0: result.add m
      cur = ""
    else:
      cur.add value[i]

section "head facts"

block:
  const names = ["Content-Length", "content-length", "Transfer-Encoding", "TRANSFER-ENCODING",
                 "Connection", "connection", "Upgrade", "upgrade", "User-Agent", "X-A",
                 "Content-Lengths", "Connectio", "Expect", "expect", "Accept"]
  const values = ["5", "0", "5x", "", "chunked", "Chunked", "gzip", "close", "Close",
                  "keep-alive", "Keep-Alive", "upgrade", "websocket", "x",
                  "close, TE", "TE ,\tclose", "keep-alive, close", "x, Keep-Alive", "closed",
                  "100-continue", "100-Continue", "100-continue, x", " , ", "x,100-continue"]
  var bad = 0
  var kinds = [0, 0, 0, 0]
  var it = 0
  while it < iterations:
    var data = "POST /x HTTP/1." & $rnd(2) & "\r\nHost: h\r\n"
    let n = rnd(6)
    var j = 0
    while j < n:
      data.add names[rnd(names.len)] & ": " & values[rnd(values.len)] & "\r\n"
      j = j + 1
    data.add "\r\n"
    var req = default(Request)
    var facts = default(HeadFacts)
    if parseRequestHead(data, req, facts) != psOk:
      bad = bad + 1
    else:
      let want = bodyFraming(req)
      if facts.framing.kind != want.kind or facts.framing.length != want.length: bad = bad + 1
      kinds[ord(want.kind)] = kinds[ord(want.kind)] + 1
      var close = false
      var keep = false
      var e = exNone
      for h in req.headers:
        if cmpIgnoreCase(h.name, "connection") == 0:
          for m in members(h.value):
            if m == "close": close = true
            elif m == "keep-alive": keep = true
        elif cmpIgnoreCase(h.name, "expect") == 0:
          for m in members(h.value):
            if m != "100-continue": e = exOther
            elif e == exNone: e = exContinue
      let p = if close: cpClose elif keep: cpKeepAlive else: cpDefault
      if facts.persistence != p: bad = bad + 1
      if facts.expect != e: bad = bad + 1
      # An HTTP/1.0 request's Upgrade is ignored (RFC 9110 §7.8).
      if facts.upgrade != (hasHeader(req, "Upgrade") and req.version != Http10): bad = bad + 1
    it = it + 1
  check bad == 0, "facts match bodyFraming and the Connection, Upgrade and Expect fields over " & $iterations & " heads"
  check kinds[0] > 0 and kinds[1] > 0 and kinds[2] > 0 and kinds[3] > 0, "every framing kind was generated"
  echo "  (none=", $kinds[0], " length=", $kinds[1], " chunked=", $kinds[2], " error=", $kinds[3], ")"

# ── arm: field lines against a checked reference ───────────────────────────
# The parser reads a header section through an unchecked pointer. Here a
# reference written with ordinary indexing decides each field line, and the
# parser must agree with it, and must give the same answer whatever bytes
# follow the header section.
proc refTchar(c: char): bool =
  result = (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or (c >= '0' and c <= '9') or
           c in {'!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~'}

proc refField(line: string; name, value: var string): bool =
  ## Whether `line` is a field line; its name and trimmed value if so.
  result = false
  let colon = find(line, ':')
  if colon <= 0: return
  var i = 0
  while i < colon:
    if not refTchar(line[i]): return
    i = i + 1
  var a = colon + 1
  var b = line.len
  while a < b and (line[a] == ' ' or line[a] == '\t'): a = a + 1
  while b > a and (line[b-1] == ' ' or line[b-1] == '\t'): b = b - 1
  i = a
  while i < b:
    if (line[i] < ' ' and line[i] != '\t') or line[i] == '\x7F': return
    i = i + 1
  name = substr(line, 0, colon - 1)
  value = substr(line, a, b - 1)
  result = true

proc randomLine(): string =
  ## A line that is nearly a field: mostly token bytes, with the bytes that
  ## end a name or spoil a value mixed in.
  const alphabet = "abXY09-_.!~:: \t\t\r\n\x00\x01\x7F\x80\xFF,;=\"/"
  const benign = "abXY09-_.!~: \t\x80\xFF,;=\"/"
  result = ""
  var i = 0
  if rnd(3) > 0:
    # A well-formed field, with one byte in ten from the hostile alphabet.
    result = randomTchar(9) & ":"
    let n = rnd(16)
    while i < n:
      if rnd(10) == 0: result.add alphabet[rnd(alphabet.len)]
      else: result.add benign[rnd(benign.len)]
      i = i + 1
  else:
    let n = rnd(24)
    while i < n:
      result.add alphabet[rnd(alphabet.len)]
      i = i + 1

section "field lines agree with a checked reference"
block:
  const CRLF = "\r\n"
  var bad = 0
  var accepted = 0
  var refused = 0
  var it = 0
  while it < iterations * 5:
    var names = default(seq[string])
    var values = default(seq[string])
    var block1 = ""
    var want = true
    var usable = true
    let nl = 1 + rnd(4)
    var j = 0
    while j < nl:
      let line = randomLine()
      # A CRLF inside the line would split it, and an empty line would end
      # the header section: those are other inputs than the one meant here.
      if line.len == 0 or find(line, CRLF) >= 0 or line[line.len-1] == '\r': usable = false
      var name = ""
      var value = ""
      if refField(line, name, value):
        # Fields the parser reads for itself are not this arm's subject.
        if name.len == 4 or name.len == 7 or name.len == 10 or name.len == 14 or name.len == 17:
          usable = false
        if find(name, '_') < 0:
          names.add name
          values.add value
      else:
        want = false
      block1.add line & CRLF
      j = j + 1
    if usable:
      let head = "GET / HTTP/1.1" & CRLF & "Host: h" & CRLF & block1 & CRLF
      var req = default(Request)
      let st = parseRequestHead(head, req)
      if want:
        accepted = accepted + 1
        if st != psOk or req.headers.len != names.len + 1: bad = bad + 1
        else:
          var k = 0
          while k < names.len:
            if req.headers[k+1].name != names[k] or req.headers[k+1].value != values[k]: bad = bad + 1
            k = k + 1
      else:
        refused = refused + 1
        if st != psError: bad = bad + 1
      # What follows the header section is not the parser's to read.
      var req2 = default(Request)
      let st2 = parseRequestHead(head & randomBytes(40), req2)
      if st2 != st: bad = bad + 1
      elif st == psOk:
        if req2.headers.len != req.headers.len or req2.headBytes != head.len: bad = bad + 1
        else:
          var k = 0
          while k < req.headers.len:
            if req2.headers[k].name != req.headers[k].name or req2.headers[k].value != req.headers[k].value:
              bad = bad + 1
            k = k + 1
    it = it + 1
  check bad == 0, "the parser and the reference agree on every header section"
  check accepted > 200 and refused > 200, "both verdicts were generated"
  echo "  (accepted=", $accepted, " refused=", $refused, ")"

finish()
