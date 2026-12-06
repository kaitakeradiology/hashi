## Fuzzer for decodeChunked (RFC 9112 §7.1) — the chunked request-body decoder.
## A Defect here (over-read on a bad chunk-size, overflow on a long HEXDIG run)
## would abort the process (uncatchable), so this hunts them. Arms:
##   1. invariants on random/shaped bytes (no crash, consumed in bounds,
##      body ≤ cap);
##   2. round-trip — a body we chunk-encode must decode back byte-for-byte.
##
##   ../nimony/bin/nimony c -r tests/fuzz_chunked.nim
import std/syncio
import hashi/http/request   # decodeChunked, ParseStatus, MaxBodySize
import hashi/buffer
import testkit
import fuzzkit

seedFuzz(0xD1B54A32D192ED03'i64)
const iterations = 3000
const hexDigits = "0123456789abcdef"

proc toHexLower(n: int): string =
  ## Lowercase hex chunk-size (no "0x"); n >= 0.
  if n == 0: return "0"
  result = ""
  var v = n
  var digs = ""
  while v > 0:
    digs.add hexDigits[v and 0xF]
    v = v shr 4
  # reverse
  var i = digs.len - 1
  while i >= 0:
    result.add digs[i]
    i = i - 1

proc randomExt(): string =
  ## A valid chunk-ext, or none.
  case rnd(6)
  of 0: ";a"
  of 1: ";name=val"
  of 2: " ; k = \"q;\\\" v\""
  of 3: ";a;b=c"
  else: ""

proc encodeChunked(chunks: seq[string]): string =
  ## chunk = size [ext] CRLF data CRLF; terminated by a 0-size last-chunk,
  ## up to three trailer fields, and CRLF.
  result = ""
  var i = 0
  while i < chunks.len:
    result.add toHexLower(chunks[i].len) & randomExt() & "\r\n" & chunks[i] & "\r\n"
    i = i + 1
  result.add "0" & randomExt() & "\r\n"
  var t = rnd(4)
  while t > 0:
    result.add "X-T" & $t & ": " & toHexLower(rnd(100000)) & "\r\n"
    t = t - 1
  result.add "\r\n"

proc piecewise(data: string; cap: int): (ParseStatus, string, int) =
  ## Decode `data` as it would arrive in pieces of random length, each pass
  ## taking what it can and the next beginning where it stopped.
  var acc = ""
  var body = ""
  var at = default(ChunkProgress)
  var total = 0
  var fedTo = 0
  result = (psIncomplete, "", 0)
  var going = true
  while going:
    let n = if fedTo >= data.len: 0 else: 1 + rnd(min(data.len - fedTo, 24))
    acc.add substr(data, fedTo, fedTo + n - 1)
    fedTo = fedTo + n
    let r = decodeChunked(acc, 0, body, at, cap)
    if r[0] == psOk:
      result = (psOk, body, total + r[1])
      going = false
    elif r[0] == psError:
      result = (psError, body, 0)
      going = false
    else:
      if r[1] < 0 or r[1] > acc.len:
        result = (psError, body, -1)
        going = false
      else:
        dropPrefix(acc, r[1])
        total = total + r[1]
        if fedTo >= data.len:
          result = (psIncomplete, body, total)
          going = false

# ── arm 1: invariants on arbitrary bytes ───────────────────────────────────
section "decodeChunked invariants (random bytes)"
block:
  var bad = 0
  var okc = 0
  var it = 0
  while it < iterations:
    var data = ""
    if rnd(2) == 0:
      data = randomBytes(60)
    else:
      # shaped: hex-ish size, CRLF, random data — reaches the size/CRLF paths
      var k = 1 + rnd(6)
      var j = 0
      while j < k:
        data.add hexDigits[rnd(16)]
        j = j + 1
      if rnd(2) == 0: data.add "\r\n"
      data.add randomBytes(40)
      if rnd(2) == 0: data.add "\r\n0\r\n\r\n"
    let cap = if rnd(4) == 0: 1 + rnd(32) else: MaxBodySize
    var body = ""
    let r = decodeChunked(data, 0, body, cap)
    # Taken as it arrives, in pieces that end anywhere, the same bytes get
    # the same answer.
    let p = piecewise(data, cap)
    if p[0] != r[0]: bad = bad + 1
    elif r[0] == psOk and (p[1] != body or p[2] != r[1]): bad = bad + 1
    if p[1].len > cap: bad = bad + 1
    if r[0] == psOk:
      okc = okc + 1
      if not (r[1] > 0 and r[1] <= data.len): bad = bad + 1
      if body.len > cap: bad = bad + 1
    elif r[0] == psIncomplete:
      # An incomplete pass reports the bytes it consumed (up to the first
      # chunk it could not complete), so the driver can resume at `start + k`.
      if not (r[1] >= 0 and r[1] <= data.len): bad = bad + 1
      if body.len > cap: bad = bad + 1
    else:
      if r[1] != 0: bad = bad + 1
      if body.len > cap: bad = bad + 1
    it = it + 1
  check bad == 0, "no decodeChunked invariant violations over " & $iterations & " inputs"
  echo "  (psOk=", $okc, " of ", $iterations, ")"

# ── arm 2: round-trip ──────────────────────────────────────────────────────
section "decodeChunked round-trip"
block:
  var bad = 0
  var it = 0
  while it < iterations:
    let nc = 1 + rnd(8)
    var chunks = default(seq[string])
    var expected = ""
    var j = 0
    while j < nc:
      let c = randomBytesExact(1 + rnd(50))   # non-empty (a 0-size chunk is the terminator)
      chunks.add c
      expected.add c
      j = j + 1
    let data = encodeChunked(chunks)
    var body = ""
    let r = decodeChunked(data, 0, body, MaxBodySize)
    if r[0] != psOk: bad = bad + 1
    elif r[1] != data.len: bad = bad + 1
    elif body != expected: bad = bad + 1
    if piecewise(data, MaxBodySize) != (psOk, expected, data.len): bad = bad + 1
    # Split-and-resume equals one pass: decode a prefix, then resume at the
    # reported offset with the same body — the driver's linear decode.
    let s = rnd(data.len + 1)
    var b2 = ""
    let r1 = decodeChunked(substr(data, 0, s - 1), 0, b2, MaxBodySize)
    if r1[0] == psOk:
      if r1[1] != data.len or b2 != expected: bad = bad + 1
    elif r1[0] == psIncomplete:
      let r2 = decodeChunked(data, r1[1], b2, MaxBodySize)
      if r2[0] != psOk: bad = bad + 1
      elif r1[1] + r2[1] != data.len: bad = bad + 1
      elif b2 != expected: bad = bad + 1
    else:
      bad = bad + 1                      # a prefix of valid input never errors
    it = it + 1
  check bad == 0, "all " & $iterations & " chunked bodies round-trip exactly"
  check bad == 0, "split-and-resume equals one pass on every round-trip input"

finish()
