## The chunked request-body decoder (RFC 9112 section 7.1): chunk
## extensions, the trailer section, and line endings.

import std/[syncio, strutils]
import hashi/http/request
import hashi/buffer
import testkit

proc dec(data: string): (ParseStatus, string) =
  var body = ""
  let r = decodeChunked(data, 0, body)
  result = (r[0], body)

section "chunk extensions"
block:
  for good in ["5;a", "5;a=b", "5;a=\"b c;d\"", "5;a;b=c", "5 ; a = b", "5;a=\"q\\\"q\""]:
    let (st, body) = dec(good & "\r\nhello\r\n0\r\n\r\n")
    check st == psOk and body == "hello", "accepted: " & good
  for bad in ["5;", "5;bad[=x", "5;\0ext", "5;a\rX", "5;\nhello", "5;a=", "5;a=\"open",
              "5;a=b c", "5;a=\"x\0\"", "5;=b", "5;a;"]:
    let (st, _) = dec(bad & "\r\nhello\r\n0\r\n\r\n")
    check st == psError, "rejected: " & escape(bad)
  let (st, _) = dec("5\r\nhello\r\n0;a\r\n\r\n")
  check st == psOk, "an extension on the last chunk"
  let (st2, _) = dec("5\r\nhello\r\n0;\r\n\r\n")
  check st2 == psError, "a bare semicolon on the last chunk"

section "a bare LF is decided at once"
block:
  check dec("5\nhello\r\n0\r\n\r\n")[0] == psError, "ending a chunk-size line"
  check dec("5;a\n")[0] == psError, "ending a chunk-size line, nothing after it yet"
  check dec("5\r\nhello\r\n0\r\n\n")[0] == psError, "ending the trailer section"
  check dec("5\r\nhello\r\n0\r\nX: y\n\r\n")[0] == psError, "ending a trailer field"
  check dec("5\r\nhello\r\n0\r\n")[0] == psIncomplete, "a trailer section not yet here still waits"
  check dec("5\r\nhel")[0] == psIncomplete, "chunk data not yet here still waits"
  check dec("5\r\nhe\nlo\r\n0\r\n\r\n") == (psOk, "he\nlo"), "an LF inside chunk data is data"

section "trailer fields"
block:
  check dec("5\r\nhello\r\n0\r\nX-Sum: 1\r\nY: 2\r\n\r\n") == (psOk, "hello"), "well-formed trailer fields are skipped"
  check dec("5\r\nhello\r\n0\r\nno colon\r\n\r\n")[0] == psError, "a trailer line that is no field"
  check dec("5\r\nhello\r\n0\r\nX: a\0b\r\n\r\n")[0] == psError, "a control byte in a trailer value"

section "line length"
block:
  let ext = ";a=" & repeat('x', MaxChunkLine)
  check dec("5" & ext & "\r\nhello\r\n0\r\n\r\n")[0] == psError, "a chunk-size line over MaxChunkLine"
  check dec("5" & ext)[0] == psError, "decided before its CRLF arrives"
  check dec("5;a=" & repeat('x', MaxChunkLine - 5) & "\r\nhello\r\n0\r\n\r\n") == (psOk, "hello"),
    "a chunk-size line of exactly MaxChunkLine"
  check dec("5\r\nhello\r\n0\r\nX: " & repeat('x', MaxChunkLine) & "\r\n\r\n")[0] == psError,
    "a trailer line over MaxChunkLine"
  check dec("5\r\nhello\r\n0\r\nX: " & repeat('x', MaxChunkLine))[0] == psError, "decided before its CRLF arrives"
  var many = "5\r\nhello\r\n0\r\n"
  for i in 0 ..< 40: many.add "X: " & repeat('x', 2000) & "\r\n"
  check dec(many & "\r\n")[0] == psError, "a trailer section over MaxRequestHead"
  check dec(many)[0] == psError, "decided before its end arrives"

section "the trailer section limit does not depend on where a read ends"
block:
  var full = "0\r\n"
  for i in 0 ..< 16: full.add "X: " & repeat('x', MaxChunkLine - 5) & "\r\n"
  full.add "\r\n"
  let whole = dec(full)[0]
  var agree = true
  for cut in 1 .. 6:
    let part = dec(substr(full, 0, full.len - 1 - cut))[0]
    if part == psError and whole == psOk: agree = false
  check agree, "no prefix of an accepted trailer section is an error"
  var under = "0\r\n"
  for i in 0 ..< 15: under.add "X: " & repeat('x', MaxChunkLine - 5) & "\r\n"
  check dec(under & "\r\n")[0] == psOk, "a trailer section under the limit is accepted"

proc fed(pieces: openArray[string]; maxBody = MaxBodySize): (ParseStatus, string, int) =
  ## Decode a body that arrives as `pieces`, as the connection driver does:
  ## what a pass consumed leaves the buffer, and the next begins where it
  ## stopped. The status, the body, and the bytes consumed in all.
  var acc = ""
  var body = ""
  var at = default(ChunkProgress)
  var total = 0
  for piece in pieces:
    acc.add piece
    let r = decodeChunked(acc, 0, body, at, maxBody)
    if r[0] == psOk: return (psOk, body, total + r[1])
    if r[0] == psError: return (psError, body, 0)
    dropPrefix(acc, r[1])
    total = total + r[1]
  result = (psIncomplete, body, total)

section "chunk-data is taken as it arrives"
block:
  var body = ""
  var at = default(ChunkProgress)
  let r = decodeChunked("5\r\nhel", 0, body, at)
  check r == (psIncomplete, 6) and body == "hel", "what is here of a chunk's data is decoded"
  check at.inData and at.left == 2, "and the rest of it is expected"
  let r2 = decodeChunked("lo\r\n0\r\n\r\n", 0, body, at)
  check r2 == (psOk, 9) and body == "hello" and not at.inData, "the rest completes it"
  check fed(["5\r\nhello", "\r", "\n0\r\n\r\n"]) == (psOk, "hello", 15),
    "a chunk's CRLF may come apart from its data, and in two"
  check fed(["5\r\nhello", "XX"])[0] == psError, "chunk-data that no CRLF follows"
  check fed(["5\r\nhel", "loXX"])[0] == psError, "likewise when the data came in two"
  check fed(["5\r\nhel", "lo\r\n3\r\nabc\r\n0\r\n\r\n"]) == (psOk, "helloabc", 23),
    "chunks after one taken in pieces"
  var none = ""
  var fresh = default(ChunkProgress)
  check decodeChunked("A\r\n12345", 0, none, fresh, 5)[0] == psError and none.len == 0,
    "a chunk over the body limit is refused before any of it is taken"
  check fed(["3\r\nab", "c\r\n4\r\nde"], 6)[0] == psError, "the limit counts the chunks before"
block:
  const whole = "5;a=b\r\nhello\r\n1\r\n \r\n6\r\nworld!\r\n0\r\nX-Sum: 1\r\n\r\n"
  var agree = true
  for i in 0 .. whole.len:
    for j in i .. whole.len:
      let r = fed([substr(whole, 0, i - 1), substr(whole, i, j - 1), substr(whole, j)])
      if r != (psOk, "hello world!", whole.len): agree = false
  check agree, "the same body wherever two reads end"

section "a chunk-size no integer holds"
block:
  var body = ""
  check decodeChunked("FFFFFFFFFFFFFFFFF\r\n", 0, body, high(int))[0] == psError,
    "is an error whatever the body limit"
  check decodeChunked("7FFFFFFFFFFFFFFF\r\nab", 0, body, high(int))[0] == psIncomplete,
    "and the largest that fits waits for its data"

section "trailer fields are taken as they arrive"
block:
  var body = ""
  var at = default(ChunkProgress)
  let first = "3\r\nabc\r\n0\r\nA: 1\r\nB: 2\r\nC"
  let r = decodeChunked(first, 0, body, at)
  check r == (psIncomplete, first.len - 1) and body == "abc",
        "the trailer lines that are whole are consumed"
  let r2 = decodeChunked("C: 3\r\nD", 0, body, at)
  check r2 == (psIncomplete, 6), "and the next, once it is whole"
  let r3 = decodeChunked("D: 4\r\n\r\n", 0, body, at)
  check r3 == (psOk, 8) and body == "abc", "to the line that ends the section"
  var whole = ""
  check decodeChunked(first, 0, whole) == (psIncomplete, 8),
        "the form without progress still reports the last chunk as not consumed"
block:
  var body = ""
  var at = default(ChunkProgress)
  discard decodeChunked("0\r\nA: 1\r\n", 0, body, at)
  check decodeChunked("no colon\r\n\r\n", 0, body, at)[0] == psError,
        "a later line that is no field is an error"
  var at2 = default(ChunkProgress)
  discard decodeChunked("0\r\nA: 1\r\n", 0, body, at2)
  check decodeChunked("B: 2\n\r\n", 0, body, at2)[0] == psError, "and so is a bare LF"
block:
  var over: seq[string] = @["5\r\nhello\r\n0\r\n"]
  for i in 0 ..< 40: over.add "X: " & repeat('x', 2000) & "\r\n"
  over.add "\r\n"
  check fed(over)[0] == psError, "a trailer section over MaxRequestHead, a line at a time"
  var under: seq[string] = @["0\r\n"]
  for i in 0 ..< 15: under.add "X: " & repeat('x', MaxChunkLine - 5) & "\r\n"
  under.add "\r\n"
  check fed(under)[0] == psOk, "one under the limit, a line at a time"
  var full: seq[string] = @["0\r\n"]
  for i in 0 ..< 16: full.add "X: " & repeat('x', MaxChunkLine - 5) & "\r\n"
  var joined = ""
  for p in full: joined.add p
  var b2 = ""
  check fed(full)[0] == (if decodeChunked(joined, 0, b2)[0] == psError: psError else: psIncomplete),
        "and the limit falls at the same byte either way"

section "a body over the limit is told from a malformed one"
block:
  var body = ""
  var at = default(ChunkProgress)
  check decodeChunked("5\r\nhello\r\n0\r\n\r\n", 0, body, at, 4)[0] == psError and at.overLimit,
        "a chunk larger than the limit"
  body = ""
  at = default(ChunkProgress)
  check decodeChunked("3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n", 0, body, at, 5)[0] == psError and at.overLimit,
        "chunks that pass it together"
  body = ""
  at = default(ChunkProgress)
  check decodeChunked("FFFFFFFF\r\nhello", 0, body, at, 5)[0] == psError and at.overLimit,
        "a chunk-size far over it"
  body = ""
  at = default(ChunkProgress)
  check decodeChunked("FFFFFFFFFFFFFFFF0\r\nhello\r\n0\r\n\r\n", 0, body, at, 5)[0] == psError and not at.overLimit,
        "a chunk-size no integer holds is malformed"
  body = ""
  at = default(ChunkProgress)
  check decodeChunked("FFFFFFFFFFFFFFFFFF\r\n", 0, body, at, high(int))[0] == psError and not at.overLimit,
        "whatever the limit"
  body = ""
  at = default(ChunkProgress)
  check decodeChunked("FFFFFFFFzz\r\n", 0, body, at, 5)[0] == psError and not at.overLimit,
        "a chunk-size line that is over the limit and malformed is malformed"
  body = ""
  at = default(ChunkProgress)
  check decodeChunked("5\r\nhello\r\n0\r\n\r\n", 0, body, at, 5)[0] == psOk and not at.overLimit,
        "a body of exactly the limit is not over it"
  body = ""
  at = default(ChunkProgress)
  check decodeChunked("zz\r\n", 0, body, at, 5)[0] == psError and not at.overLimit,
        "a malformed chunk-size is not a body over the limit"
  body = ""
  at = default(ChunkProgress)
  check decodeChunked("3\r\nabcXX", 0, body, at, 5)[0] == psError and not at.overLimit,
        "nor is chunk-data without its CRLF"

finish()
