## The chunked request-body decoder (RFC 9112 section 7.1): chunk
## extensions, the trailer section, and line endings.

import std/[syncio, strutils]
import hashi/http/request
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

section "a chunk-size no integer holds"
block:
  var body = ""
  check decodeChunked("FFFFFFFFFFFFFFFFF\r\n", 0, body, high(int))[0] == psError,
    "is an error whatever the body limit"
  check decodeChunked("7FFFFFFFFFFFFFFF\r\nab", 0, body, high(int))[0] == psIncomplete,
    "and the largest that fits waits for its data"

finish()
