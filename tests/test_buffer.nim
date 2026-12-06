## Unit tests for `hashi/buffer`: bulk append, drop and copy across the
## string's inline and heap representations.

{.feature: "assumeSync".}   # single-threaded: the test's own state, never touched by a worker
import std/[syncio, strutils]
import hashi/buffer
import testkit

proc filled(n: int; c: char): string =
  result = ""
  for i in 0 ..< n: result.add c

section "appendBytes"
block:
  var s = ""
  var src = filled(5, 'a')
  appendBytes(s, readRawData(src), 5)
  check s == "aaaaa", "append into an empty string"
  appendBytes(s, readRawData(src), 0)
  check s == "aaaaa", "zero bytes is a no-op"
block:
  var s = "short"
  var big = filled(100, 'z')
  appendBytes(s, readRawData(big), 100)
  check s.len == 105 and s[0] == 's' and s[4] == 't' and s[5] == 'z' and s[104] == 'z',
        "inline string grows onto the heap with its prefix intact"
  check s == "short" & big, "equality after the transition"
block:
  var s = filled(20, 'x')
  var more = "ab"
  appendBytes(s, readRawData(more), 2)
  check s == filled(20, 'x') & "ab", "heap string appends"

section "dropPrefix"
block:
  var s = "hello world"
  dropPrefix(s, 6)
  check s == "world", "drop from an inline string"
  dropPrefix(s, 0)
  check s == "world", "zero is a no-op"
  dropPrefix(s, 99)
  check s == "" and s.len == 0, "dropping past the end empties it"
block:
  var s = filled(30, 'a') & filled(30, 'b')
  dropPrefix(s, 30)
  check s == filled(30, 'b'), "drop within a heap string"
  dropPrefix(s, 25)
  check s == "bbbbb", "drop leaving a short tail"
  check s == filled(5, 'b'), "the short tail compares as a fresh string"
block:
  var s = filled(64, 'q')
  dropPrefix(s, 64)
  check s.len == 0, "drop everything"
  var t = "again"
  appendBytes(s, readRawData(t), 5)
  check s == "again", "reusable after emptying"

section "cutOut"
block:
  var s = "hello cruel world"
  cutOut(s, 6, 6)
  check s == "hello world", "cut from the middle of a heap string"
  cutOut(s, 5, 0)
  check s == "hello world", "zero is a no-op"
  cutOut(s, 5, 99)
  check s == "hello", "a cut past the end takes the rest"
  cutOut(s, 0, 2)
  check s == "llo", "a cut at the front"
  cutOut(s, 7, 1)
  check s == "llo", "a cut that begins past the end is a no-op"
block:
  var s = filled(40, 'a') & filled(40, 'b') & "tail"
  cutOut(s, 40, 40)
  check s == filled(40, 'a') & "tail", "the tail moves down"
  cutOut(s, 2, 38)
  check s == "aatail" and s == "aa" & "tail", "leaving a short string that compares as a fresh one"

section "copyOut"
block:
  var buf = default(array[8, char])
  copyOut(addr buf[0], "0123456789", 3, 4)
  check buf[0] == '3' and buf[3] == '6' and buf[4] == char(0), "copies the requested window"
  copyOut(addr buf[0], "x", 0, 0)
  check buf[0] == '3', "zero bytes leaves the target alone"

# ── findCrlf / findCrlfCrlf: exactly strutils.find, without its skip table ──
var gSeed = 0x2545F491'u32
proc nextRand(n: int): Natural =
  ## xorshift32: a fixed, reproducible sequence.
  gSeed = gSeed xor (gSeed shl 13)
  gSeed = gSeed xor (gSeed shr 17)
  gSeed = gSeed xor (gSeed shl 5)
  int(gSeed mod uint32(n) and 0x7FFF_FFFF'u32)  # the mask proves it is a Natural

proc crlfNoise(n: int): string =
  const alphabet = "\r\n\ra\n"
  result = ""
  for i in 0 ..< n: result.add alphabet[nextRand(alphabet.len)]

section "findCrlf and findCrlfCrlf agree with strutils.find"
block:
  var mismatches = 0
  var cases = 0
  for round in 0 ..< 4000:
    let s = crlfNoise(nextRand(40))
    let start: Natural = if s.len == 0: 0 else: nextRand(s.len + 1)
    let last = if nextRand(3) == 0: -1 else: nextRand(s.len + 1) - 1  # never past s.high, like the parser
    inc cases
    if findCrlf(s, start, last) != find(s, "\r\n", start, last): inc mismatches
    if findCrlfCrlf(s, start, last) != find(s, "\r\n\r\n", start, last): inc mismatches
  check mismatches == 0, $mismatches & " mismatches in " & $cases & " random cases"
  check findCrlf("", 0) == -1, "empty string"
  check findCrlfCrlf("GET / HTTP/1.1\r\nHost: a\r\n\r\n", 0) == 23 and
        find("GET / HTTP/1.1\r\nHost: a\r\n\r\n", "\r\n\r\n") == 23, "a request head"
  check findCrlf("a\nb\r\n", 0) == 3, "a bare LF is not a line end"

finish()
