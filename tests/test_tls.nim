## Unit tests for `hashi/tls`: a client session and a server session joined
## in memory, with no socket. `tests/run` builds this only when `AWSLC`
## names an aws-lc install, and generates the certificates it reads from
## `nimcache/tls/` (`tests/tls_fixtures`).

{.feature: "assumeSync".}   # single-threaded: the test's own state, never touched by a worker
import std/[syncio, strutils]
import hashi/tls
import hashi/buffer
import testkit

const
  Dir = "nimcache/tls/"
  Cert = Dir & "cert.pem"          # CN and SAN localhost, its own issuer
  Key = Dir & "key.pem"
  OtherCert = Dir & "other-cert.pem"   # a second, unrelated self-signed pair
  OtherKey = Dir & "other-key.pem"

proc move(a, b: var TlsSession): int =
  ## Deliver the ciphertext `a` has ready to `b`; the bytes moved.
  var p: nil pointer = nil
  result = output(a, p)
  if result > 0:
    discard feed(b, p, result)
    clearOutput(a)

proc shake(c, s: var TlsSession; cs, ss: var TlsStep) =
  ## Run both handshakes until neither is waiting on the other.
  cs = tsWantInput
  ss = tsWantInput
  var rounds = 0
  while rounds < 10 and (cs == tsWantInput or ss == tsWantInput):
    if cs == tsWantInput: cs = handshake(c)
    discard move(c, s)
    if ss == tsWantInput: ss = handshake(s)
    discard move(s, c)
    inc rounds

proc pair(server, client: TlsContext; c, s: var TlsSession): bool =
  ## A connected pair over `server` and `client`; false when the handshake fails.
  s = newServerSession(server)
  c = newClientSession(client, "localhost")
  var cs = tsWantInput
  var ss = tsWantInput
  shake(c, s, cs, ss)
  result = cs == tsDone and ss == tsDone

proc readAll(s: var TlsSession): string =
  ## Every plaintext byte `s` can produce from what it has been fed.
  result = ""
  var buf = default(array[1024, byte])
  var n = read(s, addr buf[0], buf.len)
  while n > 0:
    appendBytes(result, addr buf[0], n)
    n = read(s, addr buf[0], buf.len)

proc send(s: var TlsSession; data: string): int =
  var d = data
  result = write(s, readRawData(d, 0), d.len)

proc filled(n: int): string =
  result = newStringOfCap(n)
  for i in 0 ..< n: result.add char(ord('a') + i mod 26)

var server = default(TlsContext)
var client = default(TlsContext)

section "contexts"
block:
  var ctx = default(TlsContext)
  check not serverContext(Dir & "absent.pem", Key, ctx), "a missing certificate file is refused"
  check tlsError().len > 0, "and the library says why"
  check not serverContext(Cert, Dir & "absent.pem", ctx), "a missing key file is refused"
  check not serverContext(Cert, OtherKey, ctx), "a key that does not match the certificate is refused"
  check not serverContext(Key, Key, ctx), "a file with no certificate in it is refused"
  check not clientContext(Dir & "absent.pem", ctx), "a missing trust file is refused"
  check not usable(ctx), "a refused context is not usable"
check serverContext(Cert, Key, server), "the server context loads its certificate and key"
check clientContext(Cert, client), "the client context loads its trust anchor"
check usable(server) and usable(client), "both are usable"

section "handshake"
block:
  var c = default(TlsSession)
  var s = default(TlsSession)
  check pair(server, client, c, s), "client and server complete the handshake"
  check version(s) == "TLSv1.3" and version(c) == "TLSv1.3", "at TLS 1.3"
  free(c)
  free(s)
block:
  var s = newServerSession(server)
  check handshake(s) == tsWantInput, "a server with no input waits for it"
  var p: nil pointer = nil
  check output(s, p) == 0, "and has nothing to send"
  free(s)
block:
  var s = newServerSession(server)
  var c = newClientSession(client, "localhost")
  check handshake(c) == tsWantInput, "the client hello is produced"
  var p: nil pointer = nil
  let n = output(c, p)
  check n > 0, "as ciphertext to send"
  var step = tsWantInput
  for i in 0 ..< n:               # the hello arrives a byte at a time
    if step == tsWantInput:
      discard feed(s, cast[nil pointer](cast[uint](p) + uint(i)), 1)
      step = handshake(s)
  check step == tsWantInput and output(s, p) > 0,
        "a client hello split across reads is assembled and answered"
  free(c)
  free(s)

section "refusals"
block:
  var s = newServerSession(server)
  var plain = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
  discard feed(s, readRawData(plain, 0), plain.len)
  check handshake(s) == tsFailed, "plain HTTP on a TLS port fails the handshake"
  check tlsError().len > 0, "with a reason"
  check handshake(s) == tsFailed, "and stays failed"
  var buf = default(array[64, byte])
  check read(s, addr buf[0], buf.len) == -1, "reading from it is an error"
  free(s)
block:
  var old = default(TlsContext)
  check clientContext(Cert, old) and setVersions(old, tls12, tls12), "a client limited to TLS 1.2"
  var c = default(TlsSession)
  var s = default(TlsSession)
  check not pair(server, old, c, s), "is refused by the default server"
  free(c)
  free(s)
  var both = default(TlsContext)
  check serverContext(Cert, Key, both) and setVersions(both, tls12, tls13),
        "a server set to accept TLS 1.2"
  check pair(both, old, c, s) and version(s) == "TLSv1.2", "takes that client at TLS 1.2"
  free(c)
  free(s)
  check not setVersions(both, tls13, tls12), "an empty version range is refused"
  free(both)
  free(old)
block:
  var stranger = default(TlsContext)
  check clientContext(OtherCert, stranger), "a client trusting a different issuer"
  var c = default(TlsSession)
  var s = default(TlsSession)
  check not pair(server, stranger, c, s), "does not accept the server's certificate"
  free(c)
  free(s)
  free(stranger)
block:
  var c = newClientSession(client, "example.org")
  var s = newServerSession(server)
  var cs = tsWantInput
  var ss = tsWantInput
  shake(c, s, cs, ss)
  check cs == tsFailed, "a client expecting another host name does not accept it either"
  free(c)
  free(s)

section "application data"
block:
  var c = default(TlsSession)
  var s = default(TlsSession)
  check pair(server, client, c, s), "connected"
  var buf = default(array[64, byte])
  check read(s, addr buf[0], buf.len) == TlsWantInput, "nothing to read before any arrives"
  check send(c, "hello") == 5, "the client writes five bytes"
  var p: nil pointer = nil
  check output(c, p) > 5, "which leave as a longer record"
  discard move(c, s)
  check readAll(s) == "hello", "and the server reads them back"
  check read(s, addr buf[0], buf.len) == TlsWantInput, "then waits again"

  let big = filled(100_000)
  check send(s, big) == big.len, "the server writes 100 kB in one call"
  discard move(s, c)
  check readAll(c) == big, "and the client reads all of it in order"

  check send(c, "split") == 5, "a record"
  let n = output(c, p)
  var got = ""
  var early = false
  for i in 0 ..< n:
    discard feed(s, cast[nil pointer](cast[uint](p) + uint(i)), 1)
    let part = readAll(s)
    if i < n - 1 and part.len > 0: early = true
    got.add part
  clearOutput(c)
  check got == "split" and not early, "fed a byte at a time yields nothing until it is whole"

  check send(c, "") == 0, "an empty write sends nothing"
  check output(c, p) == 0, "and produces no record"

  var dst = "kept:"
  check send(s, "abc") == 3, "output can be taken as a string"
  takeOutput(s, dst)
  check dst.len > 8 and dst.startsWith("kept:"), "appended to what the string held"
  check output(s, p) == 0, "leaving none behind"
  free(c)
  free(s)

section "closing"
block:
  var c = default(TlsSession)
  var s = default(TlsSession)
  check pair(server, client, c, s), "connected"
  check send(c, "last") == 4, "the client writes"
  shutdown(c)
  discard move(c, s)
  check readAll(s) == "last", "the server reads what came before the close"
  var buf = default(array[64, byte])
  check read(s, addr buf[0], buf.len) == 0, "then sees the orderly end"
  check read(s, addr buf[0], buf.len) == 0, "which it keeps reporting"
  shutdown(s)
  var p: nil pointer = nil
  check output(s, p) > 0, "its own close is a record to send"
  free(c)
  free(s)
  check not usable(s), "a freed session is not usable"
  free(s)
  check true, "freeing twice is harmless"
block:
  var s = default(TlsSession)
  var buf = default(array[8, byte])
  var p: nil pointer = nil
  check handshake(s) == tsFailed and read(s, addr buf[0], 8) == -1 and
        write(s, addr buf[0], 8) == -1 and output(s, p) == 0 and not feed(s, addr buf[0], 8),
        "an unset session fails every call without a crash"
  shutdown(s)
  clearOutput(s)

free(server)
free(client)
finish()
