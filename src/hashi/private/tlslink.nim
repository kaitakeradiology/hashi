## INTERNAL: not part of hashi's API. One connection's TLS session, shared by
## the tasks that serve it.
##
## A `hashi/tls` session must not be used by two tasks at once, and a
## WebSocket connection has a reader and a writer that run on different
## workers. Every call here takes the link's lock for as long as it is
## inside the session, and never across a wait. The lock orders calls on the
## session; it does not order socket writes. A caller that writes the
## ciphertext `encrypt` returned must be the connection's only writer until
## those bytes are on the socket, or the records arrive out of order.

import std/ticketlocks
import hashi/tls
import hashi/loop

type
  TlsLink* = ref object
    s: TlsSession
    lock: TicketLock

proc newTlsLink*(ctx: TlsContext): TlsLink =
  ## A link holding a new server session, its handshake not yet begun.
  TlsLink(s: newServerSession(ctx), lock: TicketLock())

proc step*(l: TlsLink): TlsStep =
  ## Advance the handshake with what has been fed.
  acquire(l.lock)
  result = handshake(l.s)
  release(l.lock)

proc feedStep*(l: TlsLink; buf: pointer; n: int): TlsStep =
  ## Feed `n` bytes of ciphertext and advance the handshake.
  acquire(l.lock)
  discard feed(l.s, buf, n)
  result = handshake(l.s)
  release(l.lock)

proc takeOut*(l: TlsLink; ct: var string) =
  ## Append to `ct` the ciphertext the session has ready to send.
  acquire(l.lock)
  takeOutput(l.s, ct)
  release(l.lock)

proc decrypt*(l: TlsLink; buf: pointer; n, cap: int): int =
  ## Feed the `n` bytes of ciphertext at `buf` and read the plaintext they
  ## complete back into it, up to `cap` bytes: `read`'s answer.
  acquire(l.lock)
  discard feed(l.s, buf, n)
  result = read(l.s, buf, cap)
  release(l.lock)

proc recvNow*(l: TlsLink; fd: cint; buf: pointer; cap: int): int =
  ## `readNow`'s answer for plaintext: what the session already holds, then
  ## what the socket has that completes a record. 0 when the peer closed,
  ## in order or not.
  acquire(l.lock)
  result = read(l.s, buf, cap)
  var going = result == TlsWantInput
  while going:
    let n = readNow(fd, buf, cap)
    if n <= 0:
      result = n
      going = false
    else:
      discard feed(l.s, buf, n)
      result = read(l.s, buf, cap)
      going = result == TlsWantInput
  release(l.lock)

proc encrypt*(l: TlsLink; data: nil pointer; len: int; ct: var string): bool =
  ## Encrypt the `len` bytes at `data` and append the records to `ct`. False
  ## when the session has failed.
  acquire(l.lock)
  result = write(l.s, data, len) == len
  if result: takeOutput(l.s, ct)
  release(l.lock)

proc failure*(l: TlsLink; fd: cint): string =
  ## Why the handshake just failed on this thread, after trying to send the
  ## alert that tells the client.
  result = tlsError()
  var ct = ""
  takeOut(l, ct)
  if ct.len > 0: discard writeNow(fd, ct, 0)

proc finish*(l: TlsLink; fd: cint) =
  ## Tell the client this side is done, if the socket takes the notice
  ## without waiting, and release the session. No call may follow.
  acquire(l.lock)
  shutdown(l.s)
  var ct = ""
  takeOutput(l.s, ct)
  free(l.s)
  release(l.lock)
  if ct.len > 0: discard writeNow(fd, ct, 0)
