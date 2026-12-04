## Streaming responses: a handler that keeps the connection and writes to it
## over time, such as a Server-Sent Events endpoint or a relayed download.
##
## Register a `StreamHandler` with `setStreamHandler`, paired with a
## `StreamMatch` predicate that says which requests are streams. For a
## matching request the driver runs the before-middleware first, so the
## endpoint is gated like any route, and on a clean pass calls the handler
## with a `Stream`. The handler writes the response head and everything
## after it, and the connection ends when the handler returns.
##
## A `Stream` is the same over plain TCP and TLS. It takes writes from two
## kinds of caller:
##
## - `streamWrite`, from the handler: waits until all of the data is on the
##   socket. One task at a time.
## - `streamTryWrite`, from any thread, never waits: for a publisher that
##   pushes one event to many parked streams. What the socket does not take
##   at once is buffered, up to `StreamBufferLimit`, and written as the
##   client reads; past the limit the write is refused, whole.
##
## Writes reach the client in the order they were accepted. A handler with
## nothing more to write itself parks in `streamWaitClosed` until the client
## disconnects or another thread calls `streamShut`. A stream may be kept
## after its handler returns: every write on it is then refused.

import std/ticketlocks
import hashi/http/request
import hashi/bootcfg
import hashi/loop
import hashi/buffer
import hashi/net
when defined(hashiTls):
  import hashi/private/tlslink

const StreamBufferLimit* = 256 * 1024
  ## Most bytes a stream buffers for a client that is not reading before
  ## `streamTryWrite` refuses. A single write is always taken when nothing
  ## is buffered, however large.

type
  Stream* = ref object
    ## One streaming response's connection. Made by the server.
    fd: cint
    lock: TicketLock
    pend: string        ## accepted bytes not yet handed to the socket
    flushing: bool      ## a task is writing, and owns the socket's write side
    closed: bool        ## no further write is accepted
    ended: bool         ## the handler has returned: the socket is no longer ours
    when defined(hashiTls):
      link: nil TlsLink

  StreamHandler* = proc(req: Request; s: Stream) {.passive.}
    ## The stream handler. Called once the request has matched and passed
    ## the middleware; the driver ends the connection when it returns.

  StreamMatch* = proc(req: Request): bool {.nimcall.}
    ## Predicate selecting the requests served as streams. Asked before the
    ## request body is read: `req.body` is empty.

  Taken = enum
    tkRefused     ## not accepted
    tkSent        ## accepted, and nothing is left for this caller to do
    tkFlush       ## accepted; the caller now owns the flush
    tkQueued      ## accepted behind a flush another task is running

var gStreamHandler: Frozen[nil StreamHandler]
var gStreamMatch: Frozen[nil StreamMatch]

proc setStreamHandler*(match: StreamMatch; h: StreamHandler) =
  ## Register the match predicate and the handler. Call before `serve`.
  ## There is one handler; an application with several streaming endpoints
  ## dispatches inside it.
  publish(gStreamMatch, match)
  publish(gStreamHandler, h)

proc hasStreamHandler*(): bool =
  ## True once `setStreamHandler` has been called.
  result = snapshot(gStreamHandler) != nil

proc streamMatches*(req: Request): bool =
  ## Whether `req` should be served by the registered stream handler. False
  ## when none is registered.
  let match = snapshot(gStreamMatch)
  result = match != nil and match(req)

proc streamHandler*(): nil StreamHandler =
  ## The registered handler, nil until `setStreamHandler`. For the
  ## connection driver.
  snapshot(gStreamHandler)

proc newStream*(fd: cint): Stream =
  ## A stream on the connected socket `fd`. For the connection driver.
  Stream(fd: fd, lock: TicketLock(), pend: "", flushing: false, closed: false,
         ended: false)

when defined(hashiTls):
  proc secure*(s: Stream; l: TlsLink) =
    ## Carry the stream over the TLS session `l`. For the connection driver,
    ## before the handler runs.
    s.link = l

proc wire(s: Stream; data: string; dst: var string): bool =
  ## Append to `dst` the bytes that put `data` on the wire. False when the
  ## TLS session has failed.
  when defined(hashiTls):
    let l = s.link
    if l != nil: return encrypt(l, readRawData(data, 0), data.len, dst)
  dst.add data
  result = true

proc take(s: Stream; data: string; limit: int): Taken =
  ## Accept `data` under the lock: write what the socket takes now and
  ## buffer the rest. `limit` > 0 refuses a write that would leave more than
  ## that buffered behind bytes already waiting.
  result = tkRefused
  acquire(s.lock)
  if not s.closed and data.len > 0:
    if not s.flushing and s.pend.len > 0:
      let n = writeNow(s.fd, s.pend, 0)
      if n < 0: s.closed = true
      else: dropPrefix(s.pend, n)
    let waiting = s.flushing or s.pend.len > 0
    if s.closed:
      discard
    elif waiting and limit > 0 and s.pend.len + data.len > limit:
      discard
    elif waiting:
      var bytes = newStringOfCap(data.len + 64)
      if wire(s, data, bytes):
        s.pend.add bytes
        result = tkQueued
      else:
        s.closed = true
    else:
      var bytes = newStringOfCap(data.len + 64)
      if not wire(s, data, bytes):
        s.closed = true
      else:
        let n = writeNow(s.fd, bytes, 0)
        if n < 0:
          s.closed = true
        elif n == bytes.len:
          result = tkSent
        else:
          s.pend = substr(bytes, n)
          result = tkQueued
    if result == tkQueued and not s.flushing:
      s.flushing = true
      result = tkFlush
  elif not s.closed:
    result = tkSent       # an empty write
  release(s.lock)

proc nextChunk(s: Stream): string =
  ## What the flushing task writes next; empty, with the flush given up,
  ## when nothing is buffered or the stream is closed.
  acquire(s.lock)
  if s.closed or s.pend.len == 0:
    s.flushing = false
    result = ""
  else:
    result = move(s.pend)
    s.pend = ""
  release(s.lock)

proc markClosed(s: Stream) =
  acquire(s.lock)
  s.closed = true
  release(s.lock)

proc isFlushing(s: Stream): bool =
  acquire(s.lock)
  result = s.flushing
  release(s.lock)

proc isOpen(s: Stream): bool =
  acquire(s.lock)
  result = not s.closed
  release(s.lock)

proc flush(s: Stream) {.passive.} =
  ## Write the buffer out, waiting on the socket, until it is empty. The
  ## caller took the flush (`tkFlush`).
  var chunk = nextChunk(s)
  while chunk.len > 0:
    if not writeAll(s.fd, chunk): markClosed(s)
    chunk = nextChunk(s)

proc startFlush(s: Stream) =
  spawnTask flush(s)

proc streamTryWrite*(s: Stream; data: string): bool =
  ## Write `data` without waiting, from any thread. True when all of it was
  ## accepted: sent, or buffered to follow what is already waiting. False,
  ## with none of it accepted, when the client has more than
  ## `StreamBufferLimit` still to read, the connection has failed, or the
  ## handler has returned.
  let t = take(s, data, StreamBufferLimit)
  if t == tkFlush: startFlush(s)
  result = t != tkRefused

proc streamWrite*(s: Stream; data: string): bool {.passive.} =
  ## Write all of `data`, waiting for the client to read as long as that
  ## takes. False when the connection failed first. For the handler's own
  ## task; other threads use `streamTryWrite`.
  let t = take(s, data, 0)
  if t == tkFlush:
    flush(s)
  elif t == tkQueued:
    while isFlushing(s): sleepMs(1)
  result = t != tkRefused and isOpen(s)

proc streamWaitClosed*(s: Stream) {.passive.} =
  ## Park until the client disconnects, the connection fails, or
  ## `streamShut` is called. Anything the client sends meanwhile is
  ## discarded.
  var buf = default(array[256, byte])
  var n = waitRead(s.fd, addr buf[0], buf.len)
  while n > 0:
    n = waitRead(s.fd, addr buf[0], buf.len)
  markClosed(s)

proc streamShut*(s: Stream) =
  ## End the stream from any thread: no further write is accepted, the
  ## client sees the connection close, and a handler parked in
  ## `streamWaitClosed` or `streamWrite` returns. Harmless once the handler
  ## has returned.
  acquire(s.lock)
  s.closed = true
  if not s.ended: shutdownBoth(s.fd)
  release(s.lock)

proc streamEnd*(s: Stream) {.passive.} =
  ## For the connection driver, once the handler has returned and before the
  ## socket is closed: refuse every later write, and wait out a flush still
  ## running, cutting it short if the client is not reading.
  acquire(s.lock)
  s.closed = true
  let busy = s.flushing
  if busy: shutdownBoth(s.fd)
  release(s.lock)
  if busy:
    while isFlushing(s): sleepMs(1)
  acquire(s.lock)
  s.ended = true
  release(s.lock)
