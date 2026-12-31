# Changelog

All notable changes to hashi. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/). A release is a git tag `vX.Y.Z`
on this repository; the entry for that version below becomes the release
notes.

## [Unreleased]

### Added

- `beforeMiddlewareCount`, the number of registered synchronous
  pre-dispatch middleware, beside `asyncBeforeMiddlewareCount`.

### Changed

- On the io_uring backend a WebSocket data frame now waits for the socket to
  be writable before it is written, as the epoll backend already did. TCP
  accepts a write while any room is left, so a 32 KB frame overshot the send
  buffer and each control reply that jumped the outbound queue waited behind
  that much more data.

- `tests/awslc_build` pins aws-lc v5.18.0, was v5.15.0.

- CI is pinned to Nimony `43ba9b0f`, was `477cf608`. Build hashi with
  Nimony `477cf608` or later: the server now calls a `.passive` proc value
  straight off an object's field, which an older Nimony miscompiles
  (nim-lang/nimony#3385). `43ba9b0f` is upstream master after nativenif moved
  in-tree (nim-lang/nimony#3543), so the Forgejo workflow builds arkham,
  nifasm and ghast out of the same checkout.

## [0.3.0] - 2026-12-07

### Added

- `scanMultipart` and `scanMultipartForm` find the parts of a
  `multipart/form-data` body without copying their data: each `PartSpan`
  gives the part's names and where its data lies in the body.
  `parseMultipart` copies every part's data, so a file upload was held
  twice while its handler ran.
- `addAsyncBeforeMiddleware` registers a pre-dispatch middleware that may
  suspend. `addBeforeMiddleware` takes a synchronous proc, so a check that
  waits on I/O, such as a session lookup in a database, blocked its worker
  for as long as it waited. A passive middleware suspends instead and the
  worker serves other requests meanwhile. The passive chain runs after the
  synchronous one and gates the same requests: routes, passive handlers,
  streams and WebSocket upgrades on the main listener.
- Request attributes: `setAttr`, `attr` and `hasAttr`. A passive
  before-middleware takes the request as `var` and attaches what it
  resolved, such as the signed-in user; the middleware and handler that
  follow read it from the request. A thread variable cannot carry this
  once a request may resume on another worker.
- `ServerConfig.headTimeoutMs`, 30 s by default: the time a request's
  header section may take to arrive, counted from its first byte.
  `idleTimeoutMs` measures silence, so a client that sent a few bytes of a
  header section every so often was never reaped and held its connection
  for as long as it liked. Such a connection is now closed, without a
  response, when the section is still incomplete at the deadline. A TLS
  handshake has the same time from the client's first byte. A connection
  waiting between requests is still under `idleTimeoutMs` alone.
  `headTimeoutsTotal` counts the connections closed; 0 turns the deadline
  off.
- `ServerConfig.bodyTimeoutMs`, 30 s by default, and `bodyMinRate`, 1024
  bytes a second: the time a request body may take to arrive after its
  header section, extended by one second for every `bodyMinRate` bytes
  received. A body sent a few bytes at a time was never reaped, for the
  same reason. A body that keeps up the rate has as long as it needs; one
  that does not has its connection closed without a response.
  `bodyTimeoutsTotal` counts them; `bodyTimeoutMs` 0 turns the deadline
  off, and `bodyMinRate` 0 makes it a fixed time.
- `bodyLimit(pattern, bytes)`: a request-body limit for the paths a route
  pattern matches, in place of `maxBodySize`. One server-wide limit had to
  be as large as the largest upload, so every path accepted a body of that
  size. `maxBodySize` can now be small, with the upload paths alone
  allowed more. The first registered pattern that matches decides, for
  every method; `bodyLimitFor(target)` reports the limit for a target.
- `Expect: 100-continue` is answered (RFC 9110 section 10.1.1). The
  header was ignored, so a client that sent it, as curl does with a large
  upload, waited out its own timeout, a second for curl, before sending
  the body. The server now answers `100 Continue` once the
  before-middleware has passed the request and its length is within the
  limit; a request that is refused or too large gets the final status and
  its body is never sent. Any other `Expect` is answered 417.
- `ServerConfig.maxConnections`: the most connections open at once, on
  every listener. The default, 0, is seven eighths of the soft
  `RLIMIT_NOFILE`. `connectionsNow`, `evictedTotal` and `refusedTotal`
  report the count, the connections closed to make room and those refused.

### Changed

- **Breaking:** a request header whose name holds an underscore is
  dropped; the request is served without it. The name is valid, but
  software that maps a header to a variable (CGI does) cannot tell
  `X_Forwarded_For` from `X-Forwarded-For`, so the one could stand in for
  a header that a proxy in front has removed or set. nginx drops such
  headers by default for the same reason. `ServerConfig.underscoreHeaders`
  keeps them.
- **Breaking:** the before-middleware, synchronous and passive, runs
  before the request body is read, and `req.body` is empty in it. The body
  used to be read first, up to `maxBodySize`, so a client the middleware
  was about to refuse could make the server buffer a whole body. A
  middleware that read the body must move that check into its handlers.
  A middleware that leaves a value in a thread variable for the handler
  must pass it as a request attribute instead (`setAttr` in a passive
  before-middleware, `attr` in the handler): the server may now wait for
  the body between the two, other requests' middleware runs on that
  worker meanwhile, and the handler then reads their value. That was safe
  for a synchronous middleware while nothing suspended in between.
  A refused request whose body has already arrived whole is answered and
  the connection carries on; otherwise the response is sent with
  `Connection: close` and the connection lingers. A stream or SSE
  predicate is asked at the same point and sees an empty body; a refused
  stream request closes the connection as before.
- A request's header section is read in one pass for each field line, and
  its character tests no longer branch on the byte read, which pays for
  the checks this release adds to the parser.
- A request body with a `Content-Length` that does not arrive with its
  header section is read into `req.body` itself, with room for the whole
  of it reserved once. It was gathered in the connection's buffer, which
  grew by reallocation, and then copied out, so a 64 MiB upload held about
  four times its size and now holds it once. `maxInflightBytes` counts
  such a body where it lies.
- A chunked request body is decoded as it arrives, and the data of a
  chunk is read into `req.body` itself. The undecoded chunks were kept
  in the connection's buffer until the last had come, beside the body
  decoded from them, and a chunk was not decoded until all of it was
  there. A 64 MiB upload sent as one chunk held about seven times its
  size and now holds it once; sent in small chunks it held about ten
  times and now holds about twice: a long body is gathered in pieces of
  256 KiB and joined once when its last chunk arrives, where it grew by
  reallocation.
  `maxInflightBytes` counts a decoded chunk as its data, without the
  chunk-size line. `decodeChunked` gains a form that takes a
  `ChunkProgress` and decodes a chunk whose data is not all there.
- A response whose body is over 256 KiB is written to a TLS connection
  256 KiB at a time, each piece encrypted and sent before the next. It
  was copied whole behind its header section and then encrypted whole, so
  the body was held beside that copy and two of its ciphertext. A 64 MiB
  download held about seven times its size and now holds it once, and
  takes about a sixth of the CPU time.
- A request that no passive handler claims is routed without being
  copied, and the response of a passive handler or of a before-middleware
  is moved to the after-middleware, not copied. Each copy took the body
  with it.
- The wall clock for a response's `Date` is read once a second on each
  thread, not once for every response. The `Date` is taken as of the
  request's start, so the response of a handler that ran for seconds
  carries a `Date` early by that long.
- The connection limit no longer depends on fd numbers, and reaching it no
  longer shuts new clients out. The deadline table had 8192 slots indexed
  by fd, so a connection whose fd was 8192 or above was closed as soon as
  it was accepted, however few connections were open: an application
  holding other fds reached that point sooner. And while 8192 clients held
  idle keep-alive connections, every new connection was refused until the
  idle timeout freed one. `serve` now sizes the table from the soft
  `RLIMIT_NOFILE` (up to `MaxFdSlots`, 2097152) and counts connections
  against `maxConnections`. At the limit it closes the connections nearest
  their idle deadline to admit a new one; a connection whose handler is
  running, and a WebSocket, are never closed for this. A new connection is
  refused only when none is waiting on a read, and that is logged once a
  second, not once per connection. `MaxFds` is gone: `fdSlots()` is the
  table's size and `MinFdSlots` its size before `serve`.
- `maxInflightBytes` is enforced on open connections. It was checked only
  when a connection was accepted, so connections already open could each
  grow to `maxBodySize` or `maxWsMessage`, and a few thousand WebSockets
  sending an unfinished fragmented message exhausted memory whatever the
  budget. Now a connection that goes on receiving while the total is at
  the budget, and holds more than 64 KiB (or `maxRequestHead`), is ended:
  a request is answered 503 and a WebSocket is closed with 1013.
  `overBudgetTotal` counts them.
- CI is pinned to Nimony `20fbc9e5`, was `d5b04a3e`, and bootstraps it with
  Nim 2.4.2, was 2.2.10. Build hashi with Nimony `20fbc9e5` or later: its
  source now relies on fixes an older Nimony lacks, a strict
  `std/unicode.validateUtf8` among them, and hashi's own workarounds for
  those are removed. Nimony now rejects an unused local
  (nim-lang/nimony#3276), so an application built with it may need unused
  `let`, `var` and `const` declarations removed.

### Fixed

- A chunked request body over its limit is answered 413, as a
  `Content-Length` over the limit is. It was answered 400, as if it were
  malformed. `ChunkProgress.overLimit` tells the two apart for a caller
  of `decodeChunked`.
- `Connection` is read as a list of options, across every `Connection`
  field (RFC 9110 section 7.6.1). Only a field whose whole value was
  `close` or `keep-alive` was recognised, and the first such field
  decided: `Connection: close, TE` kept the connection open, and so did
  `close` in a field after `keep-alive`. `close` anywhere now ends the
  connection after the response.
- Every member of every `Expect` field is examined (RFC 9110 section
  10.1.1). Only the first field was, as a whole: a request with
  `100-continue` and then another expectation was told to continue,
  where it is now answered 417.
- A request whose body cannot be read for want of memory is answered 503.
  One case closed the connection without a response.
- An HTTP/1.0 request with a `Transfer-Encoding` field ends its
  connection after the response (RFC 9112 section 6.1). With
  `Connection: keep-alive` the connection was kept, and what followed the
  chunked body on it was read as the next request.
- The trailer section of a chunked request body is checked a line at a
  time as it arrives. Every read checked all of it again from the last
  chunk on, so a client sending 64 KiB of short trailer fields a few
  bytes at a time cost the server far more work than it sent bytes.
  `ChunkProgress` records how much of the section has been taken.
- A control byte in a field value is refused with 400 (RFC 9110 section
  5.5). A value holding NUL, a bare CR or LF, or any other control byte
  but HTAB was passed to the handler as it came, so a proxy in front that
  read such a line differently could disagree with the server about where
  a field ends.
- A chunked request body is held to its grammar (RFC 9112 section 7.1). A
  chunk extension was skipped unread, so `5;`, an extension name that is
  no token, and a NUL or bare CR in an extension were all accepted; a
  trailer line was skipped whatever it held. Each is now answered 400.
  And a bare LF where a chunk-size line or the trailer section should end
  left the server waiting for a CRLF until the body deadline: it is now
  answered 400 at once.
- A `Host` field value that is not a host with an optional port is refused
  with 400 (RFC 9112 section 3.2). An empty value, one with userinfo
  (`user@host`), a path, whitespace or a comma-separated list was
  accepted, and a proxy and the server could then disagree about which
  host a request names.
- An `Upgrade` field in an HTTP/1.0 request is ignored (RFC 9110 section
  7.8). A WebSocket opening handshake sent as HTTP/1.0 was answered 101;
  it is now served as the plain GET it is. `isWebSocketUpgrade` is false
  for such a request.
- `OPTIONS *` is answered 200 with no content (RFC 9112 section 3.2.4).
  The asterisk form was refused with 400 for every method, though it is
  a valid request-target for OPTIONS. It passes the before-middleware
  with `req.target` of `*` and the after-middleware; no route or handler
  sees it. Any other method with `*` is still answered 400.
- A request line longer than `maxRequestHead` is answered by what is too
  long (RFC 9112 section 3): 501 when the limit falls inside the method,
  414 when it falls inside the request-target. Both were answered 431,
  which names the header fields. A header section over the limit whose
  request line fits is still 431.
- A WebSocket opening handshake for a version other than 13 is answered
  426 with `Sec-WebSocket-Version: 13` (RFC 6455 section 4.4). It was
  routed as a plain GET, so the client never learned which version to
  use. `isWebSocketVersionMismatch` is the test for such a request.
- A `Content-Length` with a leading zero (`005`, `0200`) is answered 400.
  The grammar allows it and it was read as decimal, but a parser that
  reads a leading zero as octal counts a different body length, which is
  how a request is smuggled past a proxy. A lone `0` is unaffected.
- A chunk-size line, with its extensions, and a trailer field line are
  limited to `MaxChunkLine` (4096) bytes, and a trailer section to
  `MaxRequestHead`. Neither had a limit short of `maxBodySize`, so a
  client could make the server buffer and rescan megabytes of extension
  or trailer that it would then discard. Over the limit is answered 400,
  as soon as that many bytes have arrived.
- `Content_Length` and `Transfer_Encoding`, the framing field names spelt
  with an underscore, are answered 400. They are valid names and framed
  nothing, but software behind the server that maps an underscore and a
  hyphen to one character would read them as the framing fields.
- A 426 carries `Upgrade: websocket`, which RFC 9110 section 15.5.22
  requires of it. The 426 of a WebSocket-only listener had none.
- A chunk-size too large for an integer is answered 400 whatever the body
  limit. With a `maxBodySize` near the largest integer, the size
  overflowed while it was read.

## [0.2.3] - 2026-12-01

### Fixed

- A handler that blocks its worker, such as one waiting on a synchronous
  database call, no longer holds up every other connection. Since 0.2.0 the
  accept loop ran on a pool worker and each connection it accepted went to
  that worker's own queue, which the worker claims in bursts and runs in
  turn: one blocked handler stalled the connections behind it and, when it
  shared the accept loop's worker, stopped new connections being accepted.
  On POSIX `serve` now accepts on its own thread, which runs no handler, and
  hands each connection to the next worker in turn. Windows still accepts
  through the ring, and spreads connections the same way. Throughput with
  `wrk` is unchanged.

### Added

- `spawnTaskSpread` (`hashi/loop`): start a passive call on the next worker's
  queue in turn rather than the calling worker's. `loopStopRequested` and
  `finishLoop`, for a thread that waits in a loop of its own instead of
  `runLoop`.

## [0.2.2] - 2026-12-01

### Added

- `hashi/tls`: TLS sessions on [aws-lc](https://github.com/aws/aws-lc),
  server and client, with the caller moving the bytes: `feed` the ciphertext
  received, call `handshake`, `read` and `write`, and send what `output`
  reports. TLS 1.3 only unless `setVersions` allows 1.2. The module is
  opt-in: nothing imports it by default, and it is the only one that links a
  library outside the Nimony standard library. `tests/awslc_build` builds a
  pinned aws-lc; `AWSLC=<prefix> tests/run` runs the TLS tests.
- `setTls(certFile, keyFile)` (`hashi/http/server`), in a build with
  `-d:hashiTls`: every listener serves HTTP/1.1 over TLS 1.3. The handshake
  runs under the idle timeout, every response and rejection is encrypted,
  and the connection ends with a close notice. WebSocket connections are
  carried over TLS as well, on the main listener and on `addWsListener`
  ones, including a connection written by a separate writer task. A build
  without the flag is unchanged and links nothing new.
- `hashi/http/stream`: `setStreamHandler(match, handler)` for streaming
  responses such as Server-Sent Events. The handler gets a `Stream`, not a
  socket, and it works the same over plain TCP and TLS: `streamWrite` waits
  for the client, `streamTryWrite` never waits and may be called from any
  thread, buffering up to `StreamBufferLimit` for a slow client,
  `streamWaitClosed` parks until the client disconnects, and `streamShut`
  ends the stream from any thread.
- `shutdownBoth(fd)` (`hashi/net`).

### Deprecated

- `setSseHandler` hands its handler the socket, so it cannot be carried over
  TLS: `serve` exits 1 with both it and `setTls` set. Use
  `setStreamHandler`. The hook stays for plain TCP until 0.3.

## [0.2.1] - 2026-11-29

### Added

- `accessLogged(status)` (`hashi/http/httplog`): whether `accessLog` would
  write a line for a response with that status at the current log level.
- `parseRequestHead(data, req, facts)` (`hashi/http/request`) also fills a
  `HeadFacts`: the body framing, what the `Connection` fields ask
  (`Persistence`), and whether an `Upgrade` field is present. The server
  reads these where it looked the fields up again for each request.

### Changed

- A request runs about 10% fewer instructions in hashi's own code. The head
  parser checks the method, the version and each field name in place rather
  than copying them first; the `Connection` header is examined once per
  request; and a request is timed only when its access-log line will be
  written.

## [0.2.0] - 2026-11-26

### Added

- `setAccessLogTarget(f)` (`hashi/http/httplog`): every access-log line, at
  every status, writes `f(target)` in place of the request target. `f`
  receives the whole target, path and query. A target can carry an
  identifier the application must keep out of its logs; the application
  decides what a line may say. Unset, the target is logged verbatim as
  before. Boot-time: call it before `serve`.
- `hashi/guarded`: `Guarded[T]` with `initGuarded` and `withLock`, and the
  `guarded(lock)` template, for lock-protected globals under the
  restricted-globals check without a cast at the call site.

### Changed

- `runLoop`, and so `serve`, waits on its thread and runs no task there; the
  pool's workers run them all. Since Nimony's pool began spreading the
  submissions of a thread outside it across every worker's queue
  (nim-lang/nimony#2833), a `runLoop` that took worker turns moved each
  connection it touched to another thread on every request, which cost 15
  to 20% of throughput with four workers. `runLoop` returns within about
  10 ms of `stopLoop`. `workTurn` is unchanged, for a program that wants a
  thread of its own to take turns.
- A connection with no request waiting yields once and reads again before
  it waits on the ring. A client that sends its next request as soon as it
  has the response is then served from that read, without a ring wait. On
  Nimony at and after nim-lang/nimony#2791, where a task's continuation
  steps run inline, the read used to follow the response within
  microseconds, find nothing and park, on nearly every request.
- CI is pinned to Nimony `d5b04a3e`, was `fc05fbac`. Nimony now proves an
  argument bound to a range parameter (nim-lang/nimony#2856), rejects `nil`
  as the result of a `ptr T` proc (#3061) and has `listenTcp` raise (#3085),
  and hashi's source follows. Build hashi with Nimony `d5b04a3e` or later.

### Fixed

- The idle reaper no longer shuts a connection whose request the handler has
  already read. A keep-alive request landing between the deadline expiring
  and the handler clearing it was processed while the reaper shut the socket,
  so its response failed and a retrying client sent it twice. The read now
  claims its deadline by compare-and-swap (`claimDeadline`); if the reaper
  won, the bytes are dropped and the connection ends as a reaped one does.
  `reapWonTotal()` counts those.

## [0.1.10] - 2026-10-14

### Added

- Windows. `src/hashi/winsock.nim` carries the Winsock calls and constants
  `net.nim` needs, under the names the POSIX arm uses, and `net`, `connreg`,
  `server`, `session_io` and `outq_pacing` take it on Windows. Linux behaviour
  is unchanged. Built with MinGW-w64; tested on a Windows builder.
- Windows listeners take exclusive use of their port (`SO_EXCLUSIVEADDRUSE`):
  Winsock's `SO_REUSEADDR` would let another process bind a live listener's
  port. If that `setsockopt` fails the listen fails closed with stage
  `"sockopt"` (`claimPort` exposes the step). Listening sockets are created
  non-inheritable (`WSA_FLAG_NO_HANDLE_INHERIT`, plus `SetHandleInformation`,
  stage `"noinherit"`), and so are accepted sockets.
- `fdSlot` and `fdTracked` (`hashi/http/connreg`): the deadline table is
  indexed by slot. A POSIX fd is its own slot; a Winsock handle (a multiple of
  four, often far above 8192) is `handle shr 2`, so `MaxFds` stays the slot
  count and `reapExpired` still sweeps 8192 entries.

## [0.1.9] - 2026-10-14

### Added

- `serve` takes an optional `onBound: proc (port: uint16)`. It is called once
  with the port the main listener actually bound (the kernel's choice for port
  0), after the listeners open and before any accept task is spawned. It runs
  after the boot seal, so it may only write atomics.
- `stopServe()` makes `serve` return. It is `shutdownPool`, so it is
  process-wide: it ends every task in the process and the pool cannot be
  restarted. `serve` then shuts down and closes its listening sockets, so a
  later `connect()` is refused.

## [0.1.8] - 2026-10-11

### Fixed

- The acceptor sets `O_NONBLOCK` on an accepted fd before the `MaxFds` and
  in-flight-cap refusals, not after. The cap's 503 was written through the
  ring on a still-blocking fd, which readiness backends (epoll, kqueue)
  do not support.

## [0.1.7] - 2026-10-09

### Added

- `listenLoopbackPair` (`hashi/net`): listen on 127.0.0.1 and ::1 on one
  port. ::1 missing (`EADDRNOTAVAIL`, `EAFNOSUPPORT`) leaves 127.0.0.1
  open for the caller to warn; any other ::1 failure closes 127.0.0.1.

### Changed

- **Upgrade note:** an empty bind address now means loopback only, where
  it meant every interface. `serve` and `addWsListener` with `bindAddr`
  `""`, the default, listen on 127.0.0.1 and ::1 (127.0.0.1 alone, with a
  warning, on a host without IPv6 loopback), and `tryListenTcp` with `""`
  binds 127.0.0.1. A server reached from another host stops being
  reachable: callers that passed `""` or nothing for every interface now
  pass `"::"` (dual-stack) or `"0.0.0.0"` (IPv4). `"::"`, `"::0"`,
  `"0.0.0.0"` and other literals are unchanged. `serve` logs every bound
  address, an IPv6 one in brackets (`[::1]:8080`), and names the address
  in a listen failure.
- `examples/ws_echo` takes the bind address as its first argument and
  listens on loopback without one; `ws_echo ::` serves every interface.
- Ported to Nimony's restricted globals (nim-lang/nimony#2609): a routine may
  touch a mutable module-level `var` only through a `.sync` routine. Build
  hashi with a Nimony that has `.sync` and `assumeSync`.
  - Boot-time registrations (routes, middleware, passive handlers, the boot
    task, `addWsListener`, `setWsHandler`, `setSseHandler`, `setServerConfig`,
    `setTrustedProxies`, `setAllowedOrigins`) are sealed when `serve` starts.
    One made afterwards writes `FATAL hashi: boot config changed after
    serve()` to stderr and aborts the process, where it used to race the
    workers. Register before `serve`.
  - `serve`'s `config` default is `serverConfig()`, a copy of what
    `setServerConfig` installed.
  - `initLoop` relies on `initPool` and `initIoRing` being idempotent.

- CI is pinned to Nimony `b3806c1c`, was `564d789e`. The new pin has
  nim-lang/nimony#2609 (restricted globals, which this release needs);
  #2588, which sizes `std/threadpool` from the CPU affinity, so a server
  confined to a CPU subset (a container cpuset) no longer spawns one worker
  per host CPU and stalls; and #2626, which guards the pool's run-queue
  stripes with a blocking lock, so a preempted lock holder no longer stalls
  the other workers' timers (the latency tail under load). Build hashi with
  Nimony `b3806c1c` or later.

### Removed

- Upgrade note: the exported variables `logLevel`, `gServerConfig`,
  `gWsHandler` and `gSseHandler` are gone. Use `setLogLevel(level)` and
  `logEnabled(level)` (`hashi/log`), `serverConfig()` (`hashi/http/config`),
  `wsHandler()` (`hashi/ws/session`) and `sseHandler()` (`hashi/sse/session`).
  `logLevel = error` becomes `setLogLevel(error)`.

## [0.1.6] - 2026-10-06

### Added

- `maxInflightBytes` (`hashi/http/config`) and the byte count it gates on
  (`hashi/http/connreg`): the acceptor refuses new connections at an
  aggregate budget of bytes buffered across all connections; 0 is no
  budget, and a negative value is refused by `validateServerConfig`.
- WebSocket keepalive: a `wsRecv` parked on a quiet peer sends a PING
  every `wsPingIntervalMs` (default 20 s) of inbound silence and, after
  `wsIdleTimeoutMs` (default 60 s), CLOSE 1001 and returns `wmClose`.
  Only inbound bytes reset the clock. `wsIdleClosedTotal`
  (`hashi/http/connreg`) counts these closes. With `userTimeoutMs` at 0, a
  PING, PONG or CLOSE the reader blocks on behind a stalled writer (direct
  mode) is cut off by the reap backstop 5 s past the idle timeout.
- `deadlineOf` (`hashi/http/connreg`): the reap deadline armed for an fd.
- `waitReadableUntil` (`hashi/loop`): wait for an fd to become readable,
  with a deadline.
- `validateServerConfig` (`hashi/http/config`); `serve` logs the reason and
  exits 1 on a config it rejects.
- `lingerMs` (default 5 s, 0 = off) and `lingerIdleMs` (default 1 s)
  (`hashi/http/config`): the lingering close after a rejection.
  `lingeringNow`, `lingerClosedTotal`, `lingerCap` and `setLingerCap`
  (`hashi/http/connreg`) report and bound it; `shutdownWrite`,
  `hasPendingInput` and `openFileLimit` (`hashi/net`).
- `parseIpLiteral` (`hashi/net`): the canonical text of an IPv4 or IPv6
  literal, the form `peerAddress` renders, or "".
- `trustedProxyFaults` (`hashi/http/forwarded`): the `setTrustedProxies`
  entries refused, and why; `serve` logs them and exits 1.
- `forwardedWarning` (`hashi/http/forwarded`): the warning `clientIp` logs
  for a trusted proxy's forwarded headers.

### Changed

- **Upgrade note:** `serve` now REFUSES TO START when a
  `setTrustedProxies` entry is not a bare, unicast, specified IPv4/IPv6
  literal: no CIDR, hostname, port, zone id or brackets, and not
  `0.0.0.0`, `::` or multicast. Such entries previously matched nothing,
  silently. Check deployed `trusted_proxies` values before upgrading. A
  blank entry is dropped, not refused.
- Forwarded client addresses are parsed and canonicalised. Trusted
  proxies, `X-Real-IP` and `X-Forwarded-For` hops are compared as
  addresses, so `::ffff:127.0.0.1` matches `127.0.0.1`. A trusted proxy's
  forwarded headers that name no usable client now give an unattributed
  `remoteAddress` (`""`) instead of the raw string: an `X-Real-IP` and
  right-most untrusted `X-Forwarded-For` hop that are not IP literals, a
  walk that finds only trusted hops, or more than one `X-Real-IP` line with
  no usable `X-Forwarded-For`. The `X-Forwarded-For` walk stops at the
  first hop it cannot use instead of skipping it. Repeated
  `X-Forwarded-For` lines are joined in order; more than one `X-Real-IP`
  line is ignored. `attributedClientIp` takes every `X-Real-IP` line and
  the joined `X-Forwarded-For`.
- `clientIp` logs a warning, at most once a minute per proxy and kind on
  each worker thread, when a trusted proxy appends `X-Forwarded-For`
  without overwriting `X-Real-IP` (`X-Real-IP` equals neither the last
  hop nor the right-most untrusted one), sends more than one `X-Real-IP`,
  or sends one that is not an IP literal. A proxy that passes both client
  headers through unchanged is not detected.

- `decodeChunked` appends to `body` and reports its consumed prefix when
  incomplete; the driver resumes rather than restarts, so a chunked body
  arriving in N reads costs one pass, not N (was O(n²) in body size).
- `defaultServerConfig` ships the idle reaper (30 s) and kernel dead-peer
  detection (60/10/3) on. The reaper's `idleTimeoutMs` covers HTTP reads
  only; WebSocket reads are covered by the keepalive above.
- `userTimeoutMs` (`TCP_USER_TIMEOUT`) defaults to 60 s, was off: a
  connection, HTTP or WebSocket, whose sent data stays unacknowledged or
  whose peer holds a zero window for 60 s is reset by the kernel.
- Each WebSocket frame is written whole under a per-connection guard, fair
  to waiting writers, so the reader's PONG, PING or CLOSE no longer lands
  inside a data frame another task is part-way through writing, nor waits
  indefinitely behind one; once a CLOSE has been written, data frames are
  refused (`wsSend`/`wsWriteAll` return false).
- The `maxInflightBytes` count includes a fragmented WebSocket message while
  it is assembled (`assembledLen`, `hashi/ws/protocol`).

### Fixed

- A large response to a client that half-closed its end (shutdown of its
  write side) was cut short on io_uring: the ring completed the write with
  `-EAGAIN` on the `O_NONBLOCK` socket, which was taken for a vanished peer,
  so a 32 MiB body arrived as 3 to 8 MB followed by a clean EOF. `waitWrite`
  and `waitRead` now wait for readiness and retry on `EAGAIN`, backing off
  (1 ms doubling to 1 s) when the poll wakes on the half-close without
  readiness, so a stalled peer costs one attempt a second. `readNow`,
  `writeNow` and `writevNow` are non-blocking per call (`MSG_DONTWAIT`)
  instead of per socket.
- `maxRequestHead` limits the request line and header section exactly: a
  complete one longer than the limit, through the blank line that ends it,
  is answered 431. Only an incomplete header section was checked before,
  so one up to about 4 KiB over the limit was served, WebSocket upgrades
  included. `validateServerConfig` refuses a limit of 0 or less.
- Responses the server sends just before closing the connection (400, 403,
  413, 426, 431, and a middleware claim on a WebSocket upgrade or SSE
  request) carry `Connection: close` (RFC 9112 §9.6).
- A 413, 431, 426 or 403, or a middleware claim on an upgrade or SSE
  request with bytes behind it, sent to a client still sending, could be
  lost to a reset: the driver closed with the client's bytes unread. It now
  half-closes and drains for up to `lingerMs` first.

### Security

- Adversarial review and penetration pass; see `doc/security-review.md`.

## [0.1.5] - 2026-10-01

### Added

- `readNow`, `writevNow` and `yieldTask` (`hashi/loop`): a direct read of
  what has arrived, a direct gather write, and a yield to the pool's other
  tasks.
- `HeadBuf` and `serializeHead` (`hashi/http/request`): a response head
  written into fixed storage; `sendsBody`; `clear` for a reused `Request`.
- `route` (`hashi/http/router`): `dispatchFull` on a request the caller owns.

### Changed

- A connection reads what has already arrived before waiting on the ring,
  and its head, body and response steps finish without suspending when the
  bytes are at hand; each such request then yields once so a busy
  connection cannot hold its worker.
- Each response is written from a per-connection head buffer and its body
  in one `writev`; the router matches in place and attaches path params to
  the request rather than copying it; header fields are parsed into the
  request's own storage.
- Release builds (`-d:release`, `-d:danger`; not Windows) use link-time
  optimisation.
- On 4 CPUs, plaintext keep-alive throughput is about 27% higher than 0.1.4
  and median latency about a quarter lower; p99 is lower at 64 connections
  and somewhat higher at 512.
- CI runs the fuzzers, and on GitHub the Autobahn suite.

## [0.1.4] - 2026-10-01

### Added

- `workTurn` (`hashi/loop`): one worker's turn on the calling thread, pool
  tasks and then the thread's own lane.
- `writeNow` (`hashi/loop`): a direct non-blocking write of what the kernel
  takes without waiting.
- `findCrlf` and `findCrlfCrlf` (`hashi/buffer`), `eqIgnoreCase`
  (`hashi/http/request`), `isTrustedProxy` (`hashi/http/forwarded`).

### Changed

- `runLoop` takes worker turns, so the thread that runs the server works
  alongside the pool instead of leaving a CPU idle.
- `writeAll` writes what the socket buffer takes at once and waits on the
  ring only for the rest.
- The request path does less per request: line ends are found with
  `memchr`, the `Date` line is formatted once a second per thread, the
  response is built in one presized string, a direct peer's client address
  is settled once per connection, and field names are compared with a
  length check first. On 4 CPUs, plaintext keep-alive throughput is 20–38%
  higher than 0.1.3, with p99 latency the same or lower.

## [0.1.3] - 2026-09-29

### Fixed

- `spawnTask` returns once the task is queued. On Nimony at and after
  nim-lang/nimony#2569, where a regular proc's call of a `.passive` proc
  runs it to completion, it waited for the task to finish, so the accept
  loop served one keep-alive connection at a time (about 96k req/s against
  570k). CI is pinned to `564d789e`.

## [0.1.2] - 2026-09-19

### Fixed

- A response after which the server will close the connection (the request
  said `Connection: close`, or was HTTP/1.0) now carries `Connection: close`
  (RFC 9112 §9.6), so clients stop sending another request into a socket
  about to close.
- The listen backlog is 4096 (was 128): under a thousand connections opening
  and closing per request, the short queue dropped SYNs and the p99 latency
  was the client's retransmit timer.

## [0.1.1] - 2026-09-18

### Fixed

- Builds on Nimony at and after nim-lang/nimony#2539, where a proc type is
  not-nil by default: the optional handlers (error, not-found, WebSocket,
  SSE, boot task) are declared `nil`-able and presence is a nil check. CI
  is pinned to `927296de`.

### Changed

- `doc/benchmarks.md` is rewritten around one measured session and adds
  cps-http as a third server; the README table follows it.

### Removed

- `Router.hasErrorHandler` and `Router.hasNotFound`; test `errorHandler`
  and `notFound` against `nil` instead.

## [0.1.0] - 2026-09-17

First release: an HTTP/1.1 and WebSocket server for Nimony, the Nim 3
compiler, with no dependencies beyond the Nimony standard library.

### Added

- HTTP/1.1 (RFC 9112): Content-Length and chunked bodies, keep-alive and
  pipelining, request-smuggling checks, size limits, an idle reaper, TCP
  keepalive.
- A router with `:param` captures, `*` and `**` wildcards, 405 versus 404,
  a not-found fallback, before and after middleware, and per-request
  error handling on Nimony's `ErrorCode` model.
- WebSocket (RFC 6455): fragmentation, UTF-8 and close-code validation,
  an origin allowlist, a sequential `.passive` handler API, an optional
  lane-prioritised outbound queue for connections written by several
  tasks, and secondary WebSocket-only listeners.
- Server-Sent Events, `multipart/form-data`, trusted-proxy client IP
  attribution, and a status-aware access log.
- Conformance: the Autobahn WebSocket suite passes with no failures; a
  raw-socket WebSocket harness and seven parser fuzzers gate CI.

[Unreleased]: https://github.com/kaitakeradiology/hashi/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/kaitakeradiology/hashi/compare/v0.2.3...v0.3.0
[0.2.3]: https://github.com/kaitakeradiology/hashi/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/kaitakeradiology/hashi/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/kaitakeradiology/hashi/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/kaitakeradiology/hashi/compare/v0.1.10...v0.2.0
[0.1.10]: https://github.com/kaitakeradiology/hashi/compare/v0.1.9...v0.1.10
[0.1.9]: https://github.com/kaitakeradiology/hashi/compare/v0.1.8...v0.1.9
[0.1.8]: https://github.com/kaitakeradiology/hashi/compare/v0.1.7...v0.1.8
[0.1.7]: https://github.com/kaitakeradiology/hashi/compare/v0.1.6...v0.1.7
[0.1.6]: https://github.com/kaitakeradiology/hashi/compare/v0.1.5...v0.1.6
[0.1.5]: https://github.com/kaitakeradiology/hashi/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/kaitakeradiology/hashi/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/kaitakeradiology/hashi/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/kaitakeradiology/hashi/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/kaitakeradiology/hashi/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/kaitakeradiology/hashi/releases/tag/v0.1.0
