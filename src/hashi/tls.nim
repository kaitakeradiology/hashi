## TLS sessions on aws-lc, with the caller moving the bytes.
##
## A session never touches a socket. The caller hands it the ciphertext it
## read from the peer (`feed`), asks it for progress (`handshake`, `read`,
## `write`), and sends what the session has ready (`output`, `clearOutput`).
## That keeps the connection's reads, writes, deadlines and backpressure
## where they already are.
##
## This module is the only one that links aws-lc, and nothing imports it
## unless the build asks for TLS. It needs an aws-lc installed with
## `-DBUILD_SHARED_LIBS=1 -DENABLE_DIST_PKG=1`, which names the libraries
## `libssl-awslc` and `libcrypto-awslc` so that they sit beside a system
## OpenSSL; pass the compiler the header and library directories (see
## `doc/building.md`).
##
## A context is shared by every session made from it and may be used from
## any thread. A session belongs to one task at a time: its calls must not
## overlap. `tlsError` reads the calling thread's error queue, so ask for it
## straight after the call that failed.

{.passL: "-lssl-awslc -lcrypto-awslc".}

const
  SslH = "<openssl/ssl.h>"
  BioH = "<openssl/bio.h>"
  ErrH = "<openssl/err.h>"

type
  RawPtr = nil pointer

proc TLS_server_method(): RawPtr {.importc, header: SslH.}
proc TLS_client_method(): RawPtr {.importc, header: SslH.}
proc SSL_CTX_new(meth: RawPtr): RawPtr {.importc, header: SslH.}
proc SSL_CTX_free(ctx: RawPtr) {.importc, header: SslH.}
proc SSL_CTX_use_certificate_chain_file(ctx: RawPtr; file: cstring): cint {.importc, header: SslH.}
proc SSL_CTX_use_PrivateKey_file(ctx: RawPtr; file: cstring; typ: cint): cint {.importc, header: SslH.}
proc SSL_CTX_check_private_key(ctx: RawPtr): cint {.importc, header: SslH.}
proc SSL_CTX_load_verify_locations(ctx: RawPtr; file: cstring; dir: RawPtr): cint {.importc, header: SslH.}
proc SSL_CTX_set_verify(ctx: RawPtr; mode: cint; callback: RawPtr) {.importc, header: SslH.}
proc SSL_CTX_set_min_proto_version(ctx: RawPtr; version: uint16): cint {.importc, header: SslH.}
proc SSL_CTX_set_max_proto_version(ctx: RawPtr; version: uint16): cint {.importc, header: SslH.}
proc SSL_new(ctx: RawPtr): RawPtr {.importc, header: SslH.}
proc SSL_free(ssl: RawPtr) {.importc, header: SslH.}
proc SSL_set_bio(ssl, rbio, wbio: RawPtr) {.importc, header: SslH.}
proc SSL_get_rbio(ssl: RawPtr): RawPtr {.importc, header: SslH.}
proc SSL_get_wbio(ssl: RawPtr): RawPtr {.importc, header: SslH.}
proc SSL_set_accept_state(ssl: RawPtr) {.importc, header: SslH.}
proc SSL_set_connect_state(ssl: RawPtr) {.importc, header: SslH.}
proc SSL_set1_host(ssl: RawPtr; hostname: cstring): cint {.importc, header: SslH.}
proc SSL_set_tlsext_host_name(ssl: RawPtr; name: cstring): cint {.importc, header: SslH.}
proc SSL_do_handshake(ssl: RawPtr): cint {.importc, header: SslH.}
proc SSL_read(ssl: RawPtr; buf: RawPtr; num: cint): cint {.importc, header: SslH.}
proc SSL_write(ssl: RawPtr; buf: RawPtr; num: cint): cint {.importc, header: SslH.}
proc SSL_shutdown(ssl: RawPtr): cint {.importc, header: SslH.}
proc SSL_get_error(ssl: RawPtr; ret: cint): cint {.importc, header: SslH.}
proc SSL_get_version(ssl: RawPtr): cstring {.importc, header: SslH.}
proc BIO_s_mem(): RawPtr {.importc, header: BioH.}
proc BIO_new(meth: RawPtr): RawPtr {.importc, header: BioH.}
proc BIO_free(bio: RawPtr): cint {.importc, header: BioH.}
proc BIO_write(bio: RawPtr; data: RawPtr; len: cint): cint {.importc, header: BioH.}
proc BIO_reset(bio: RawPtr): cint {.importc, header: BioH.}
proc BIO_mem_contents(bio: RawPtr; contents: RawPtr; len: ptr csize_t): cint {.importc, header: BioH.}
proc ERR_clear_error() {.importc, header: ErrH.}
proc ERR_get_error(): uint32 {.importc, header: ErrH.}
proc ERR_error_string_n(code: uint32; buf: cstring; len: csize_t) {.importc, header: ErrH.}

const
  FiletypePem = 1.cint
  VerifyPeer = 1.cint
  ErrorWantRead = 2.cint
  ErrorWantWrite = 3.cint
  ErrorZeroReturn = 6.cint

type
  TlsContext* = object
    ## The certificate, key, trust and protocol settings sessions are made
    ## from. Release it with `free` once no session made from it is left.
    raw: RawPtr

  TlsSession* = object
    ## One connection's TLS state. Release it with `free`.
    raw: RawPtr
    failed: bool      ## a fatal error was reported: no call succeeds after it
    ended: bool       ## the peer closed its side in order

  TlsStep* = enum
    tsDone        ## the handshake is complete
    tsWantInput   ## it needs more ciphertext from the peer
    tsFailed      ## it failed; the session is finished

  TlsVersion* = enum
    tls12, tls13

const
  TlsWantInput* = -2
    ## `read`'s answer when the session needs more ciphertext from the peer
    ## before it can produce plaintext.

proc tlsError*(): string =
  ## The reason for the calling thread's most recent failure, in the
  ## library's words, and clear it. Empty when there is none.
  result = ""
  let code = ERR_get_error()
  if code != 0'u32:
    var buf = default(array[256, char])
    ERR_error_string_n(code, cast[cstring](addr buf[0]), csize_t(buf.len))
    buf[buf.len - 1] = '\0'
    result = fromCString(cast[cstring](addr buf[0]))
  ERR_clear_error()

proc usable*(ctx: TlsContext): bool {.inline.} =
  ## Whether `ctx` holds a context sessions can be made from.
  ctx.raw != nil

proc usable*(s: TlsSession): bool {.inline.} =
  ## Whether `s` holds a session, failed or not.
  s.raw != nil

proc free*(ctx: var TlsContext) =
  ## Release the context. Sessions already made from it stay valid.
  if ctx.raw != nil:
    SSL_CTX_free(ctx.raw)
    ctx.raw = nil

proc wire(v: TlsVersion): uint16 =
  case v
  of tls12: 0x0303'u16
  of tls13: 0x0304'u16

proc setVersions*(ctx: TlsContext; lowest, highest: TlsVersion): bool =
  ## The protocol versions sessions made from `ctx` will negotiate. False,
  ## with nothing changed, for an empty range or an unusable context.
  if ctx.raw == nil or lowest > highest: return false
  result = SSL_CTX_set_min_proto_version(ctx.raw, wire(lowest)) == 1 and
           SSL_CTX_set_max_proto_version(ctx.raw, wire(highest)) == 1

proc serverContext*(certFile, keyFile: string; ctx: var TlsContext): bool =
  ## Make `ctx` a server context presenting the PEM certificate chain in
  ## `certFile` (the server's own certificate first) with the PEM private
  ## key in `keyFile`. It accepts TLS 1.3 only until `setVersions` says
  ## otherwise. False, with `ctx` unusable and the reason in `tlsError`,
  ## when a file does not load or the key does not match the certificate.
  free(ctx)
  ERR_clear_error()
  let raw = SSL_CTX_new(TLS_server_method())
  if raw == nil: return false
  var cert = certFile
  var key = keyFile
  if SSL_CTX_set_min_proto_version(raw, wire(tls13)) == 1 and
     SSL_CTX_use_certificate_chain_file(raw, toCString(cert)) == 1 and
     SSL_CTX_use_PrivateKey_file(raw, toCString(key), FiletypePem) == 1 and
     SSL_CTX_check_private_key(raw) == 1:
    ctx.raw = raw
    result = true
  else:
    SSL_CTX_free(raw)
    result = false

proc clientContext*(caFile: string; ctx: var TlsContext): bool =
  ## Make `ctx` a client context that accepts a server only when its
  ## certificate chains to one in the PEM file `caFile` and names the host
  ## given to `newClientSession`. TLS 1.3 only until `setVersions` says
  ## otherwise. False, with `ctx` unusable and the reason in `tlsError`,
  ## when the file does not load.
  free(ctx)
  ERR_clear_error()
  let raw = SSL_CTX_new(TLS_client_method())
  if raw == nil: return false
  var ca = caFile
  if SSL_CTX_set_min_proto_version(raw, wire(tls13)) == 1 and
     SSL_CTX_load_verify_locations(raw, toCString(ca), nil) == 1:
    SSL_CTX_set_verify(raw, VerifyPeer, nil)
    ctx.raw = raw
    result = true
  else:
    SSL_CTX_free(raw)
    result = false

proc newSession(ctx: TlsContext): TlsSession =
  ## A session reading from and writing to memory; unusable when `ctx` is,
  ## or when memory runs out.
  result = TlsSession(raw: nil, failed: false, ended: false)
  if ctx.raw == nil: return
  let ssl = SSL_new(ctx.raw)
  if ssl == nil: return
  let rbio = BIO_new(BIO_s_mem())
  let wbio = BIO_new(BIO_s_mem())
  if rbio == nil or wbio == nil:
    if rbio != nil: discard BIO_free(rbio)
    if wbio != nil: discard BIO_free(wbio)
    SSL_free(ssl)
    return
  SSL_set_bio(ssl, rbio, wbio)      # the session owns both from here
  result.raw = ssl

proc newServerSession*(ctx: TlsContext): TlsSession =
  ## A session for a connection just accepted. Unusable (see `usable`) when
  ## `ctx` is or memory runs out; every call on it then fails.
  result = newSession(ctx)
  if result.raw != nil: SSL_set_accept_state(result.raw)

proc newClientSession*(ctx: TlsContext; host: string): TlsSession =
  ## A session for a connection to `host`, the name the server's
  ## certificate must carry. Unusable when `ctx` is or memory runs out.
  result = newSession(ctx)
  if result.raw != nil:
    var h = host
    if SSL_set1_host(result.raw, toCString(h)) == 1 and
       SSL_set_tlsext_host_name(result.raw, toCString(h)) == 1:
      SSL_set_connect_state(result.raw)
    else:
      SSL_free(result.raw)
      result.raw = nil

proc free*(s: var TlsSession) =
  ## Release the session. Harmless on one already released.
  if s.raw != nil:
    SSL_free(s.raw)
    s.raw = nil

proc feed*(s: var TlsSession; data: nil pointer; n: int): bool =
  ## Give the session `n` bytes of ciphertext received from the peer. The
  ## bytes are copied. False when the session cannot take them.
  if s.raw == nil or s.failed or data == nil or n <= 0 or n > high(int32).int:
    return false
  result = BIO_write(SSL_get_rbio(s.raw), data, n.cint) == n.cint

proc settle(s: var TlsSession; ret: cint): int =
  ## What a call that returned `ret` <= 0 means: `TlsWantInput`, 0 for the
  ## peer's orderly close, or -1 with the session failed.
  let e = SSL_get_error(s.raw, ret)
  if e == ErrorWantRead or e == ErrorWantWrite:
    result = TlsWantInput
  elif e == ErrorZeroReturn:
    s.ended = true
    result = 0
  else:
    s.failed = true
    result = -1

proc handshake*(s: var TlsSession): TlsStep =
  ## Advance the handshake with what has been fed. Whatever the answer,
  ## there may be `output` to send: the next flight, or the alert that
  ## explains a failure.
  if s.raw == nil or s.failed: return tsFailed
  ERR_clear_error()
  let r = SSL_do_handshake(s.raw)
  if r == 1: return tsDone
  result = if settle(s, r) == TlsWantInput: tsWantInput else: tsFailed
  if result == tsFailed: s.failed = true

proc read*(s: var TlsSession; buf: pointer; len: int): int =
  ## Decrypt up to `len` bytes into `buf`: the count, 0 once the peer has
  ## closed its side in order, `TlsWantInput` when more ciphertext is
  ## needed first, or -1 on an error (`tlsError`), after which the session
  ## is finished. Completes the handshake first if it has not been.
  if s.raw == nil or s.failed: return -1
  if s.ended: return 0
  if len <= 0: return TlsWantInput
  ERR_clear_error()
  let r = SSL_read(s.raw, buf, cint(min(len, high(int32).int)))
  result = if r > 0: r.int else: settle(s, r)

proc write*(s: var TlsSession; data: nil pointer; len: int): int =
  ## Encrypt the `len` bytes at `data` into the session's output: `len`
  ## when all of it was taken, `TlsWantInput` when the handshake is not yet
  ## complete, or -1 on an error, after which the session is finished.
  if s.raw == nil or s.failed: return -1
  if len <= 0 or data == nil: return 0
  result = 0
  while result >= 0 and result < len:
    ERR_clear_error()
    let r = SSL_write(s.raw, cast[RawPtr](cast[uint](data) + uint(result)),
                      cint(min(len - result, high(int32).int)))
    if r > 0: result = result + r.int
    else: return settle(s, r)

proc output*(s: TlsSession; data: var nil pointer): int =
  ## The ciphertext waiting to be sent: its length, with `data` pointing at
  ## it. The bytes stay valid until the next call on the session; once they
  ## are sent or copied, `clearOutput` discards them.
  data = nil
  if s.raw == nil: return 0
  var p: RawPtr = nil
  var n = csize_t(0)
  if BIO_mem_contents(SSL_get_wbio(s.raw), cast[RawPtr](addr p), addr n) != 1: return 0
  data = p
  result = n.int

proc clearOutput*(s: var TlsSession) =
  ## Discard everything `output` reported.
  if s.raw != nil: discard BIO_reset(SSL_get_wbio(s.raw))

proc takeOutput*(s: var TlsSession; dst: var string) =
  ## Append the waiting ciphertext to `dst` and discard it from the session.
  var p: nil pointer = nil
  let n = output(s, p)
  if n > 0 and p != nil:
    let old = dst.len
    let d = beginStore(dst, old + n, old)
    copyMem(d, p, n)
    endStore(dst)
    clearOutput(s)

proc shutdown*(s: var TlsSession) =
  ## Queue the notice that this side will send no more. It is `output` to
  ## send like any other; the peer's own notice arrives as `read`'s 0.
  if s.raw != nil and not s.failed:
    ERR_clear_error()
    discard SSL_shutdown(s.raw)

proc version*(s: TlsSession): string =
  ## The negotiated protocol version, for example `"TLSv1.3"`. Meaningful
  ## once the handshake is done.
  result = ""
  if s.raw != nil:
    let v = SSL_get_version(s.raw)
    if v != nil: result = fromCString(v)
