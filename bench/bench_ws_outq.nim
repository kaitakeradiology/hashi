## WebSocket outbound-queue latency benchmark: control-reply latency against a
## rate-limited client, over loopback TCP, through the real hashi outq.
##
## A server behind a reverse proxy writes to a loopback TCP socket. A control message
## jumps the STREAM backlog in `hashi/ws/outq`, but still waits behind every
## byte already in the server's send buffer (bounded by `setWsSendBuf`) and in
## the peer's receive buffer. Latency is therefore about
## `(outq + rcvq) / drain rate`; this rig measures all three and prints them.
## Its purpose is the epoll vs io_uring A/B: build it twice (see ws_outq.sh)
## and compare. The backend is a compile-time choice (`-d:nimIoringNoUring`
## selects epoll), so one binary cannot compare both.
##
## Server side: `newOutQueue` + `useOutQueue` (which applies the pacing buffer)
## + `wsWriterLoop`, the shipped server path. Client side: one reader thread
## walks every connection with its own token bucket, scans frame headers
## without copying stream payload, and takes the stamp from each control reply.
##
## Env: BENCH_RATE (bytes/s per client; unset sweeps 0.5/1.5/3/7 MB/s),
## BENCH_CONNS (1), BENCH_DUR_MS (4000), BENCH_RUNS (2), BENCH_PACING (bytes,
## hashi's default), BENCH_RCVBUF (cap the client receive buffer, default
## autotuned).

import std/[syncio, envvars, monotimes, ticketlocks]
from std/posix/posix import read, close
import hashi/loop
import hashi/net
import hashi/ws/session
import hashi/ws/outq
import hashi/ws/outq_writer

proc cIoctl(fd: cint; request: culong; arg: ptr cint): cint {.
  importc: "ioctl", header: "<sys/ioctl.h>".}
proc cUsleep(usec: cuint): cint {.importc: "usleep", header: "<unistd.h>".}
proc cConnect(fd: cint; a: pointer; l: cuint): cint {.
  importc: "connect", header: "<sys/socket.h>".}
proc cGetsockname(fd: cint; a: pointer; l: ptr cuint): cint {.
  importc: "getsockname", header: "<sys/socket.h>".}
proc cSocket(domain, typ, protocol: cint): cint {.
  importc: "socket", header: "<sys/socket.h>".}
proc cAccept(fd: cint; a: pointer; l: pointer): cint {.
  importc: "accept", header: "<sys/socket.h>".}
proc cSetsockopt(fd, level, optname: cint; optval: pointer; optlen: cuint): cint {.
  importc: "setsockopt", header: "<sys/socket.h>".}
proc cGetsockopt(fd, level, optname: cint; optval: pointer;
                 optlen: ptr cuint): cint {.
  importc: "getsockopt", header: "<sys/socket.h>".}

type
  RLimit {.importc: "struct rlimit", header: "<sys/resource.h>".} = object
    rlim_cur: culong
    rlim_max: culong
  Linger {.importc: "struct linger", header: "<sys/socket.h>".} = object
    l_onoff: cint
    l_linger: cint

proc cGetrlimit(res: cint; l: ptr RLimit): cint {.
  importc: "getrlimit", header: "<sys/resource.h>".}
proc cSetrlimit(res: cint; l: ptr RLimit): cint {.
  importc: "setrlimit", header: "<sys/resource.h>".}

const
  AfInet = 2.cint
  SockStream = 1.cint
  SolSocket = 1.cint
  SoSndBuf = 7.cint
  SoRcvBuf = 8.cint
  SoLinger = 13.cint
  RlimitNofile = 7.cint
  SiocOutq = 0x5411.culong   ## bytes in our send queue (server fd)
  SiocInq = 0x541B.culong    ## bytes in the client's receive queue

  SampleIntervalNs = 2_000_000'i64
  SampleLinks = 16
  ChunkBytes = 32 * 1024
  CtlBytes = 1024
  CtlIntervalMs = 200
  ReadBufBytes = 32768

proc nowNs(): int64 = getMonoTime().ticks

proc raiseFdCeiling() =
  var l = default(RLimit)
  if cGetrlimit(RlimitNofile, addr l) == 0 and l.rlim_cur < l.rlim_max:
    l.rlim_cur = l.rlim_max
    discard cSetrlimit(RlimitNofile, addr l)

proc envInt(name: string; dflt: int): int =
  result = dflt
  if existsEnv(name):
    let s = getEnv(name)
    var v = 0
    var ok = s.len > 0
    var i = 0
    while ok and i < s.len:
      let d = ord(s[i]) - 48
      if d < 0 or d > 9:
        ok = false
      else:
        v = v * 10 + d
        i = i + 1
    if ok: result = v

# Producer coordination: main thread asks the producer to stop, producer says
# when it has.
type
  Cell = ref object
    lock: TicketLock
    stop: bool
    done: bool

proc setStop(c: Cell) =
  c.lock.acquire()
  c.stop = true
  c.lock.release()

proc isStopped(c: Cell): bool =
  c.lock.acquire()
  result = c.stop
  c.lock.release()

proc markDone(c: Cell) =
  c.lock.acquire()
  c.done = true
  c.lock.release()

proc isDone(c: Cell): bool =
  c.lock.acquire()
  result = c.done
  c.lock.release()

proc mkChunk(n: int): seq[byte] =
  result = newSeq[byte](n)
  var i = 0
  while i < n:
    result[i] = byte(83)
    i = i + 1

proc ctlPayload(stamp: int64; size: int): string =
  ## `C<stamp>|` plus filler: the stamp rides in the message, so latency needs
  ## no side table. Both ends share one process and one monotonic clock.
  result = "C" & $stamp & "|"
  while result.len < size:
    result.add 'p'

proc stampOf(s: string): int64 =
  result = 0'i64
  if s.len > 2 and s[0] == 'C':
    var i = 1
    var ok = true
    while ok and i < s.len and s[i] != '|':
      let d = ord(s[i]) - 48
      if d < 0 or d > 9:
        ok = false
      else:
        result = result * 10'i64 + int64(d)
        i = i + 1
    if not ok: result = 0'i64

proc sortAsc(xs: var seq[int64]) =
  ## Bottom-up merge sort: a cell at 1000 clients yields ~100k samples.
  let n = xs.len
  if n > 1:
    var tmp = newSeq[int64](n)
    var width = 1
    var inTmp = false
    while width < n:
      var i = 0
      while i < n:
        let mid = if i + width < n: i + width else: n
        let hi = if i + 2 * width < n: i + 2 * width else: n
        var l = i
        var r = mid
        var k = i
        while k < hi:
          if inTmp:
            if l < mid and (r >= hi or tmp[l] <= tmp[r]):
              xs[k] = tmp[l]
              l = l + 1
            else:
              xs[k] = tmp[r]
              r = r + 1
          else:
            if l < mid and (r >= hi or xs[l] <= xs[r]):
              tmp[k] = xs[l]
              l = l + 1
            else:
              tmp[k] = xs[r]
              r = r + 1
          k = k + 1
        i = i + 2 * width
      inTmp = not inTmp
      width = width * 2
    if inTmp:
      var c = 0
      while c < n:
        xs[c] = tmp[c]
        c = c + 1

proc pct(xs: seq[int64]; p: int): int64 =
  result = 0'i64
  if xs.len > 0:
    var idx = (xs.len * p) div 100
    if idx >= xs.len: idx = xs.len - 1
    result = xs[idx]

proc appendAll(dst: var seq[int64]; src: seq[int64]) =
  var i = 0
  while i < src.len:
    dst.add src[i]
    i = i + 1

proc padLeft(s: string; w: int): string =
  result = ""
  var i = s.len
  while i < w:
    result.add ' '
    i = i + 1
  result.add s

proc padRight(s: string; w: int): string =
  result = s
  while result.len < w:
    result.add ' '

proc oneDecimal(x: int64; scale: int64): string =
  ## x/scale with one decimal, no float formatting.
  let t = (x * 10'i64) div scale
  result = $(t div 10'i64) & "." & $(t mod 10'i64)

# ── the loopback TCP pair ────────────────────────────────────────────────────

let gRcvBuf = envInt("BENCH_RCVBUF", 0)
let gPacing = envInt("BENCH_PACING", DefaultPacingBytes)

proc pendingBytes(fd: cint): int =
  var v = 0.cint
  result = 0
  if cIoctl(fd, SiocInq, addr v) == 0: result = int(v)

proc residentBytes(fd: cint): int =
  var v = 0.cint
  result = 0
  if cIoctl(fd, SiocOutq, addr v) == 0: result = int(v)

proc effSndBuf(fd: cint): int =
  ## What the kernel actually granted (it doubles the request and has a floor).
  var v = 0.cint
  var l = cuint(sizeof(cint))
  result = 0
  if cGetsockopt(fd, SolSocket, SoSndBuf, addr v, addr l) == 0: result = int(v)

proc newTcpPair(serverFd, clientFd: var cint): bool =
  ## Loopback listen/connect/accept. The server half gets TCP_NODELAY as the
  ## accept path does (`setNoDelay`); the pacing buffer is applied later by
  ## `useOutQueue`, before any byte flows.
  result = false
  let lr = tryListenTcp(0'u16, 8, "127.0.0.1")
  if not lr.ok:
    echo "tcp listen failed at " & lr.stage
    return
  var sa = default(array[64, byte])   # opaque sockaddr storage, never parsed
  var salen = cuint(64)
  if cGetsockname(lr.fd, addr sa[0], addr salen) != 0:
    discard close(lr.fd)
    return
  let cfd = cSocket(AfInet, SockStream, 6.cint)
  if cfd < 0:
    discard close(lr.fd)
    return
  if gRcvBuf > 0:
    var rb = gRcvBuf.cint   # before connect, so it also bounds the window scale
    discard cSetsockopt(cfd, SolSocket, SoRcvBuf, addr rb, cuint(sizeof(rb)))
  if cConnect(cfd, addr sa[0], salen) != 0:
    discard close(cfd)
    discard close(lr.fd)
    return
  var afd = -1.cint
  var tries = 0
  while afd < 0 and tries < 1000:
    afd = cAccept(lr.fd, cast[pointer](0), cast[pointer](0))
    if afd < 0:
      discard cUsleep(1000'u32)
      tries = tries + 1
  discard close(lr.fd)
  if afd < 0:
    discard close(cfd)
    return
  net.setNoDelay(afd)
  setNonBlocking(afd)
  setNonBlocking(cfd)
  serverFd = afd
  clientFd = cfd
  result = true

# ── frame scanner ────────────────────────────────────────────────────────────

type
  Scanner = object
    hdr: array[10, byte]
    hdrHave: int
    hdrNeed: int
    remaining: int64     ## payload bytes still to consume for this frame
    keep: bool           ## text frame: a control reply, accumulate it
    pay: string
    bad: bool            ## masked or malformed

  Link = ref object
    cell: Cell
    ws: WsConn
    q: OutQueue
    wFd: cint
    pFd: cint
    sc: Scanner
    consumed: int64
    nbytes: int64
    outstanding: seq[int64]
    nextCtl: int64
    quiet: bool

proc scanBytes(sc: var Scanner; buf: seq[byte]; n: int; stamps: var seq[int64]) =
  ## Walk `n` bytes of server->client frames. Stream (binary) payload is
  ## skipped with one index add; only text frames (control replies) are copied.
  var i = 0
  while i < n and not sc.bad:
    if sc.remaining > 0'i64:
      var take = n - i
      if int64(take) > sc.remaining: take = int(sc.remaining)
      if sc.keep:
        var k = 0
        while k < take:
          sc.pay.add char(buf[i + k])
          k = k + 1
      i = i + take
      sc.remaining = sc.remaining - int64(take)
      if sc.remaining == 0'i64 and sc.keep:
        let st = stampOf(sc.pay)
        if st > 0'i64: stamps.add st
        sc.pay = ""
        sc.keep = false
    else:
      sc.hdr[sc.hdrHave] = buf[i]
      sc.hdrHave = sc.hdrHave + 1
      i = i + 1
      if sc.hdrHave == 2:
        let b1 = int(sc.hdr[1])
        if (b1 and 0x80) != 0:
          sc.bad = true     # servers must not mask
        else:
          let len7 = b1 and 0x7F
          if len7 < 126: sc.hdrNeed = 2
          elif len7 == 126: sc.hdrNeed = 4
          else: sc.hdrNeed = 10
      if (not sc.bad) and sc.hdrHave == sc.hdrNeed:
        let len7 = int(sc.hdr[1]) and 0x7F
        var plen = 0'i64
        if len7 < 126:
          plen = int64(len7)
        elif len7 == 126:
          plen = (int64(sc.hdr[2]) shl 8) or int64(sc.hdr[3])
        else:
          var v = 0'i64
          var k = 2
          while k < 10:
            v = (v shl 8) or int64(sc.hdr[k])
            k = k + 1
          plen = v
        sc.keep = (int(sc.hdr[0]) and 0x0F) == 0x1 and plen > 0'i64
        sc.remaining = plen
        sc.hdrHave = 0
        sc.hdrNeed = 2

# ── producer ─────────────────────────────────────────────────────────────────

proc streamProducer(c: Cell; q: OutQueue; chunk: seq[byte]) {.passive.} =
  ## Saturating STREAM producer. `eqFull` is backpressure, not a dead client:
  ## park on the lane's space signal and retry.
  var running = true
  while running:
    if isStopped(c):
      running = false
    else:
      let r = wsEnqueue(q, lnStream, chunk, true, 1)
      if r == eqClosed:
        running = false
      elif r == eqFull:
        wsAwaitSpace(q)
  markDone(c)

proc startLink(lk: Link; chunk: seq[byte]) =
  ## Built in a helper so each link's task captures its own `lk`.
  lk.q = newOutQueue(pacingBytes = gPacing)
  useOutQueue(lk.ws, lk.q)
  spawnTask wsWriterLoop(lk.ws, lk.q)
  spawnTask streamProducer(lk.cell, lk.q, chunk)

proc newLink(wFd, pFd: cint): Link =
  result = Link(cell: Cell(stop: false, done: false),
                ws: newWsConn(wFd, "", "127.0.0.1"),
                q: default(OutQueue), wFd: wFd, pFd: pFd,
                sc: default(Scanner), consumed: 0'i64, nbytes: 0'i64,
                outstanding: @[], nextCtl: 0'i64, quiet: false)
  result.sc.hdrNeed = 2

# ── one cell ─────────────────────────────────────────────────────────────────

type
  CellResult = object
    lat: seq[int64]        ## stamp -> client receipt, microseconds
    censored: int          ## replies the window never saw (counted at lower bound)
    starved: int           ## polls with budget to spend and an empty socket
    polls: int
    bytes: int64
    wallMs: int64
    sndBuf: int
    resident: seq[int64]   ## SIOCOUTQ samples
    downstream: seq[int64] ## SIOCINQ samples

proc removeStamp(xs: var seq[int64]; st: int64) =
  var kept: seq[int64] = @[]
  var i = 0
  while i < xs.len:
    if xs[i] != st: kept.add xs[i]
    i = i + 1
  xs = kept

proc runCell(rateBps: int; durMs: int; conns: int): CellResult =
  result = CellResult(lat: @[], censored: 0, starved: 0, polls: 0, bytes: 0'i64,
                      wallMs: 0'i64, sndBuf: 0, resident: @[], downstream: @[])
  let chunk = mkChunk(ChunkBytes)
  var links: seq[Link] = @[]
  var made = 0
  var setupOk = true
  while made < conns and setupOk:
    var wFd = 0.cint
    var pFd = 0.cint
    if not newTcpPair(wFd, pFd):
      echo "socket pair failed at link " & $made & " (raise ulimit -n?)"
      setupOk = false
    else:
      links.add newLink(wFd, pFd)
      made = made + 1
  if not setupOk or links.len == 0:
    return
  var li = 0
  while li < links.len:
    startLink(links[li], chunk)
    li = li + 1
  result.sndBuf = effSndBuf(links[0].wFd)

  # Token bucket from ABSOLUTE elapsed time: incremental refill truncates to
  # zero on fast passes and silently under-delivers. Spend is capped at one
  # burst (20 ms of link) so an idle moment is not repaid as a spike.
  let burstCap = if rateBps div 50 > 4096: rateBps div 50 else: 4096
  var readFloor = rateBps div 20
  if readFloor > 4096: readFloor = 4096
  if readFloor > burstCap div 2: readFloor = burstCap div 2   # == burstCap would pin every link eligible
  if readFloor < 256: readFloor = 256
  var buf = newSeq[byte](ReadBufBytes)
  var stamps: seq[int64] = @[]

  let t0 = nowNs()
  var nextSample = t0
  let deadline = t0 + int64(durMs) * 1_000_000'i64
  var lastByteAt = t0
  # Stagger first requests across one interval: N clients asking on the same
  # instant would measure a synchronised burst.
  li = 0
  while li < links.len:
    links[li].nextCtl = t0 +
      (int64(CtlIntervalMs) * 1_000_000'i64 * int64(li + 1)) div int64(links.len)
    li = li + 1

  var running = true
  while running:
    let now = nowNs()
    if now >= deadline:
      running = false
    else:
      if now >= nextSample:
        var si = 0
        while si < links.len and si < SampleLinks:
          result.resident.add int64(residentBytes(links[si].wFd))
          result.downstream.add int64(pendingBytes(links[si].pFd))
          si = si + 1
        nextSample = now + SampleIntervalNs

      let allowed = (int64(rateBps) * (now - t0)) div 1_000_000_000'i64
      var readAny = 0
      var minConsumed = -1'i64
      var lj = 0
      while lj < links.len:
        let lk = links[lj]
        var budget = int(allowed - lk.consumed)
        if budget < 0: budget = 0
        if budget > burstCap: budget = burstCap

        if now >= lk.nextCtl:
          discard wsEnqueue(lk.q, lnControl, ctlPayload(now, CtlBytes), false)
          lk.outstanding.add now
          lk.nextCtl = lk.nextCtl + int64(CtlIntervalMs) * 1_000_000'i64

        if budget >= readFloor:
          var want = budget
          if want > ReadBufBytes: want = ReadBufBytes
          result.polls = result.polls + 1
          let n = read(lk.pFd, addr buf[0], want)
          if n <= 0:
            result.starved = result.starved + 1
          else:
            readAny = readAny + n
            lk.consumed = lk.consumed + int64(n)
            result.bytes = result.bytes + int64(n)
            lastByteAt = nowNs()
            stamps.setLen(0)
            scanBytes(lk.sc, buf, n, stamps)
            var si2 = 0
            while si2 < stamps.len:
              result.lat.add (lastByteAt - stamps[si2]) div 1000'i64
              removeStamp(lk.outstanding, stamps[si2])
              si2 = si2 + 1
        else:
          if minConsumed < 0'i64 or lk.consumed < minConsumed:
            minConsumed = lk.consumed
        lj = lj + 1

      discard pumpIo(0)
      if readAny <= 0:
        # Nothing readable: sleep until the least-served link's budget crosses
        # the floor, at most 1 ms.
        var sleepUs = 1000
        if minConsumed >= 0'i64:
          let dueNs = t0 + ((minConsumed + int64(readFloor)) *
                            1_000_000_000'i64) div int64(rateBps)
          let waitNs = dueNs - nowNs()
          if waitNs <= 0'i64:
            sleepUs = 0
          else:
            let us = int(waitNs div 1000'i64)
            if us < sleepUs: sleepUs = us
        if sleepUs > 0:
          discard cUsleep(uint32(sleepUs))

  let endNs = nowNs()
  result.wallMs = (endNs - t0) div 1_000_000'i64
  li = 0
  while li < links.len:
    var ci = 0
    while ci < links[li].outstanding.len:
      result.lat.add (endNs - links[li].outstanding[ci]) div 1000'i64
      result.censored = result.censored + 1
      ci = ci + 1
    li = li + 1

  # Teardown: stop producers, drain until they exit (a producer parked on
  # space only wakes as the writer pops), then close the queues and drain the
  # CLOSE frames.
  li = 0
  while li < links.len:
    setStop(links[li].cell)
    li = li + 1
  var guard = 0
  var allDone = false
  while guard < 3000 and not allDone:
    discard pumpIo(0)
    var got = 0
    allDone = true
    var l2 = 0
    while l2 < links.len:
      let lk = links[l2]
      let n2 = read(lk.pFd, addr buf[0], ReadBufBytes)
      if n2 > 0: got = got + n2
      if not isDone(lk.cell): allDone = false
      l2 = l2 + 1
    if got <= 0:
      discard cUsleep(1000'u32)
      guard = guard + 1
  li = 0
  while li < links.len:
    submitAll(closeQueue(links[li].q))
    li = li + 1
  var g2 = 0
  while g2 < 300:
    discard pumpIo(0)
    var got2 = 0
    var l3 = 0
    while l3 < links.len:
      let n3 = read(links[l3].pFd, addr buf[0], ReadBufBytes)
      if n3 > 0: got2 = got2 + n3
      l3 = l3 + 1
    if got2 <= 0:
      discard cUsleep(1000'u32)
      g2 = g2 + 1

  # RST on close: a full matrix opens tens of thousands of connections, and a
  # graceful close would exhaust the ephemeral range in TIME_WAIT.
  var lg = Linger(l_onoff: 1.cint, l_linger: 0.cint)
  li = 0
  while li < links.len:
    discard cSetsockopt(links[li].wFd, SolSocket, SoLinger, addr lg, cuint(sizeof(lg)))
    discard cSetsockopt(links[li].pFd, SolSocket, SoLinger, addr lg, cuint(sizeof(lg)))
    closeFd(links[li].wFd)
    discard close(links[li].pFd)
    li = li + 1

# ── driver ───────────────────────────────────────────────────────────────────

initLoop()
raiseFdCeiling()

let durMs = envInt("BENCH_DUR_MS", 4000)
let runs = envInt("BENCH_RUNS", 2)
let conns = envInt("BENCH_CONNS", 1)
let rates = if existsEnv("BENCH_RATE"): @[envInt("BENCH_RATE", 1536 * 1024)]
            else: @[512 * 1024, 1536 * 1024, 3072 * 1024, 7168 * 1024]
let backend = when defined(nimIoringNoUring): "epoll" else: "io_uring"

echo "hashi WS outq latency: queued arm, loopback TCP, backend=" & backend &
     ", chunk=" & $ChunkBytes & "B ctl=" & $CtlBytes & "B every " & $CtlIntervalMs &
     "ms, " & $durMs & "ms/cell, " & $runs & " run(s)/cell"
echo "(rate is per client; delivered is aggregate; outq/rcvq are p50 of 2 ms"
echo " SIOCOUTQ/SIOCINQ samples; starv% = polls with budget and an empty socket;"
echo " cens = replies the window never saw, counted at their lower bound)"
echo ""
echo padRight("backend", 9) & padLeft("conns", 6) & padLeft("rate", 8) &
     padLeft("pacing", 8) & padLeft("sndbuf", 8) & padLeft("n", 6) &
     padLeft("cens", 5) & padLeft("p50ms", 7) & padLeft("p95ms", 7) &
     padLeft("p99ms", 7) & padLeft("p95spr", 7) & padLeft("MB/s", 8) &
     padLeft("outq", 7) & padLeft("rcvq", 7) & padLeft("starv%", 7)

var ri = 0
while ri < rates.len:
  let rate = rates[ri]
  var pooled: seq[int64] = @[]
  var pooledRes: seq[int64] = @[]
  var pooledDn: seq[int64] = @[]
  var runP95: seq[int64] = @[]
  var cens = 0
  var starved = 0
  var polls = 0
  var bytes = 0'i64
  var wall = 0'i64
  var sndBuf = 0
  var run = 0
  while run < runs:
    let r = runCell(rate, durMs, conns)
    var s = r.lat
    sortAsc(s)
    runP95.add pct(s, 95)
    appendAll(pooled, s)
    appendAll(pooledRes, r.resident)
    appendAll(pooledDn, r.downstream)
    cens = cens + r.censored
    starved = starved + r.starved
    polls = polls + r.polls
    bytes = bytes + r.bytes
    wall = wall + r.wallMs
    sndBuf = r.sndBuf
    run = run + 1
  sortAsc(pooled)
  sortAsc(pooledRes)
  sortAsc(pooledDn)
  sortAsc(runP95)
  let spread = if runP95.len > 0: runP95[runP95.len - 1] - runP95[0] else: 0'i64
  let mbps = if wall > 0: oneDecimal(bytes * 1000'i64 div wall, 1024'i64 * 1024'i64) else: "0.0"
  echo padRight(backend, 9) & padLeft($conns, 6) &
       padLeft($(rate div 1024) & "K", 8) &
       padLeft($(gPacing div 1024) & "K", 8) &
       padLeft($(sndBuf div 1024) & "K", 8) &
       padLeft($pooled.len, 6) & padLeft($cens, 5) &
       padLeft($(pct(pooled, 50) div 1000'i64), 7) &
       padLeft($(pct(pooled, 95) div 1000'i64), 7) &
       padLeft($(pct(pooled, 99) div 1000'i64), 7) &
       padLeft($(spread div 1000'i64), 7) &
       padLeft(mbps, 8) &
       padLeft($(pct(pooledRes, 50) div 1024'i64) & "K", 7) &
       padLeft($(pct(pooledDn, 50) div 1024'i64) & "K", 7) &
       padLeft($(if polls > 0: starved * 100 div polls else: 0), 7)
  ri = ri + 1

stopLoop()
