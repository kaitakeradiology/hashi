## The seams the Windows arm adds, checked on every platform:
##
##   - `claimPort` (SO_EXCLUSIVEADDRUSE on Windows, SO_REUSEADDR on Linux) reports
##     a failed setsockopt instead of hiding it, and `tryListenTcp` turns that
##     into a "sockopt" stage on Windows (fail CLOSED) while Linux, as always,
##     ignores it. The Linux half cannot make setsockopt fail on a live socket,
##     so the failure itself is driven with a bad fd; on Windows the same call
##     runs against Winsock (tests/run on deathstar).
##   - `listenError` renders the new stages.
##   - The deadline table is keyed by `fdSlot`: a POSIX fd is its own slot; a
##     Winsock handle (a multiple of four) is `handle shr 2`, so handles far
##     above the slot count are tracked, while the slot count stays as it is.
import std/syncio
when defined(posix):
  from std/posix/posix import close
import hashi/net      # on Windows also exports `close`
import hashi/http/connreg
import testkit

proc main() =
  section "claimPort reports a failed setsockopt"
  check claimPort(-1.cint) != 0, "a bad fd fails (the error is not swallowed)"

  section "tryListenTcp still listens"
  let a = tryListenTcp(0, bindAddr = "127.0.0.1")
  check a.ok, "listens on 127.0.0.1:0"
  check a.stage == "", "no failing stage"
  when not defined(windows):
    check claimPort(a.fd) == 0, "SO_REUSEADDR on a live socket succeeds (Linux)"
  discard close(a.fd)

  section "listenError renders the sockopt and noinherit stages"
  let so = ListenResult(ok: false, fd: -1, err: 5, stage: "sockopt")
  check listenError(so, 8080) != "sockopt() failed for port 8080 (errno 5)",
        "sockopt has its own wording"
  let ni = ListenResult(ok: false, fd: -1, err: 5, stage: "noinherit")
  check listenError(ni, 8080) != "noinherit() failed for port 8080 (errno 5)",
        "noinherit has its own wording"

  section "fdSlot: a slot per fd on POSIX, per four handle values on Windows"
  check fdSlot(-1.cint) == -1, "a negative fd has no slot"
  check not fdTracked(-1.cint), "and is not tracked"
  when defined(windows):
    check fdSlot(4.cint) == 1, "handle 4 is slot 1"
    check fdSlot(20_000.cint) == 5_000, "handle 20000 is slot 5000"
    check fdTracked(20_000.cint), "a handle above the slot count is tracked"
    check fdTracked(cint(fdSlots() * 4 - 4)), "the last tracked handle"
    check not fdTracked(cint(fdSlots() * 4)), "the first untracked handle"
    let h = 20_000.cint
    setDeadline(h, 777'i64)
    check deadlineOf(h) == 777'i64, "a deadline armed on a handle above the slot count reads back"
    clearConn(h)
    check deadlineOf(h) == 0'i64, "and clears"
  else:
    check fdSlot(5.cint) == 5, "a POSIX fd is its own slot"
    check fdSlots() == MinFdSlots, "the table starts with MinFdSlots slots"
    check fdTracked(cint(fdSlots() - 1)), "the last tracked fd"
    check not fdTracked(cint(fdSlots())), "the first untracked fd"
    let f = cint(fdSlots() - 1)
    setDeadline(f, 777'i64)
    check deadlineOf(f) == 777'i64, "a deadline armed on the last fd reads back"
    clearConn(f)
    check deadlineOf(f) == 0'i64, "and clears"
    let past = cint(fdSlots())
    setDeadline(past, 5'i64)
    check deadlineOf(past) == 0'i64, "an fd past the table is never armed"

    section "sizeFdTable: a slot for every fd the process may hold"
    setDeadline(100.cint, 4242'i64)
    sizeFdTable(MinFdSlots div 2)
    check fdSlots() == MinFdSlots, "it never shrinks below MinFdSlots"
    sizeFdTable(50_000)
    check fdSlots() == 50_000, "it grows to what is asked (" & $fdSlots() & ")"
    check fdTracked(past) and fdTracked(49_999.cint), "fds above the first table are tracked"
    check not fdTracked(50_000.cint), "the first untracked fd follows the new size"
    setDeadline(49_999.cint, 777'i64)
    check deadlineOf(49_999.cint) == 777'i64, "a deadline armed on the last fd reads back"
    clearConn(49_999.cint)
    sizeFdTable(high(int))
    check fdSlots() == MaxFdSlots, "and stops at MaxFdSlots"
    clearConn(100.cint)

    section "evictSoonest: the nearest deadlines go first"
    # fds no socket has: the shutdown fails and only the table changes.
    let base = 40_000
    var k = 0
    while k < 6:
      setDeadline(cint(base + k), int64(1000 - k * 10))   # the later the fd, the nearer
      k = k + 1
    let before = evictedTotal()
    check evictSoonest(0) == 0, "asked for none, it takes none"
    check evictSoonest(2) == 2, "asked for two, it takes two"
    check deadlineOf(cint(base + 5)) == 0'i64 and deadlineOf(cint(base + 4)) == 0'i64,
          "the two nearest their deadline"
    check deadlineOf(cint(base + 3)) == 970'i64, "and leaves the next"
    check evictSoonest(100) == 4, "never more than there are (or EvictBatch)"
    check evictedTotal() - before == 6'i64, "evictedTotal counts them"
    check evictSoonest(1) == 0, "with nothing armed it takes none"
  finish()

main()
