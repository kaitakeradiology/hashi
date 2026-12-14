#!/usr/bin/env bash
# WS outbound-queue latency benchmark driver (see bench/bench_ws_outq.nim).
#
#   bench/ws_outq.sh                          # io_uring (the std/ioring default)
#   bench/ws_outq.sh -d:nimIoringNoUring      # epoll
#   BENCH_DUR_MS=1000 BENCH_RUNS=1 bench/ws_outq.sh   # quick smoke
#
# Extra arguments go to the compiler. The backend is a compile-time choice, so
# each distinct argument set gets its own nimcache and output directory under
# .build/ws_outq/; two builds never collide. Knobs are environment variables,
# documented atop bench_ws_outq.nim.
set -u
# BENCH_CONNS=1000 needs 2000 fds; the binary also raises its own soft limit.
ulimit -n 65536 2>/dev/null || true
cd "$(dirname "$0")/.." || exit 2

if [ -z "${NIMONY:-}" ]; then
  if [ -x ../nimony/bin/nimony ]; then
    NIMONY=../nimony/bin/nimony
  elif command -v nimony >/dev/null; then
    NIMONY=$(command -v nimony)
  fi
fi
NIMONY="${NIMONY:-../nimony/bin/nimony}"
[ -x "$NIMONY" ] || { echo "nimony not found at $NIMONY (set NIMONY= to override)" >&2; exit 2; }

tag=$(printf '%s' "$*" | tr -c 'A-Za-z0-9\n' '_')
dir=".build/ws_outq/${tag:-default}"
mkdir -p "$dir"

echo "== compiler: $NIMONY; args: ${*:-(none)} =="
"$NIMONY" c -d:release --nimcache:"$dir/nimcache" --out:"$dir/bench_ws_outq" \
  "$@" bench/bench_ws_outq.nim || exit 1
exec "$dir/bench_ws_outq"
