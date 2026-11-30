# Building hashi from scratch

From an empty Linux machine to a passing test suite.

Hashi builds with **Nimony**, the Nim 3 era compiler, not with a stock
Nim 2 compiler. The Nimony toolchain is the only prerequisite; hashi has no
dependencies beyond Nimony's standard library, except for the optional TLS
module, which links aws-lc.

## What you need

- Nim 2.2 (`nim`) and a C compiler, only to bootstrap Nimony. CI uses
  2.2.10, which bootstraps the pinned Nimony without any flags.
- Nimony: <https://github.com/nim-lang/nimony>.
- For TLS only: aws-lc, built from source (`git`, `cmake` and a C and C++
  compiler). See "TLS" below.
- For the benchmarks only: `wrk` and a Mummy checkout.

**Platform.** Linux is what CI runs, over epoll or io_uring. `std/ioring`
also has kqueue, WSAPoll and IOCP backends. Windows builds with MinGW-w64
(`--os:windows --cc:x86_64-w64-mingw32-gcc`, ws2_32 linked by `std/ioring`) and
is tested on a Windows builder, not in CI; its socket calls are
`src/hashi/winsock.nim`. macOS and the BSDs are within reach and untested; the
socket FFI in `src/hashi/net.nim` is the surface to port for them.

## 1. The Nimony toolchain

Clone Nimony as a sibling of this checkout, so the layout is:

```
some-dir/
  hashi/
  nimony/
```

Then bootstrap from inside `nimony/`, with a Nim 2 `nim` on `PATH`:

```
nim c -r src/hastur/hastur build all
```

`hastur` is Nimony's build orchestrator; `build all` produces every tool,
including the compiler (`bin/nimony`). It is a long compile. If the host Nim promotes `ProveInit`
or `Uninit` warnings to errors in its own stdlib, add
`--warningAsError:ProveInit:off --warningAsError:Uninit:off` to that
command; those warnings come from the host stdlib, not from Nimony.

If Nimony lives elsewhere, set `NIMONY=/path/to/bin/nimony`; `tests/run`,
`doc/gen` and `bench/run.sh` all honour it.

## 2. Build and test

Each `tests/test_*.nim` is a standalone program that exits non-zero on
failure; `tests/run` compiles and runs each one and aggregates the result.

```
tests/run                    # unit tests
tests/run --fuzz             # unit tests + the parser fuzzers
tests/run test_http_request  # one test by name
```

Run from the repository root so `nimony.paths`, which puts `src` on the
module search path, is found. The examples
build the same way:

```
../nimony/bin/nimony c -r examples/hello.nim
```

### TLS

`hashi/tls` binds [aws-lc](https://github.com/aws/aws-lc), and is the only
module that links anything outside the Nimony standard library. Nothing
imports it unless a program asks for TLS, so the rest of hashi builds and
tests without it.

Debian and Ubuntu do not package aws-lc. `tests/awslc_build` builds a pinned
release into a prefix of your choosing, in under a minute:

```
tests/awslc_build ~/opt/awslc
AWSLC=~/opt/awslc tests/run
```

With `AWSLC` set, `tests/run` also runs the TLS tests (`tests/test_tls*.nim`)
against certificates it generates for the run; without it they are skipped
and say so. The install uses aws-lc's distribution packaging mode: the
libraries are `libssl-awslc` and `libcrypto-awslc` and the headers sit under
`include/aws-lc/`, so it coexists with a system OpenSSL. A program that
imports `hashi/tls` is compiled with the header and library directories:

```
nimony c --passC:-I$AWSLC/include/aws-lc --passL:-L$AWSLC/lib \
         --passL:-Wl,-rpath,$AWSLC/lib app.nim
```

The server serves TLS when the program is built with `-d:hashiTls` and
calls `setTls` before `serve`:

```nim
setTls("/etc/app/cert.pem", "/etc/app/key.pem")
serve(8443'u16)
```

Every listener then speaks TLS 1.3 and nothing else, for HTTP/1.1,
WebSocket and `setStreamHandler` streams. The older `setSseHandler` hook
cannot be used with it. Behind nginx, turn on
upstream keep-alive (`keepalive` in the `upstream` block, with
`proxy_http_version 1.1` and an empty `Connection` header) so that requests
reuse a session and do not each pay a handshake, and have nginx verify the
certificate (`proxy_ssl_verify on` with `proxy_ssl_trusted_certificate` and
`proxy_ssl_name`).

## 3. Documentation

```
doc/gen
```

generates the API reference into `htmldocs/` with `nimony doc`, using
`src/hashi.nim` as the root so every public module is covered. Open
`htmldocs/theindex.html`.

## 4. Continuous integration and the from-scratch proof

`.github/workflows/test.yml` does everything above on a fresh runner: it
checks out Nimony at the commit pinned in its `NIMONY_REF`, bootstraps it
with a stable Nim 2, caches the result per pin, then runs the suite, builds
every example, bench and smoke program, and generates the docs. It also
builds aws-lc with `tests/awslc_build`, cached, so the TLS tests run there. On a push
to `main` a second job publishes the generated reference to GitHub Pages;
the repository's Pages source must be set to "GitHub Actions" once.
`.forgejo/workflows/test.yml` runs the same suite on a Forgejo runner that
has a prebuilt Nimony, without the bootstrap. Nimony is
pre-release and changes daily, so the pin is bumped deliberately, after the
suite passes locally against the new commit.

`tests/clean_build` is the local twin of that job. In a bubblewrap sandbox
with a read-only OS, an empty home and only this checkout's git objects, it
clones Nimony at the pinned commit, bootstraps it with the Nim 2 install you
name, clones hashi's committed tree and runs the same steps:

```
tests/clean_build /path/to/nim-2.2.x
```

Use it before bumping the pin or changing this document; it proves the
instructions from nothing, which a developer checkout with a warm sibling
never does.

## 5. Benchmarks (optional)

`bench/run.sh` builds the hashi and Mummy servers and drives `wrk` at 100
and 1000 connections. It needs `wrk`, a Nim 2 `nim` for Mummy, and a Mummy
checkout (`MUMMY=`, default `$HOME/Projects/Develop/mummy`). See
`doc/benchmarks.md` and `bench/README.md`.
