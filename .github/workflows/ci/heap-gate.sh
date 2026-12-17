#!/usr/bin/env bash
# The heap gate: builds the console test runner with heaptrc (-gh -gl) against the prebuilt
# packages and fails on any unfreed block, and only on that. A test that fails is reported by the
# normal test run, once and with its message, and this slower run must not judge the tests a
# second time; so every process runs to its end, whatever the ones before it did, and a leak of a
# later suite is always reported. Each suite runs in a process of its own, so that a leak
# names its suite, and each test of the suites in HEAP_GATE_EACH (the leak cases of the network
# layer's shutdown) in one of its own, so that a leak names its test. Needs the Build step first.
#
# Environment: FPC_TARGET (required, e.g. x86_64-linux); HEAP_GATE_EACH, the suites whose tests
# run one by one (default TTestQuicNetShutdown); HEAP_GATE_BOUND, the seconds a process may take
# (default 600); QUICLIB_CRYPTO_PROVIDER as for the suites.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HERE/shared/common.sh"
ci_init_paths
ci_export_toolchain_path

: "${FPC_TARGET:?FPC_TARGET is required (e.g. x86_64-linux)}"
CPU="${FPC_TARGET%-*}"
OS="${FPC_TARGET#*-}"
EXE=""
case "$OS" in win*|*windows*) EXE=".exe" ;; esac
EACH="${HEAP_GATE_EACH:-TTestQuicNetShutdown}"
BOUND="${HEAP_GATE_BOUND:-600}"

# fpc on Windows is a native binary: it does not understand MSYS paths, so it gets backslash ones
to_native() {
  case "$OS" in win*|*windows*) cygpath -w "$1" ;; *) printf '%s' "$1" ;; esac
}

LAZ_DIR="$HOME/.lazarus"
case "$OS" in win*|*windows*) LAZ_DIR="$(cygpath -u "$APPDATA")/.lazarus" ;; esac
units=()
need_units() { # <name> <path pattern>
  local f
  f="$(find "$REPO_ROOT" "$LAZ_DIR" -type f -path "$2" 2>/dev/null | head -1 || true)"
  if [ -z "$f" ]; then
    echo "::error::could not locate prebuilt $1 units for $FPC_TARGET (was the build step run first?)"
    exit 1
  fi
  units+=("-Fu$(to_native "$(dirname "$f")")")
}
need_units QuicLib "*/lib/$FPC_TARGET/QlpQuicConnection.ppu"
need_units QuicLib.Net "*/lib/$FPC_TARGET/QlpQuicEventLoop.ppu"
need_units TlsLib "*/lib/$FPC_TARGET/TlpTlsEngineFactory.ppu"
need_units TlsLib.Crypto.System "*/lib/$FPC_TARGET/TlpOSCryptoProvider.ppu"
need_units CryptoLib "*/lib/$FPC_TARGET/ClpAesEngine.ppu"
need_units HashLib "*HashLib*/*$FPC_TARGET/*.ppu"
need_units SimpleBaseLib "*SimpleBase*/*$FPC_TARGET/*.ppu"

TESTS="$REPO_ROOT/QuicLib.Tests"
BUILD_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t heap-gate)"
trap 'rm -rf "$BUILD_DIR"' EXIT

echo "==> compiling the console test runner with heaptrc"
fpc "-T$OS" "-P$CPU" -MDelphi -gh -gl "${units[@]}" \
  -Fu"$(to_native "$TESTS/src")" -Fu"$(to_native "$REPO_ROOT/QuicLib.Interop/src")" \
  -Fi"$(to_native "$REPO_ROOT/QuicLib/src/Include")" \
  -FU"$(to_native "$BUILD_DIR")" -o"$(to_native "$BUILD_DIR/QuicLibConsole$EXE")" \
  "$(to_native "$TESTS/FreePascal.Tests/QuicLibConsole.lpr")" > "$BUILD_DIR/build.log" 2>&1 || {
  tail -n 40 "$BUILD_DIR/build.log"
  echo "heap-gate FAIL: the runner did not compile"
  exit 1
}
BIN="$BUILD_DIR/QuicLibConsole$EXE"

# the tests look for their data from the folder of the project
cd "$TESTS/FreePascal.Tests"

failed=0
runs=0
run_one() { # <suite or suite.test>
  local log="$BUILD_DIR/heap-$runs.log" out="$BUILD_DIR/out-$runs.log" rc=0
  runs=$((runs + 1))
  rm -f "$log"
  HEAPTRC="log=$(to_native "$log")" ci_run_bounded "$BOUND" "$BIN" --suite="$1" --format=plainnotiming \
    > "$out" 2>&1 || rc=$?
  # not a failure here, see the head of this file
  [ "$rc" -eq 0 ] || echo "heap-gate note: $1 ended with $rc"
  if ! grep -qE '^0 unfreed memory blocks' "$log" 2>/dev/null; then
    # no report at all means that the process did not end the way that prints one (a crash, or
    # the bound): the gate cannot say that it freed everything
    echo "heap-gate FAIL: $1 leaks, or ended without a heap report"
    { cat "$log" 2>/dev/null || tail -n 20 "$out"; } | head -n 60
    failed=1
  fi
}

"$BIN" --list > "$BUILD_DIR/list.txt" 2>&1 || true
suites="$(grep -E '^T[A-Za-z0-9_]+$' "$BUILD_DIR/list.txt" | sort -u)"
[ -n "$suites" ] || { echo "heap-gate FAIL: no suites listed"; exit 1; }

echo "==> one process per suite"
for s in $suites; do
  run_one "$s"
done

echo "==> one process per test of: $EACH"
for s in $EACH; do
  tests="$(grep -oE "^  $s[.]Test[A-Za-z0-9_]+" "$BUILD_DIR/list.txt" | sed 's/^  //' | sort -u)"
  [ -n "$tests" ] || { echo "heap-gate FAIL: no tests listed for $s"; exit 1; }
  for t in $tests; do
    run_one "$t"
  done
done

[ "$failed" -eq 0 ] || exit 1
echo "heap-gate: clean ($runs processes)"
