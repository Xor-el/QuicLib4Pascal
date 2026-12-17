#!/usr/bin/env bash
# Interop harness for the native and VM legs. Platform- and architecture-generic: keys off
# FPC_TARGET, so the same script serves every native job and every VM job.
#
# Runs AFTER that job's standard build step, so the packages are already compiled into their
# lib/<target> unit dirs. We compile the interop console programs against those prebuilt .ppu and
# run:
#   * QuicFuzz - the decoder, connection and endpoint fuzzer: replays the whole regression corpus,
#                then a fixed-seed bounded mutation smoke; any crash/hang/failed check fails the
#                leg.
#   * run-quic-direct.sh - with QUIC_DIRECT set, the interop endpoint against real peers:
#                "peers" builds ngtcp2 and OpenSSL (into QUIC_PEERS_WORK, cacheable) and runs the
#                whole matrix, Linux only; "s_client" runs the cell any OpenSSL >= 3.2 serves
#                (except on native Windows) and the self cells (the endpoint's client against
#                its server).
#                "endpoint" compiles the endpoint and runs nothing against it.
#
# Opt out of the whole step with MAKE_RUN_QUIC_INTEROP=false.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HERE/../shared/common.sh"
ci_init_paths
ci_export_toolchain_path

if [ "${MAKE_RUN_QUIC_INTEROP:-true}" != "true" ]; then
  echo "MAKE_RUN_QUIC_INTEROP != true - skipping the interop harness."
  exit 0
fi

: "${FPC_TARGET:?FPC_TARGET is required (e.g. x86_64-linux)}"
CPU="${FPC_TARGET%-*}"
OS="${FPC_TARGET#*-}"
# FPC appends .exe to executables on Windows; account for it when running them
EXE=""
case "$OS" in win*|*windows*) EXE=".exe" ;; esac

INTEROP="$REPO_ROOT/QuicLib.Interop"
SRC="$INTEROP/src"
# the in-memory connection pair and mocks shared with the unit suites
TEST_SRC="$REPO_ROOT/QuicLib.Tests/src"
LPR_DIR="$INTEROP/FreePascal.Interop"
BIN_DIR="$LPR_DIR/bin"
mkdir -p "$BIN_DIR"

# Locate the prebuilt package unit dir (<pkg>/lib/<target>) by a known .ppu.
find_units_dir() {
  local f
  f="$(find "$REPO_ROOT/QuicLib" -type f -path "$1" 2>/dev/null | head -1 || true)"
  [ -n "$f" ] && dirname "$f"
}
QUIC_UNITS="$(find_units_dir "*/lib/$FPC_TARGET/QlpQuicConnection.ppu" || true)"
if [ -z "$QUIC_UNITS" ] || [ ! -d "$QUIC_UNITS" ]; then
  echo "::error::could not locate prebuilt QuicLib units for $FPC_TARGET (was the build step run first?)"
  exit 1
fi
echo "    QuicLib units: $QUIC_UNITS"

echo "==> compiling the interop programs against the prebuilt packages"
BUILD_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t quic-interop)"
trap 'rm -rf "$BUILD_DIR"' EXIT
# fpc on Windows is a native binary: it does not understand MSYS (/c/...) or mixed
# (C:/...) paths in -Fu/-FU/-o and silently ignores them, so the leg fails to find the
# prebuilt units. Hand it backslash paths via cygpath -w there; a no-op on Unix.
to_native() {
  case "$OS" in win*|*windows*) cygpath -w "$1" ;; *) printf '%s' "$1" ;; esac
}
compile() {  # <program-name>
  fpc "-T$OS" "-P$CPU" -MDelphi -O2 -B \
    -Fu"$(to_native "$QUIC_UNITS")" -Fu"$(to_native "$SRC")" -Fu"$(to_native "$TEST_SRC")" \
    -FU"$(to_native "$BUILD_DIR")" -o"$(to_native "$BIN_DIR/$1$EXE")" "$(to_native "$LPR_DIR/$1.lpr")"
}
for p in QuicFuzz; do
  echo "    - $p"
  compile "$p"
  chmod +x "$BIN_DIR/$p$EXE"
done

echo "==> decoder, connection and endpoint fuzzer (regression replay + fixed-seed smoke)"
# The fuzzer's own default iteration count is the smoke budget.
ci_run_bounded 900 "$BIN_DIR/QuicFuzz$EXE" --corpus "$(to_native "$INTEROP/Data/Corpus")"

QUIC_DIRECT="${QUIC_DIRECT:-}"
case "$QUIC_DIRECT" in
  '') exit 0 ;;
  peers | s_client | endpoint) ;;
  *) echo "::error::QUIC_DIRECT must be empty, peers, s_client or endpoint"; exit 1 ;;
esac

# the endpoint also needs QuicLib.Net and the TLS stack, which make.pas puts under .lazarus
LAZ_DIR="$HOME/.lazarus"
case "$OS" in win*|*windows*) LAZ_DIR="$(cygpath -u "$APPDATA")/.lazarus" ;; esac
endpoint_units=()
need_units() { # <name> <path pattern>
  local f
  f="$(find "$REPO_ROOT" "$LAZ_DIR" -type f -path "$2" 2>/dev/null | head -1 || true)"
  if [ -z "$f" ]; then
    echo "::error::could not locate prebuilt $1 units for $FPC_TARGET (was the build step run first?)"
    exit 1
  fi
  echo "    $1 units: $(dirname "$f")"
  endpoint_units+=("-Fu$(to_native "$(dirname "$f")")")
}
need_units QuicLib.Net "*/lib/$FPC_TARGET/QlpQuicEventLoop.ppu"
need_units TlsLib "*/lib/$FPC_TARGET/TlpTlsEngineFactory.ppu"
need_units CryptoLib "*/lib/$FPC_TARGET/ClpAesEngine.ppu"
need_units HashLib "*HashLib*/*$FPC_TARGET/*.ppu"
need_units SimpleBaseLib "*SimpleBase*/*$FPC_TARGET/*.ppu"

echo "==> compiling the interop endpoint"
fpc "-T$OS" "-P$CPU" -MDelphi -O2 -Fu"$(to_native "$QUIC_UNITS")" "${endpoint_units[@]}" \
  -Fu"$(to_native "$SRC")" -FU"$(to_native "$BUILD_DIR")" \
  -o"$(to_native "$BIN_DIR/QuicInteropEndpoint$EXE")" \
  "$(to_native "$LPR_DIR/QuicInteropEndpoint.lpr")"
chmod +x "$BIN_DIR/QuicInteropEndpoint$EXE"
[ "$QUIC_DIRECT" != endpoint ] || exit 0

if [ "$QUIC_DIRECT" = peers ]; then
  PEERS_WORK="${QUIC_PEERS_WORK:-$HOME/quic-peers}"
  echo "==> interop peers (built from their pinned tags unless cached)"
  bash "$HERE/build-quic-peers.sh" "$PEERS_WORK"
  echo "==> direct interop matrix"
  QUIC_PEERS_DIR="$PEERS_WORK/install" bash "$HERE/run-quic-direct.sh"
else
  echo "==> direct interop matrix (self cells and openssl s_client only)"
  QUIC_DIRECT_PEERS="self s_client" bash "$HERE/run-quic-direct.sh"
fi
