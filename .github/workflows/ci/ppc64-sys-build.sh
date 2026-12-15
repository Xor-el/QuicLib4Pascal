#!/usr/bin/env bash
set -euo pipefail

# Cross-compiles the QuicLib FreePascal console test runner for big-endian powerpc64-linux on the
# x86_64 host, linked against the guest's own libc (never run here). Output, under
# PPC64_SYS_WORK/build: QuicLibConsole and lo-up (see shared/ppc64-lo-up.pas).
# Inputs: ppc64-sys-setup.sh and ppc64-sys-fpc.sh have run.

CI_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=ppc64-sys-images.env
source "$CI_ROOT/ppc64-sys-images.env"
# shellcheck source=shared/common.sh
source "$CI_ROOT/shared/common.sh"
: "${PPC64_SYS_WORK:?PPC64_SYS_WORK is required}"
: "${FPC_VERSION:?FPC_VERSION is required}"
REPO_ROOT="${GITHUB_WORKSPACE:-$(cd "$CI_ROOT/../../.." && pwd)}"

FPCDIR="$PPC64_SYS_WORK/fpc"
PP="$FPCDIR/src/compiler/ppcppc64"
FPC_UNITS="$FPCDIR/lib/fpc/$FPC_VERSION/units/powerpc64-linux"
BUILD="$PPC64_SYS_WORK/build"
LIBS="$BUILD/libs"
UNITS="$BUILD/units"
DEPS="$PPC64_SYS_WORK/deps"
BIN_PREFIX=powerpc64-linux-gnu-
mkdir -p "$LIBS" "$UNITS" "$BUILD/stubs" "$BUILD/lo" "$DEPS"

# Link libraries: the guest's own big-endian glibc, so the binary runs against exactly it.
GLIBDIR="$PPC64_SYS_WORK/rootfs/lib/powerpc64-linux-gnu"
for n in c m dl pthread rt; do
  f="$(ls "$GLIBDIR"/lib$n.so.* 2>/dev/null | head -1 || true)"
  [ -n "$f" ] && cp -L "$f" "$LIBS/lib$n.so"
done
cp -L "$GLIBDIR/ld64.so.1" "$LIBS/ld64.so.1"
[ -e "$LIBS/libc.so" ] || { echo "::error::guest libc not found in $GLIBDIR" >&2; exit 1; }

# The guest's glibc does not export the start-up hooks the FPC RTL expects; empty ones link.
"$PP" -n -Mobjfpc -Tlinux -Xd "-Fu$FPC_UNITS/rtl" "-XP$BIN_PREFIX" -Cn "-FU$BUILD/stubs" \
  "$CI_ROOT/shared/ppc64csustubs.pas" > "$BUILD/stubs.log" 2>&1 \
  || { tail -20 "$BUILD/stubs.log"; echo "::error::start-up stub build failed" >&2; exit 1; }

# Dependencies: the archives make.pas fetches.
for repo in $PPC64_SYS_DEPS; do
  dest="$DEPS/${repo#*/}"
  if [ ! -d "$dest" ]; then
    ci_download "https://github.com/$repo/archive/master.tar.gz" "$DEPS/dep.tar.gz"
    mkdir -p "$dest"
    tar -xzf "$DEPS/dep.tar.gz" -C "$dest" --strip-components=1
    rm -f "$DEPS/dep.tar.gz"
  fi
done

RSP="$BUILD/opts.rsp"
: > "$RSP"
add_tree() {
  local root="$1" d
  [ -d "$root" ] || return 0
  while IFS= read -r d; do
    printf -- '-Fu%s\n-Fi%s\n' "$d" "$d" >> "$RSP"
  done < <(find "$root" -type d | grep -v -i -E 'Packages|__history|__recovery|backup|/lib(/|$)' | sort)
}
for root in \
  "$DEPS/CryptoLib4Pascal/CryptoLib/src" "$DEPS/HashLib4Pascal/HashLib/src" \
  "$DEPS/SimpleBaseLib4Pascal/SimpleBaseLib/src" "$DEPS/TlsLib4Pascal/TlsLib/src" \
  "$DEPS/TlsLib4Pascal/TlsLib.Crypto.System/src" \
  "$REPO_ROOT/QuicLib.Tests/src" "$REPO_ROOT/QuicLib.Interop/src" "$REPO_ROOT/QuicLib.Net/src" \
  "$REPO_ROOT/QuicLib/src"; do
  add_tree "$root"
done
# The RTL and every FPC package, as installed for the target.
for d in "$FPC_UNITS"/*/; do
  printf -- '-Fu%s\n' "${d%/}" >> "$RSP"
done

# -n keeps the host's fpc.cfg (x86 paths) out; -Xd keeps the host's library paths out.
COMMON=(-n -Tlinux -Xd "-XP$BIN_PREFIX" "-Fl$LIBS" "-k-rpath-link=$LIBS"
  "-k$BUILD/stubs/ppc64csustubs.o" "-FU$UNITS")

# The runner.
{ echo "-MDelphi"; echo "-O2"; grep -E '^-' "$REPO_ROOT/BuildConfig/FPC/QuicLibFPCMessages.cfg" || true; } > "$BUILD/opts-main.rsp"
"$PP" "${COMMON[@]}" "-o$BUILD/QuicLibConsole" "@$RSP" "@$BUILD/opts-main.rsp" \
  "$REPO_ROOT/QuicLib.Tests/FreePascal.Tests/QuicLibConsole.lpr" > "$BUILD/build.log" 2>&1 \
  || { tail -40 "$BUILD/build.log"; echo "::error::QuicLibConsole cross-compile failed" >&2; exit 1; }

# The loopback helper.
"$PP" -Mobjfpc "${COMMON[@]}" "-FU$BUILD/lo" "-o$BUILD/lo-up" "@$RSP" \
  "$CI_ROOT/shared/ppc64-lo-up.pas" > "$BUILD/lo.log" 2>&1 \
  || { tail -20 "$BUILD/lo.log"; echo "::error::lo-up build failed" >&2; exit 1; }

for f in QuicLibConsole lo-up; do
  readelf -h "$BUILD/$f" | grep -q 'big endian' || { echo "::error::$f is not big-endian" >&2; exit 1; }
done
ls -la "$BUILD/QuicLibConsole" "$BUILD/lo-up"
