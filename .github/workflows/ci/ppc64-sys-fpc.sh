#!/usr/bin/env bash
set -euo pipefail

# Builds a big-endian powerpc64-linux (ELFv1) FPC cross compiler and RTL from the official source
# tarball, with the native x86_64 FPC already on PATH as the bootstrap. Output under
# PPC64_SYS_WORK/fpc: src/compiler/ppcppc64 (the cross compiler), lib/fpc/<version>/units (RTL
# units, one folder per package) and src/ (the source tree).
# Without -dppc64le the compiler targets big-endian ELFv1, the ABI of Debian-ports ppc64.

CI_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=shared/common.sh
source "$CI_ROOT/shared/common.sh"
: "${PPC64_SYS_WORK:?PPC64_SYS_WORK is required}"
: "${FPC_VERSION:?FPC_VERSION is required}"

FPCDIR="$PPC64_SYS_WORK/fpc"
SRC="$FPCDIR/src"
BIN_PREFIX=powerpc64-linux-gnu-
TARBALL="$FPCDIR/fpc-$FPC_VERSION.source.tar.gz"
mkdir -p "$FPCDIR" "$SRC"

ci_download "https://downloads.freepascal.org/fpc/dist/$FPC_VERSION/source/fpc-$FPC_VERSION.source.tar.gz" "$TARBALL"
ci_verify_sha256 "$TARBALL" "$CI_ROOT/fpc-tarball-sha256.txt"
tar -xzf "$TARBALL" -C "$SRC" --strip-components=1

PP_NATIVE="$(fpc -PB)"
[ -x "$PP_NATIVE" ] || { echo "::error::no native bootstrap compiler ($PP_NATIVE)" >&2; exit 1; }
command -v "${BIN_PREFIX}as" >/dev/null || { echo "::error::${BIN_PREFIX}as is not installed" >&2; exit 1; }

make -C "$SRC/compiler" compiler PP="$PP_NATIVE" PPC_TARGET=powerpc64 -j"$(nproc)"
PP_CROSS="$SRC/compiler/ppcppc64"
[ -x "$PP_CROSS" ] || { echo "::error::cross compiler not built" >&2; exit 1; }

make -C "$SRC" rtl_all rtl_install CPU_TARGET=powerpc64 OS_TARGET=linux PP="$PP_CROSS" \
  BINUTILSPREFIX="$BIN_PREFIX" INSTALL_PREFIX="$FPCDIR"
RTL="$FPCDIR/lib/fpc/$FPC_VERSION/units/powerpc64-linux/rtl"
[ -e "$RTL/system.o" ] || { echo "::error::RTL units not installed" >&2; exit 1; }
"${BIN_PREFIX}readelf" -h "$RTL/system.o" | grep -q 'big endian' || {
  echo "::error::the cross compiler produced little-endian code" >&2; exit 1; }
# The FPC packages the runner uses (fpmake runs natively, the units are built for the target).
FPCFPMAKE="$PP_NATIVE" make -C "$SRC" packages_all packages_install CPU_TARGET=powerpc64 OS_TARGET=linux \
  PP="$PP_CROSS" BINUTILSPREFIX="$BIN_PREFIX" INSTALL_PREFIX="$FPCDIR"
[ -d "$FPCDIR/lib/fpc/$FPC_VERSION/units/powerpc64-linux/fcl-fpcunit" ] || {
  echo "::error::FPC packages not installed" >&2; exit 1; }
echo "cross FPC ready: $PP_CROSS"
