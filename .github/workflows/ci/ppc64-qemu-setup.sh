#!/usr/bin/env bash
set -euo pipefail

# Host setup for the linux-powerpc64-be leg: the QEMU system emulator, the guest root filesystem,
# the guest kernel with its network driver, and the start-up helpers. Everything lands under
# PPC64_WORK:
#   rootfs/           the exported Debian-ports ppc64 userland
#   kernel/vmlinuz    big-endian ppc64 kernel from Debian ports
#   helpers/          ibmveth.ko (the kernel's network driver module, decompressed) and
#                     ppc64-net-up (static helper that loads it and configures the network)

CI_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=ppc64-be-images.env
source "$CI_ROOT/ppc64-be-images.env"
# shellcheck source=shared/common.sh
source "$CI_ROOT/shared/common.sh"
: "${PPC64_WORK:?PPC64_WORK is required}"

K="$PPC64_WORK/kernel"
H="$PPC64_WORK/helpers"
mkdir -p "$K" "$H" "$PPC64_WORK/rootfs"

export DEBIAN_FRONTEND=noninteractive
sudo apt-get update -qq
sudo apt-get install -y -qq qemu-system-ppc cpio gpgv xz-utils \
  gcc-powerpc64-linux-gnu libc6-dev-ppc64-cross binutils-powerpc64-linux-gnu
qemu-system-ppc64 --version | head -1

# Root filesystem: create (never start) a container from the image and export its files.
CID="$(docker create --platform linux/ppc64 "$PPC64_RUNTIME_IMAGE" /bin/true)"
trap 'docker rm "$CID" >/dev/null 2>&1 || true' EXIT
docker export "$CID" -o "$PPC64_WORK/rootfs.tar"
tar -xf "$PPC64_WORK/rootfs.tar" -C "$PPC64_WORK/rootfs" --no-same-owner --exclude='dev/*'
rm -f "$PPC64_WORK/rootfs.tar"
[ -e "$PPC64_WORK/rootfs/lib/powerpc64-linux-gnu/libc.so.6" ] || {
  echo "::error::exported rootfs has no ppc64 libc" >&2; exit 1; }

# Package index: the signed InRelease vouches for Packages.xz, which vouches for each package.
KEYRING="$PPC64_WORK/rootfs/usr/share/keyrings/debian-ports-archive-keyring.gpg"
[ -s "$KEYRING" ] || { echo "::error::no debian-ports keyring in the exported rootfs" >&2; exit 1; }
BASE="$PPC64_PORTS_MIRROR/dists/$PPC64_PORTS_SUITE"
ci_download "$BASE/InRelease" "$K/InRelease"
gpgv --keyring "$KEYRING" --output "$K/Release" "$K/InRelease"
ci_download "$BASE/main/binary-ppc64/Packages.xz" "$K/Packages.xz"
INDEX_SUM="$(awk '/^SHA256:/ { s = 1; next } /^[A-Za-z0-9-]+:/ { s = 0 }
  s && $3 == "main/binary-ppc64/Packages.xz" { print $1 }' "$K/Release")"
[ -n "$INDEX_SUM" ] || { echo "::error::Packages.xz is not listed in the signed Release" >&2; exit 1; }
printf '%s  Packages.xz\n' "$INDEX_SUM" > "$K/index.sha256"
ci_verify_sha256 "$K/Packages.xz" "$K/index.sha256"

# Download and verify the <prefix>-<version>-<flavour> package, extract it into $2, and leave its
# name in PKG_NAME. Without a version ($3) it is the newest one (the flavour is taken whole, so
# not -64k, -rt, -dbg and the like).
fetch_package() {
  local prefix="$1" dest="$2" version="${3:-}" fields file sum
  fields="$(xz -dc "$K/Packages.xz" | awk -v prefix="$prefix" -v flavour="$PPC64_KERNEL_FLAVOUR" \
      -v version="$version" '
    BEGIN { pat = "^" prefix "-[0-9][^ ]*[0-9]-" flavour "$" }
    /^Package: / { pkg = $2
                   keep = (version != "" ? pkg == prefix "-" version "-" flavour : pkg ~ pat)
                   file = ""; sum = ""; next }
    keep && /^Filename: / { file = $2 }
    keep && /^SHA256: /   { sum = $2 }
    keep && file != "" && sum != "" { print pkg, file, sum; keep = 0 }
  ' | sort -V | tail -1)"
  [ -n "$fields" ] || {
    echo "::error::no $prefix-${version:-*}-$PPC64_KERNEL_FLAVOUR package in the ports index" >&2
    exit 1; }
  read -r PKG_NAME file sum <<<"$fields"
  echo "package: $PKG_NAME ($file)"
  ci_download "$PPC64_PORTS_MIRROR/$file" "$K/$prefix.deb"
  printf '%s  %s.deb\n' "$sum" "$prefix" > "$K/$prefix.sha256"
  ci_verify_sha256 "$K/$prefix.deb" "$K/$prefix.sha256"
  dpkg -x "$K/$prefix.deb" "$dest"
}

fetch_package linux-binary "$K/binary"
KVER="${PKG_NAME#linux-binary-}"
KVER="${KVER%-$PPC64_KERNEL_FLAVOUR}"
VMLINUZ="$(find "$K/binary" -name 'vmlinu[xz]*' -type f | sort | head -1)"
[ -n "$VMLINUZ" ] || { echo "::error::no kernel image in the linux-binary package" >&2; exit 1; }
cp "$VMLINUZ" "$K/vmlinuz"

# The kernel has no built-in network driver: take it from the modules package of the same version.
fetch_package linux-modules "$K/modules" "$KVER"
MOD="$(find "$K/modules" -name 'ibmveth.ko*' -type f | sort | head -1)"
[ -n "$MOD" ] || { echo "::error::no ibmveth module in the linux-modules package" >&2; exit 1; }
case "$MOD" in
  *.ko.xz) xz -dc "$MOD" > "$H/ibmveth.ko" ;;
  *.ko)    cp "$MOD" "$H/ibmveth.ko" ;;
  *)       echo "::error::unsupported module format: $MOD" >&2; exit 1 ;;
esac

powerpc64-linux-gnu-gcc -static -O2 -o "$H/ppc64-net-up" "$CI_ROOT/shared/ppc64-net-up.c"
powerpc64-linux-gnu-readelf -h "$H/ppc64-net-up" | grep -q 'big endian' || {
  echo "::error::ppc64-net-up is not big-endian" >&2; exit 1; }
echo "setup done: $(du -sh "$PPC64_WORK/rootfs" | cut -f1) rootfs, kernel $(basename "$VMLINUZ")"
