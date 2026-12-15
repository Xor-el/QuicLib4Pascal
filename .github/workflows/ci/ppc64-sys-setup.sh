#!/usr/bin/env bash
set -euo pipefail

# Host setup for the linux-powerpc64-be-system leg: QEMU system emulator, cross binutils, the
# guest root filesystem and the guest kernel. Everything lands under PPC64_SYS_WORK:
#   rootfs/          the exported Debian-ports ppc64 userland (the runner is also linked
#                    against its libc)
#   kernel/vmlinuz   big-endian ppc64 kernel from Debian ports

CI_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=ppc64-sys-images.env
source "$CI_ROOT/ppc64-sys-images.env"
# shellcheck source=shared/common.sh
source "$CI_ROOT/shared/common.sh"
: "${PPC64_SYS_WORK:?PPC64_SYS_WORK is required}"

mkdir -p "$PPC64_SYS_WORK/kernel" "$PPC64_SYS_WORK/rootfs"

export DEBIAN_FRONTEND=noninteractive
sudo apt-get update -qq
sudo apt-get install -y -qq qemu-system-ppc binutils-powerpc64-linux-gnu cpio gpgv xz-utils
qemu-system-ppc64 --version | head -1

# Root filesystem: create (never start) a container from the image and export its files.
CID="$(docker create --platform linux/ppc64 "$PPC64_RUNTIME_IMAGE" /bin/true)"
trap 'docker rm "$CID" >/dev/null 2>&1 || true' EXIT
docker export "$CID" -o "$PPC64_SYS_WORK/rootfs.tar"
tar -xf "$PPC64_SYS_WORK/rootfs.tar" -C "$PPC64_SYS_WORK/rootfs" --no-same-owner --exclude='dev/*'
rm -f "$PPC64_SYS_WORK/rootfs.tar"
[ -e "$PPC64_SYS_WORK/rootfs/lib/powerpc64-linux-gnu/libc.so.6" ] || {
  echo "::error::exported rootfs has no ppc64 libc" >&2; exit 1; }

# Kernel index: the signed InRelease vouches for Packages.xz, which vouches for the kernel deb.
K="$PPC64_SYS_WORK/kernel"
KEYRING="$PPC64_SYS_WORK/rootfs/usr/share/keyrings/debian-ports-archive-keyring.gpg"
[ -s "$KEYRING" ] || { echo "::error::no debian-ports keyring in the exported rootfs" >&2; exit 1; }
BASE="$PPC64_SYS_PORTS_MIRROR/dists/$PPC64_SYS_PORTS_SUITE"
ci_download "$BASE/InRelease" "$K/InRelease"
gpgv --keyring "$KEYRING" --output "$K/Release" "$K/InRelease"
ci_download "$BASE/main/binary-ppc64/Packages.xz" "$K/Packages.xz"
INDEX_SUM="$(awk '/^SHA256:/ { s = 1; next } /^[A-Za-z0-9-]+:/ { s = 0 }
  s && $3 == "main/binary-ppc64/Packages.xz" { print $1 }' "$K/Release")"
[ -n "$INDEX_SUM" ] || { echo "::error::Packages.xz is not listed in the signed Release" >&2; exit 1; }
printf '%s  Packages.xz\n' "$INDEX_SUM" > "$K/index.sha256"
ci_verify_sha256 "$K/Packages.xz" "$K/index.sha256"

# Newest linux-binary-<version>-<flavour>, flavour taken whole (not -64k, -rt, -dbg and the like).
FIELDS="$(xz -dc "$K/Packages.xz" | awk -v flavour="$PPC64_SYS_KERNEL_FLAVOUR" '
  BEGIN { pat = "^linux-binary-[0-9][^ ]*[0-9]-" flavour "$" }
  /^Package: / { pkg = $2; keep = (pkg ~ pat); file = ""; sum = ""; next }
  keep && /^Filename: / { file = $2 }
  keep && /^SHA256: /   { sum = $2 }
  keep && file != "" && sum != "" { print pkg, file, sum; keep = 0 }
' | sort -V | tail -1)"
[ -n "$FIELDS" ] || { echo "::error::no linux-binary-*-$PPC64_SYS_KERNEL_FLAVOUR package in the ports index" >&2; exit 1; }
read -r KPKG KFILE KSUM <<<"$FIELDS"
echo "kernel package: $KPKG ($KFILE)"
ci_download "$PPC64_SYS_PORTS_MIRROR/$KFILE" "$K/kernel.deb"
printf '%s  kernel.deb\n' "$KSUM" > "$K/kernel.sha256"
ci_verify_sha256 "$K/kernel.deb" "$K/kernel.sha256"
dpkg -x "$K/kernel.deb" "$K/x"
VMLINUZ="$(find "$K/x" -name 'vmlinu[xz]*' -type f | head -1)"
[ -n "$VMLINUZ" ] || { echo "::error::no kernel image in $KPKG" >&2; exit 1; }
cp "$VMLINUZ" "$K/vmlinuz"
echo "setup done: $(du -sh "$PPC64_SYS_WORK/rootfs" | cut -f1) rootfs, kernel $(basename "$VMLINUZ")"
