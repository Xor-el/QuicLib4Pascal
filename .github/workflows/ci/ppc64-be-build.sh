#!/usr/bin/env bash
set -euo pipefail

# Builds and runs the suite in a big-endian PowerPC64 Linux guest under qemu-system-ppc64: the
# guest has a network card and runs ppc64-be-inner.sh, which installs gcc, binutils and the
# official FPC and builds and tests there. The console log goes to PPC64_WORK/console.log.
# Inputs: ppc64-qemu-setup.sh has run.
# The job fails when the guest prints no exit marker (boot failure, panic, timeout), when the
# network does not come up, when the build or the runner exits non-zero, when no test ran, and
# when a test was ignored for any reason but a missed timing deadline: an ignore is how these
# socket tests would hide a capability the guest kernel lacks, so none is tolerated, the
# resolver ones included.

: "${PPC64_WORK:?PPC64_WORK is required}"
: "${FPC_VERSION:?FPC_VERSION is required}"
: "${FPC_TARGET:?FPC_TARGET is required}"
: "${MAKE_BUILD_BACKEND:?MAKE_BUILD_BACKEND is required}"

CI_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${GITHUB_WORKSPACE:-$(cd "$CI_ROOT/../../.." && pwd)}"
HELPERS="$PPC64_WORK/helpers"
STAGE="$PPC64_WORK/stage"
INITRD="$PPC64_WORK/initrd.cpio.gz"
LOG="$PPC64_WORK/console.log"

# Stage = the exported rootfs plus the helpers and the sources, so the rootfs itself stays reusable.
rm -rf "$STAGE"
cp -a "$PPC64_WORK/rootfs" "$STAGE"
install -m 755 "$CI_ROOT/ppc64-be-guest-init.sh" "$STAGE/init"
install -m 755 "$HELPERS/ppc64-net-up" "$STAGE/ppc64-net-up"
install -m 644 "$HELPERS/ibmveth.ko" "$STAGE/ibmveth.ko"
mkdir -p "$STAGE/work"
tar -C "$REPO_ROOT" --exclude=.git -c . | tar -x -C "$STAGE/work"
printf '127.0.0.1 localhost\n::1 localhost ip6-localhost\n' > "$STAGE/etc/hosts"
{
  echo '#!/bin/bash'
  echo 'export DEBIAN_FRONTEND=noninteractive'
  for v in FPC_VERSION FPC_TARGET FPC_TARBALL_TARGET MAKE_BUILD_BACKEND MAKE_PACKAGE_SCOPE \
           MAKE_DEFINES MAKE_LAZBUILD_GUI MAKE_RUN_BENCHMARK MAKE_TEST_REPEAT LAZARUS_BRANCH \
           LAZARUS_REPO CI_DEBUG; do
    [ -z "${!v+x}" ] || printf 'export %s=%q\n' "$v" "${!v}"
  done
  echo 'cd /work'
  echo 'echo "=== BUILD start $(date +%s)"'
  echo 'bash .github/workflows/ci/ppc64-be-inner.sh'
  echo 'RC=$?'
  echo 'df -h / /tmp'
  echo 'echo "=== BUILD end $(date +%s)"'
  echo 'exit $RC'
} > "$STAGE/guest-run.sh"
chmod 755 "$STAGE/guest-run.sh"
( cd "$STAGE" && find . -print0 | cpio --null -o -H newc -R 0:0 --quiet | gzip -1 > "$INITRD" )
rm -rf "$STAGE"
echo "initramfs: $(du -h "$INITRD" | cut -f1)"

# A pseries machine with an entropy device and a network card on QEMU user networking.
set +e
timeout 6600 qemu-system-ppc64 -M pseries -cpu power9 -smp 4 -m 6G \
  -kernel "$PPC64_WORK/kernel/vmlinuz" -initrd "$INITRD" \
  -append "console=hvc0 loglevel=3 panic=-1 rdinit=/init" \
  -object rng-random,id=rng0,filename=/dev/urandom -device spapr-rng,rng=rng0 \
  -netdev user,id=n0 -device spapr-vlan,netdev=n0 \
  -nographic -no-reboot -nodefaults -serial stdio 2>&1 | tee "$LOG"
QRC=${PIPESTATUS[0]}
set -e

MARK="$(grep -a '^=== GUEST exit=' "$LOG" | tail -1 || true)"
if [ -z "$MARK" ]; then
  echo "::error::guest produced no exit marker (qemu status $QRC): boot failure, panic or timeout" >&2
  exit 1
fi
RC="$(printf '%s' "$MARK" | sed -E 's/^=== GUEST exit=([0-9]+).*/\1/')"
grep -a -E '^Number of (run tests|errors|failures)' "$LOG" | tail -3 || true
if [ "$RC" != 0 ]; then
  echo "::error::the guest exited with status $RC (3: the network did not come up)" >&2
  exit 1
fi

RAN="$(grep -a -E '^Number of run tests: [0-9]+' "$LOG" | tail -1 | tr -dc '0-9' || true)"
if [ -z "$RAN" ] || [ "$RAN" -eq 0 ]; then
  echo "::error::the guest runner reported no tests" >&2
  exit 1
fi
# Ignored tests print as an "Ignored test:" entry with a "Message:" line holding
# "<test name>: NOT RUN, <reason>". Two tests ignore themselves when the emulated machine is too
# slow for their deadlines.
UNEXPECTED="$(grep -a -E '^    Message: ' "$LOG" | grep -a -F -v ': NOT RUN, the I/O thread ' || true)"
if [ -n "$UNEXPECTED" ]; then
  echo "::error::tests were ignored for reasons other than a missed deadline:" >&2
  printf '%s\n' "$UNEXPECTED" >&2
  exit 1
fi
echo "guest suite passed: $RAN tests"
