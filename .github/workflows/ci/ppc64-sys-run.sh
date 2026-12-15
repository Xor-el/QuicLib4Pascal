#!/usr/bin/env bash
set -euo pipefail

# Packs the root filesystem, the test runner and its data into an initramfs, boots it under
# qemu-system-ppc64 with the big-endian kernel, and turns the guest's console output into this
# script's exit status. The console log goes to PPC64_SYS_WORK/console.log.
# The job fails when the runner exits non-zero, when the guest prints no exit marker (boot
# failure, panic, timeout), when no test ran, and when a test was ignored for any reason other
# than the two guest-resolver ones: an ignore is how these socket tests would hide a capability
# the guest kernel lacks.

CI_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
: "${PPC64_SYS_WORK:?PPC64_SYS_WORK is required}"
REPO_ROOT="${GITHUB_WORKSPACE:-$(cd "$CI_ROOT/../../.." && pwd)}"
BUILD="$PPC64_SYS_WORK/build"
STAGE="$PPC64_SYS_WORK/stage"
INITRD="$PPC64_SYS_WORK/initrd.cpio.gz"
LOG="$PPC64_SYS_WORK/console.log"
# The guest has no resolver; these are the only ignores that are expected.
ALLOWED_IGNORE='NOT RUN, the system resolver could not be reached'

# Stage = the exported rootfs plus the test files, so the rootfs itself stays reusable.
rm -rf "$STAGE"
cp -a "$PPC64_SYS_WORK/rootfs" "$STAGE"
install -m 755 "$CI_ROOT/ppc64-sys-guest-init.sh" "$STAGE/init"
install -m 755 "$BUILD/lo-up" "$STAGE/lo-up"
mkdir -p "$STAGE/w/QuicLib.Tests/FreePascal.Tests"
install -m 755 "$BUILD/QuicLibConsole" "$STAGE/w/QuicLibConsole"
cp -a "$REPO_ROOT/QuicLib.Tests/Data" "$STAGE/w/QuicLib.Tests/Data"
printf '127.0.0.1 localhost\n::1 localhost ip6-localhost\n' > "$STAGE/etc/hosts"
{
  echo '#!/bin/sh'
  echo 'cd /w/QuicLib.Tests/FreePascal.Tests'
  [ -z "${QUICLIB_CRYPTO_PROVIDER:-}" ] || echo "export QUICLIB_CRYPTO_PROVIDER='${QUICLIB_CRYPTO_PROVIDER}'"
  echo 'echo "=== FULL start $(date +%s)"'
  echo '/w/QuicLibConsole --format=plain'
  echo 'RC=$?'
  echo 'echo "=== FULL exit=$RC end $(date +%s)"'
  echo 'exit $RC'
} > "$STAGE/guest-run.sh"
chmod 755 "$STAGE/guest-run.sh"
( cd "$STAGE" && find . -print0 | cpio --null -o -H newc -R 0:0 --quiet | gzip -1 > "$INITRD" )
rm -rf "$STAGE"
echo "initramfs: $(du -h "$INITRD" | cut -f1)"

# A pseries machine with an entropy device: without it the kernel's random pool is not ready for
# a while after boot and getrandom fails for the tests that need it early.
set +e
timeout "${PPC64_SYS_TIMEOUT:-5400}" qemu-system-ppc64 -M pseries -cpu power9 -smp 4 -m 3G \
  -kernel "$PPC64_SYS_WORK/kernel/vmlinuz" -initrd "$INITRD" \
  -append "console=hvc0 panic=-1 rdinit=/init" \
  -object rng-random,id=rng0,filename=/dev/urandom -device spapr-rng,rng=rng0 \
  -nographic -no-reboot -nodefaults -serial stdio 2>&1 | tee "$LOG"
QRC=${PIPESTATUS[0]}
set -e

MARK="$(grep -a '^=== FULL exit=' "$LOG" | tail -1 || true)"
if [ -z "$MARK" ]; then
  echo "::error::guest produced no exit marker (qemu status $QRC): boot failure, panic or timeout" >&2
  exit 1
fi
RC="$(printf '%s' "$MARK" | sed -E 's/^=== FULL exit=([0-9]+).*/\1/')"
grep -a -E '^Number of (run tests|errors|failures)' "$LOG" | tail -3 || true
if [ "$RC" != 0 ]; then
  echo "::error::test runner exited with status $RC in the guest" >&2
  exit 1
fi

RAN="$(grep -a -E '^Number of run tests: [0-9]+' "$LOG" | tail -1 | tr -dc '0-9' || true)"
if [ -z "$RAN" ] || [ "$RAN" -eq 0 ]; then
  echo "::error::the guest runner reported no tests" >&2
  exit 1
fi

# Ignored tests print as an "Ignored test:" entry with a "Message:" line holding the reason.
IGNORED="$(grep -a -c -E '^  Ignored test:' "$LOG" || true)"
UNEXPECTED="$(grep -a -E '^    Message: ' "$LOG" | grep -a -F -v "$ALLOWED_IGNORE" || true)"
if [ -n "$UNEXPECTED" ]; then
  echo "::error::tests were ignored for reasons other than the guest resolver:" >&2
  printf '%s\n' "$UNEXPECTED" >&2
  exit 1
fi
echo "guest suite passed: $RAN tests, $IGNORED ignored (guest resolver)"
