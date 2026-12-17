#!/usr/bin/env bash
set -euo pipefail

: "${FPC_TARGET:?FPC_TARGET is required}"

# shellcheck source=shared/common.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/shared/common.sh"
ci_init_paths

if [ -n "${LD_LIBRARY_PATH_EXTRA:-}" ]; then
  export LD_LIBRARY_PATH="${LD_LIBRARY_PATH_EXTRA}${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

# The make run is ci_build_standard's last step. Its output goes to a file in the VM and not to
# the ssh stream, which has been cut mid-run before and took the failure list with it: only
# the summary is printed, from the file, after the run.
ci_install_toolchain
ci_export_toolchain_path
ci_preflight
TEST_LOG="${TMPDIR:-/tmp}/quiclib-make.log"
status=0
# a hung run shows where it stands: the log's last line, every five minutes
(
  while sleep 300 < /dev/null > /dev/null 2>&1; do
    echo "==> still running: $(tail -n 1 "$TEST_LOG" 2>/dev/null)"
  done
) &
progress_pid=$!
trap 'kill "$progress_pid" 2>/dev/null || true' EXIT
ci_run_make > "$TEST_LOG" 2>&1 || status=$?
kill "$progress_pid" 2>/dev/null || true
if grep -q '^Number of run tests:' "$TEST_LOG"; then
  grep 'N:[0-9]* E:[0-9]* F:[0-9]*' "$TEST_LOG" || true
  sed -n '/^Number of run tests:/,$p' "$TEST_LOG"
else
  # no test run: the build failed, or the run died
  tail -n 200 "$TEST_LOG"
fi
echo "==> make exit status $status (full output: $TEST_LOG)"
if [ "$status" -ne 0 ]; then
  exit "$status"
fi

bash "$CI_ROOT/interop/interop-build.sh"
