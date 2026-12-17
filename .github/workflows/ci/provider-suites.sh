#!/usr/bin/env bash
# Re-runs the unit suites on the console binary the Build step already produced, against the
# crypto provider selected by QUICLIB_CRYPTO_PROVIDER (portable, or os for the platform's native
# crypto facets). The portable pass in Build is unaffected; this one is additive and needs no
# rebuild.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HERE/shared/common.sh"
ci_init_paths
cd "$REPO_ROOT"

BIN="$REPO_ROOT/QuicLib.Tests/FreePascal.Tests/bin/QuicLib"
[ -f "$BIN.exe" ] && BIN="$BIN.exe"
if [ ! -f "$BIN" ]; then
  echo "::error::the console test binary was not built ($BIN); the Build step must run first"
  exit 1
fi

echo "==> unit suites on crypto=${QUICLIB_CRYPTO_PROVIDER:-portable}"
"$BIN" --all --format=plain --progress
