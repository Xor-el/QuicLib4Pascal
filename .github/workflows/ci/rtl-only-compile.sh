#!/usr/bin/env bash
# Compiles a probe unit that uses every core unit with only the RTL and the core folders on the unit
# path, so a core unit that reaches for TlsLib, CryptoLib, a default backend, the facade or
# QuicLib.Net fails to compile. A second stage does the same for the QuicLib.Net units.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../.." || exit 2
repo="$(pwd)"

fpc_bin="${FPC:-fpc}"
work="$(mktemp -d 2>/dev/null || mktemp -d -t rtl-only)"
trap 'rm -rf "$work"' EXIT

# a path the compiler understands on every host
native() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s\n' "$1"; fi
}

excluded='(^|/)(Packages|Crypto/Backends|Tls/Backends|Facade|__history|__recovery)(/|$)'

core_dirs() { find QuicLib/src -type d | grep -vE "$excluded" | sort; }

compile_probe() { # <name> <units file> <folders file>
  local name="$1" units="$2" folders="$3" out="$work/$1" count list args=()
  mkdir -p "$out"
  count="$(grep -c . "$units" || true)"
  {
    printf 'unit %s;\n\ninterface\n\n' "$name"
    if [ "$count" -gt 0 ]; then
      list="$(paste -s -d, "$units")"
      printf 'uses\n  %s;\n\n' "$list"
    fi
    printf 'implementation\n\nend.\n'
  } > "$out/$name.pas"
  while IFS= read -r dir; do
    args+=("-Fu$(native "$repo/$dir")")
  done < "$folders"
  echo "rtl-only-compile: $name probes $count unit(s)"
  # the arguments are native already; a POSIX shell on Windows must not rewrite them
  if ! MSYS2_ARG_CONV_EXCL='*' "$fpc_bin" -Mdelphi -B "-FU$(native "$out")" \
       "-Fi$(native "$repo/QuicLib/src/Include")" "${args[@]}" "$(native "$out/$name.pas")" \
       > "$out/build.log" 2>&1; then
    cat "$out/build.log"
    echo "rtl-only-compile FAIL: $name"
    exit 1
  fi
}

core_dirs > "$work/core-folders"
find QuicLib/src -type f -name '*.pas' | grep -vE "$excluded" | sed 's|.*/||; s|\.pas$||' |
  sort > "$work/core-units"
[ -s "$work/core-units" ] || { echo "rtl-only-compile FAIL: no core units found"; exit 1; }
compile_probe QuicCoreProbe "$work/core-units" "$work/core-folders"

cp "$work/core-folders" "$work/net-folders"
: > "$work/net-units"
if [ -d QuicLib.Net/src ]; then
  find QuicLib.Net/src -type d | sort >> "$work/net-folders"
  find QuicLib.Net/src -type f -name '*.pas' | sed 's|.*/||; s|\.pas$||' | sort > "$work/net-units"
fi
compile_probe QuicNetProbe "$work/net-units" "$work/net-folders"

echo "rtl-only-compile: clean"
