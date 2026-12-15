#!/usr/bin/env bash
# Fails when a Pascal comment reintroduces an internal codename, a design-doc section reference, or
# a name-drop of an implementation or backend. Only comment text is searched: compiler directives,
# string literals and code are ignored.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." || exit 2

fail=0
report() { # <label> <matches>
  if [ -n "$2" ]; then
    printf '\ncomment-lint FAIL: %s\n%s\n' "$1" "$2"
    fail=1
  fi
}

sources="$(find . -type f \( -name '*.pas' -o -name '*.inc' -o -name '*.lpr' -o -name '*.dpr' \) \
  -not -path '*/__history/*' -not -path '*/__recovery/*' -not -path '*/Packages/*' \
  -not -path './.git/*' -not -path './.github/*' | sed 's|^\./||' | sort)"
[ -n "$sources" ] || { echo "comment-lint FAIL: no Pascal sources found"; exit 1; }

# file:line: comment text
comments="$(printf '%s\n' "$sources" | tr '\n' '\0' | xargs -0 awk '
  FNR == 1 { state = 0 }
  {
    line = $0
    n = length(line)
    text = ""
    i = 1
    while (i <= n) {
      c = substr(line, i, 1)
      two = substr(line, i, 2)
      if (state == 1) {
        if (c == "}") state = 0; else text = text c
        i++
      } else if (state == 2) {
        if (two == "*)") { state = 0; i += 2 } else { text = text c; i++ }
      } else if (state == 3) {
        if (c == "}") state = 0
        i++
      } else if (c == "\047") {
        i++
        while (i <= n && substr(line, i, 1) != "\047") i++
        i++
      } else if (two == "//") {
        text = text substr(line, i + 2)
        break
      } else if (two == "{$") {
        state = 3; i += 2
      } else if (c == "{") {
        state = 1; i++
      } else if (two == "(*") {
        state = 2; i += 2
      } else
        i++
    }
    if (text != "") printf "%s:%d: %s\n", FILENAME, FNR, text
  }
')"
[ -n "$comments" ] || { echo "comment-lint FAIL: no comment text extracted"; exit 1; }

production="$(printf '%s\n' "$comments" | grep -E '^(QuicLib/src|QuicLib\.Net/src)/')"

report "internal codename / section reference" \
  "$(printf '%s\n' "$comments" | grep -E '\b(XC-[0-9]|MED-[0-9]|LOW-[0-9]|BL-[0-9])\b|\bTier[- ][0-9]|§|\b[Mm]ilestone\b')"

report "implementation name-drop" \
  "$(printf '%s\n' "$production" | grep -iwE 'quinn|quiche|ngtcp2|s2n|msquic|picoquic|neqo|rustls|BoringSSL|OpenSSL')"

report "CryptoLib name-drop" \
  "$(printf '%s\n' "$comments" | grep -E ':[0-9]+: .*CryptoLib')"

# TlsLib is named only by the units that build on it
tlslib_units='^(QuicLib/src/(Crypto|Tls)/Backends/|QuicLib/src/Facade/QlpQuicLib\.pas:'
tlslib_units+='|QuicLib\.Tests/src/(SupportQuicCrypto|SupportQuicTls|SupportQuicNet|DefaultQuicCryptoProviderTests|DefaultQuicTlsTests|QuicLibFacadeTests)\.pas:'
tlslib_units+='|QuicLib\.Net/Examples/|QuicLib\.Interop/(src|FreePascal\.Interop)/|QuicLib\.Benchmark/)'
report "TlsLib named outside the units that build on it" \
  "$(printf '%s\n' "$comments" | grep -E ':[0-9]+: .*TlsLib' | grep -vE "$tlslib_units")"

if [ "$fail" -ne 0 ]; then
  printf '\nDescribe the behaviour in our own terms (RFC citations are fine).\n'
  exit 1
fi
echo "comment-lint: clean"
