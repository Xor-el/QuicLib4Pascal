#!/usr/bin/env bash
# The layer rules of the code base:
#   1. no unit uses a Clp* unit;
#   2. Tlp* units appear only in the default backends, the facade, the named test units, the
#      examples, interop and benchmark trees;
#   3. the core (QuicLib/src less the backends and facade) and QuicLib.Net/src use no Clp*/Tlp* unit;
#   4. the default-backend classes and TlsLib's defaults are named only where rule 2 allows Tlp*;
#   5. the units of rule 3 use no default-backend unit and not the facade;
#   6. no free routine;
#   7. no type shares its name with a public TlsLib type, except the static helpers copied from
#      TlsLib (shared_helpers), each declared only in QuicLib's own unit for it, and no unit uses
#      both TlsLib's and QuicLib's unit for one of them;
#   8. nothing under QuicLib/src uses a QuicLib.Net unit;
#   9. a unit under an Interfaces folder declares interfaces only: no const, resourcestring, var
#      or threadvar section, no other type, and an empty implementation;
#  10. an include directive names QuicLib.inc and no other file (TlsLib.inc, say, is found through
#      TlsLib's search paths, so it compiles where QuicLib's own rtl-only build alone fails); a
#      unit need include nothing, and the check reads the raw text, so a directive inside a
#      comment counts as well: it is a stray include either way.
# Rules 3, 5 and 8 are enforced by rtl-only-compile.sh; the checks here only name the unit sooner.
#
# TlsLib sources are read from TLSLIB_DIR, else the checkout make.pas fetched, else a sibling
# TlsLib4Pascal folder.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." || exit 2

# Rule 7's exception, each name without its leading T: a copied helper, whose units are TlpName
# and QlpName, or a type such a helper declares (KeyOf, HexCase)
shared_helpers='ArrayUtilities KeyOf BinaryPrimitives BitOperations DynamicLibrary
  WindowsDynamicLibrary PosixDynamicLibrary IpLiteral DataEncoding HexCase'
# Rule 7 also passes these (no leading T), and the pointer type of each (leading P): private types
# nested in a class, which cannot clash. The lint goes by name, so a top-level type with one of
# these names would still be wrong and would pass
nested_names='PollCount PollFunc PollFd NetAddrInfo GetAddrInfoFunc FreeAddrInfoProc AddrInfoView'

work="$(mktemp -d 2>/dev/null || mktemp -d -t layer-lint)"
trap 'rm -rf "$work"' EXIT

fail=0
report() { # <label> <matches>
  if [ -n "$2" ]; then
    printf '\nlayer-lint FAIL: %s\n%s\n' "$1" "$2"
    fail=1
  fi
}

# Prints "file:line:code" for the given Pascal files with comments removed and string literals
# emptied.
strip_code() {
  xargs -0 awk '
    FNR == 1 { state = 0 }
    {
      line = $0
      sub(/\r$/, "", line)
      n = length(line)
      code = ""
      i = 1
      while (i <= n) {
        c = substr(line, i, 1)
        two = substr(line, i, 2)
        if (state == 1) {
          if (c == "}") state = 0
          i++
        } else if (state == 2) {
          if (two == "*)") { state = 0; i += 2 } else i++
        } else if (c == "\047") {
          i++
          while (i <= n && substr(line, i, 1) != "\047") i++
          i++
          code = code "\047\047"
        } else if (two == "//") {
          break
        } else if (c == "{") {
          state = 1; i++; code = code " "
        } else if (two == "(*") {
          state = 2; i += 2; code = code " "
        } else {
          code = code c; i++
        }
      }
      printf "%s:%d:%s\n", FILENAME, FNR, code
    }
  '
}

find . -type f \( -name '*.pas' -o -name '*.lpr' -o -name '*.dpr' \) \
  -not -path '*/__history/*' -not -path '*/__recovery/*' -not -path '*/Packages/*' \
  -not -path './.git/*' -not -path './.github/*' | sed 's|^\./||' | sort > "$work/files"
[ -s "$work/files" ] || { echo "layer-lint FAIL: no Pascal sources found"; exit 1; }

tr '\n' '\0' < "$work/files" | strip_code > "$work/code"

# "file unit" for every uses clause entry
awk -F: '
  {
    file = $1
    code = substr($0, length($1) + length($2) + 3)
    if (file != last) { inuses = 0; last = file }
    rest = code
    while (rest != "") {
      if (!inuses) {
        if (match(tolower(rest), /(^|[^a-z0-9_.])uses([^a-z0-9_]|$)/)) {
          start = RSTART
          pos = index(tolower(substr(rest, start)), "uses")
          rest = substr(rest, start + pos + 3)
          inuses = 1
        } else break
      }
      semi = index(rest, ";")
      if (semi > 0) { list = substr(rest, 1, semi - 1); rest = substr(rest, semi + 1) }
      else { list = rest; rest = "" }
      count = split(list, items, ",")
      for (k = 1; k <= count; k++) {
        item = items[k]
        sub(/[ \t]+in[ \t]+\047\047.*$/, "", item)
        gsub(/[ \t]/, "", item)
        if (item ~ /^[A-Za-z_][A-Za-z0-9_.]*$/) print file " " item
      }
      if (semi > 0) inuses = 0
    }
  }
' "$work/code" > "$work/uses"
[ -s "$work/uses" ] || { echo "layer-lint FAIL: no uses clauses extracted"; exit 1; }

allowed='^(QuicLib/src/(Crypto|Tls)/Backends/|QuicLib/src/Facade/QlpQuicLib\.pas[: ]'
allowed+='|QuicLib\.Tests/src/(SupportQuicCrypto|SupportQuicTls|SupportQuicNet|DefaultQuicCryptoProviderTests|DefaultQuicTlsTests|QuicLibFacadeTests)\.pas[: ]'
allowed+='|QuicLib\.Net/Examples/|QuicLib\.Interop/(src|FreePascal\.Interop)/|QuicLib\.Benchmark/)'
core='^(QuicLib/src|QuicLib[.]Net/src)/'
core_excluded='^QuicLib/src/((Crypto|Tls)/Backends|Facade)/'

awk -v core="$core" -v excluded="$core_excluded" '$1 ~ core && $1 !~ excluded' "$work/uses" > "$work/core-uses"

report "rule 1: a Clp* unit is used" \
  "$(awk 'tolower($2) ~ /^clp/' "$work/uses")"

report "rule 2: a Tlp* unit is used outside the allowed units" \
  "$(awk 'tolower($2) ~ /^tlp/' "$work/uses" | grep -vE "$allowed")"

report "rule 3: a core or net unit uses a backend library unit" \
  "$(awk 'tolower($2) ~ /^(tlp|clp)/' "$work/core-uses")"

defaults='TDefaultQuicCryptoProvider|TDefaultQuicTlsClientFactory|TDefaultQuicTlsServerFactory'
defaults+='|TDefaultQuicTlsSessionBase|TDefaultQuicTlsClientSession|TDefaultQuicTlsServerSession'
defaults+='|TDefaultCryptoProvider|TDefaultPkixProvider'
report "rule 4: a default is named outside the allowed units" \
  "$(grep -iE ":[0-9]+:(.*[^A-Za-z0-9_])?($defaults)([^A-Za-z0-9_]|\$)" "$work/code" | grep -vE "$allowed")"

unit_names() { # <folders...>
  for dir in "$@"; do
    [ -d "$dir" ] && find "$dir" -type f -name '*.pas' -not -path '*/__history/*' |
      sed 's|.*/||; s|\.pas$||'
  done
}

unit_names QuicLib/src/Crypto/Backends QuicLib/src/Tls/Backends QuicLib/src/Facade > "$work/backend-units"
report "rule 5: a core or net unit uses a default-backend unit or the facade" \
  "$(awk 'NR == FNR { units[tolower($1)] = 1; next } tolower($2) in units' "$work/backend-units" "$work/core-uses")"

report "rule 6: free routine" \
  "$(grep -E '^[^:]+\.pas:[0-9]+:(function|procedure) [A-Za-z0-9_]+[(:;]' "$work/code" | grep -v '/Mobile/')"

unit_names QuicLib.Net/src > "$work/net-units"
report "rule 8: a QuicLib/src unit uses a QuicLib.Net unit" \
  "$(awk 'NR == FNR { units[tolower($1)] = 1; next } $1 ~ /^QuicLib\/src\// && (tolower($2) in units)' \
     "$work/net-units" "$work/uses")"

# outside parentheses and brackets a section keyword is no parameter modifier, and "=" may only
# declare an interface; type parameters are skipped likewise, so the name before "=" is the type.
# Angle brackets count only outside the others, where "<" and ">" are never comparisons
report "rule 9: an interface unit declares more than interfaces" \
  "$(awk -F: '
    $1 !~ /(^|\/)Interfaces\// { next }
    {
      where = $1 ":" $2 ": "
      code = tolower(substr($0, length($1) + length($2) + 3))
      if ($1 != last) { depth = 0; angle = 0; impl = 0; pending = ""; name = ""; last = $1 }
      while (match(code, /[a-z_][a-z0-9_]*|:=|[^ \t]/)) {
        tok = substr(code, RSTART, RLENGTH)
        code = substr(code, RSTART + RLENGTH)
        if (impl) {
          if (impl == 1 && tok != "end" && tok != ".") { print where "the implementation is not empty"; impl = 2 }
          continue
        }
        if (pending != "") {
          if (tok != "interface" && tok != "dispinterface") print where pending " is not an interface"
          pending = ""
        }
        if (tok == "(" || tok == "[") depth++
        else if (tok == ")" || tok == "]") depth--
        else if (depth == 0 && tok == "<") angle++
        else if (depth == 0 && tok == ">") angle--
        else if (tok == "implementation") impl = 1
        else if (depth != 0 || angle != 0) continue
        else if (tok == "=") pending = name
        else if (tok ~ /^(const|resourcestring|var|threadvar)$/) print where "a " tok " section"
        else if (tok ~ /^[a-z_]/) name = tok
      }
    }
  ' "$work/code")"

# rule 10: the include directives that name a file; the %...% macro form is no file
report "rule 10: an include directive names a file other than QuicLib.inc" \
  "$(tr '\n' '\0' < "$work/files" | xargs -0 grep -inE '\{\$(I|INCLUDE)[[:space:]]+[^%}[:space:]]' |
     grep -viE '\{\$(I|INCLUDE)[[:space:]]+((\.\.|QuicLib|src|Include)[\/])*QuicLib\.inc[[:space:]]*\}')"

# rule 7
tlslib="${TLSLIB_DIR:-}"
if [ -z "$tlslib" ]; then
  for candidate in "${HOME:-}"/.lazarus/github-packages/Xor-el--TlsLib4Pascal/* \
                   "${APPDATA:-}"/.lazarus/github-packages/Xor-el--TlsLib4Pascal/* \
                   ../TlsLib4Pascal; do
    if [ -d "$candidate/TlsLib/src" ]; then tlslib="$candidate"; break; fi
  done
fi

# Prints the lower-cased type names declared by the "file:line:code" lines on stdin
type_names() {
  awk -F: -v interface_only="$1" '
    {
      file = $1
      code = substr($0, length($1) + length($2) + 3)
      if (file != last) { done = 0; last = file }
      if (interface_only && tolower(code) ~ /^[ \t]*implementation[ \t]*$/) done = 1
      if (done) next
      if (!match(code, /^[ \t]*[A-Za-z_][A-Za-z0-9_]*[ \t]*(<[^>=]*>)?[ \t]*=/)) next
      head = substr(code, RSTART, RLENGTH)
      rest = tolower(substr(code, RSTART + RLENGTH))
      name = head
      sub(/[ \t]*(<[^>=]*>)?[ \t]*=$/, "", name)
      gsub(/[ \t]/, "", name)
      sub(/^[ \t]*/, "", rest)
      declares = rest ~ /^(class|record|interface|dispinterface|object|packed|array|set of|type |reference to|procedure|function|\(|\^)/
      alias = name ~ /^[TIEP][A-Z0-9]/ && rest ~ /^[a-z_][a-z0-9_.]*(<.*>)?[ \t]*(;|$)/
      if (declares || alias) print tolower(name)
    }
  '
}

if [ -z "$tlslib" ] || [ ! -d "$tlslib/TlsLib/src" ]; then
  report "rule 7: TlsLib sources not found (set TLSLIB_DIR)" "  ${tlslib:-<none>}"
else
  for dir in TlsLib/src TlsLib.Crypto.System/src TlsLib.Compliance/src TlsLib.Net/src \
             TlsLib.Adapters TlsLib.Trust.System TlsLib.Trust.Bundle; do
    [ -d "$tlslib/$dir" ] || { report "rule 7: TlsLib folder missing" "  $tlslib/$dir"; continue; }
    find "$tlslib/$dir" -type f -name '*.pas' -not -path '*/Packages/*' -not -path '*/__history/*' \
      -not -path '*/__recovery/*' -print0
  done > "$work/tlslib-files"
  strip_code < "$work/tlslib-files" | type_names 1 | sort -u > "$work/tlslib-types"
  type_names 0 < "$work/code" | sort -u > "$work/quic-types"
  tlslib_count="$(grep -c . "$work/tlslib-types")"
  quic_count="$(grep -c . "$work/quic-types")"
  echo "layer-lint: $tlslib_count TlsLib type names, $quic_count QuicLib type names"
  if [ "$tlslib_count" -eq 0 ]; then
    report "rule 7: no TlsLib type names extracted" "  $tlslib"
  fi
  report "rule 7: a type shares its name with a TlsLib type" \
    "$(comm -12 "$work/tlslib-types" "$work/quic-types" |
       grep -vxF "$({ printf 't%s\n' $shared_helpers $nested_names
                      printf 'p%s\n' $nested_names; } | tr 'A-Z' 'a-z')")"
  report "rule 7: a shared helper name is declared outside its own unit" \
    "$(for helper in $shared_helpers; do
         unit="Qlp$helper"
         [ "$helper" = KeyOf ] && unit=QlpArrayUtilities
         [ "$helper" = HexCase ] && unit=QlpDataEncoding
         grep -iE "^[^:]+:[0-9]+:[[:space:]]*T$helper[[:space:]]*(<[^>=]*>)?[[:space:]]*=" "$work/code" |
           grep -viE "^([^:]*/)?$unit\.pas:"
       done)"
  report "rule 7: a unit uses both TlsLib's and QuicLib's copy of a helper" \
    "$(for helper in $shared_helpers; do
         [ "$helper" = HexCase ] && continue # a type of QlpDataEncoding, not a unit
         awk -v t="tlp$helper" -v q="qlp$helper" '
           BEGIN { t = tolower(t); q = tolower(q) }
           tolower($2) == t { theirs[$1] = 1 }
           tolower($2) == q { ours[$1] = 1 }
           END { for (file in theirs) if (file in ours) print "  " file }
         ' "$work/uses"
       done)"
fi

if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "layer-lint: clean ($(grep -c . "$work/files") files, $(grep -c . "$work/uses") uses entries)"
