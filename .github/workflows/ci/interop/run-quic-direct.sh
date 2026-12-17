#!/usr/bin/env bash
# The direct interop matrix: the interop endpoint against real peers, process to process over
# loopback, in both roles. Each cell downloads files, compares them byte for byte and checks what
# the endpoint says the connection did.
#
#   ngtcp2   - its HTTP/0.9 client and server (QUIC_PEERS_DIR/ngtcp2/bin)
#   openssl  - OpenSSL's hq-interop client and server (QUIC_PEERS_DIR/openssl/bin)
#   s_client - "openssl s_client -quic" against the endpoint's server; any OpenSSL >= 3.2,
#              not run on native Windows
#   self     - the endpoint's client against the endpoint's server, two processes; needs no peer.
#              The rebind cell, a client that moves to another port mid-transfer, is run here
#              and against ngtcp2's server
#
# usage: run-quic-direct.sh [cell...]          (all cells unless named)
#   QUIC_PEERS_DIR     install folder of build-quic-peers.sh; without it the two built peers
#                      are skipped
#   QUIC_DIRECT_PEERS  which of the four suites run (all unless set)
#   QUIC_ENDPOINT      the endpoint program (the one interop-build.sh compiles unless set)
#   OPENSSL            the openssl of the s_client cells and of the certificates
#   QUIC_DIRECT_WORK   where the runs are written (nothing is deleted)
# A skipped cell is counted and named, never passed over in silence. Loss is not simulated.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../../../.." && pwd)"
# shellcheck source=../shared/common.sh
source "$HERE/../shared/common.sh"

BIN_DIR="$REPO_ROOT/QuicLib.Interop/FreePascal.Interop/bin"
ENDPOINT="${QUIC_ENDPOINT:-}"
if [ -z "$ENDPOINT" ]; then
  for candidate in "$BIN_DIR/QuicInteropEndpoint" "$BIN_DIR/QuicInteropEndpoint.exe"; do
    if [ -x "$candidate" ]; then ENDPOINT="$candidate"; fi
  done
fi
[ -x "$ENDPOINT" ] || { echo "ERROR: the interop endpoint was not found under $BIN_DIR"; exit 2; }

PEERS="${QUIC_PEERS_DIR:-}"
SUITES="${QUIC_DIRECT_PEERS:-self ngtcp2 openssl s_client}"
CELLS="${*:-handshake transfer multiplexing retry resumption zerortt chacha20 keyupdate v2 ipv6 rebind}"

# the openssl of the s_client cells: the one named, else the built peer's, else Homebrew's on
# macOS, whose system openssl is another library, else the one on the path
if [ -z "${OPENSSL:-}" ] && [ -n "$PEERS" ] && [ -x "$PEERS/openssl/bin/openssl" ]; then
  OPENSSL="$PEERS/openssl/bin/openssl"
fi
if [ -z "${OPENSSL:-}" ] && [ "$(uname -s)" = "Darwin" ] && command -v brew >/dev/null 2>&1; then
  brew_ssl="$(brew --prefix openssl@3 2>/dev/null || true)"
  if [ -n "$brew_ssl" ] && [ -x "$brew_ssl/bin/openssl" ]; then OPENSSL="$brew_ssl/bin/openssl"; fi
fi
OPENSSL="${OPENSSL:-openssl}"
if ! command -v "$OPENSSL" >/dev/null 2>&1; then
  # a run with peers asked for must not pass by skipping everything
  [ -z "$PEERS" ] || { echo "ERROR: no openssl to make the certificates"; exit 2; }
  echo "::warning::direct interop matrix skipped: no openssl to make the certificates"
  echo "SKIPPED: no openssl"
  exit 0
fi
OPENSSL_VERSION_LINE="$("$OPENSSL" version 2>/dev/null || true)"

WORK_ROOT="${QUIC_DIRECT_WORK:-$BIN_DIR/direct}"
RUN="$WORK_ROOT/run-$(date +%Y%m%d-%H%M%S)-$$"
mkdir -p "$RUN/www" "$RUN/certs"

# a path the endpoint and a native openssl understand on every host
native() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s\n' "$1"; fi
}

bash "$HERE/quic-interop-certs.sh" "$OPENSSL" "$RUN/certs" > "$RUN/certs.log" 2>&1 ||
  { cat "$RUN/certs.log"; echo "ERROR: the certificates could not be made"; exit 2; }
CA="$(native "$RUN/certs/ca.pem")"
CERT="$(native "$RUN/certs/leaf.pem")"
KEY="$(native "$RUN/certs/leaf.key")"
WWW="$(native "$RUN/www")"

make_file() { # <name> <bytes>
  [ -f "$RUN/www/$1" ] || head -c "$2" /dev/urandom > "$RUN/www/$1"
}

# Sets FILES to the names the cell downloads, making them
files_of() { # <cell>
  local i long
  FILES=()
  case "$1" in
    handshake) make_file h1 1024; FILES=(h1) ;;
    transfer) make_file t1 2097152; make_file t2 3145728; make_file t3 5242880
      FILES=(t1 t2 t3) ;;
    multiplexing)
      for i in $(seq 1000 1999); do make_file "m$i" 32; FILES+=("m$i"); done ;;
    retry) make_file r1 10240; FILES=(r1) ;;
    resumption) make_file s1 5120; make_file s2 10240; FILES=(s1 s2) ;;
    zerortt)
      long="$(printf 'z%.0s' $(seq 1 100))"
      for i in $(seq 10 49); do make_file "$long$i" 32; FILES+=("$long$i"); done ;;
    chacha20) make_file c1 3145728; FILES=(c1) ;;
    keyupdate) make_file k1 10485760; FILES=(k1) ;;
    v2) make_file v1 1024; FILES=(v1) ;;
    rebind) make_file b1 10485760; FILES=(b1) ;;
    ipv6) make_file i1 5120; make_file i2 10240; FILES=(i1 i2) ;;
    *) echo "unknown cell: $1" >&2; exit 2 ;;
  esac
}

PASSED=0
FAILED=0
SKIPPED=0
FAILED_NAMES=""
SERVER_PID=""
NEXT_PORT="${QUIC_DIRECT_PORT:-45100}"

stop_server() {
  local i
  if [ -n "$SERVER_PID" ]; then
    kill "$SERVER_PID" 2>/dev/null || true
    # one that has not ended after 5 seconds is killed
    for i in $(seq 1 50); do
      kill -0 "$SERVER_PID" 2>/dev/null || break
      sleep 0.1
    done
    kill -9 "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=""
  fi
}
# a server must not outlive the script
trap stop_server EXIT

wait_for_line() { # <log> <pattern> <count>
  local i found
  for i in $(seq 1 150); do
    # the log may not exist yet
    found="$(grep -c -- "$2" "$1" 2>/dev/null || true)"
    [ "${found:-0}" -ge "$3" ] && return 0
    sleep 0.1
  done
  return 1
}

# the built peers print no line when ready: wait for their port to be bound (Linux)
wait_for_port() { # <port>
  local i hex
  hex="$(printf ':%04X' "$1")"
  for i in $(seq 1 150); do
    # the local address is the second column; the third is the remote one
    { cat /proc/net/udp /proc/net/udp6 2>/dev/null || true; } |
      awk -v port="$hex\$" '$2 ~ port { found = 1 } END { exit !found }' && return 0
    kill -0 "$SERVER_PID" 2>/dev/null || return 1
    sleep 0.1
  done
  return 1
}

# the value of <key> on the <n>th result line of a log
field() { # <log> <n> <key>
  grep '^result ' "$1" | sed -n "$2p" | tr ' ' '\n' | sed -n "s/^$3=//p" | tr -d '\r'
}

expect() { # <log> <n> <key> <value>
  local got
  got="$(field "$1" "$2" "$3")"
  [ "$got" = "$4" ] || { echo "    result $2: $3=$got, expected $4"; return 1; }
}

# the rebind cell passes only for a client that did move
check_moved() { # <cell> <client log>
  [ "$1" != rebind ] || grep -q '^rebound to port' "$2" || { echo "    no rebind"; return 1; }
}

# what the endpoint's result lines must say after a cell
check_results() { # <cell> <log> <role of the endpoint> [address family]
  local cell="$1" log="$2" role="$3" family="${4:-ipv4}" lines=1 n version=0x00000001
  local retry=no value
  case "$cell" in
    resumption | zerortt) lines=2 ;;
    v2) version=0x6b3343cf ;;
    retry) retry=yes ;;
    ipv6) family=ipv6 ;;
  esac
  [ "$(grep -c '^result ' "$log")" -eq "$lines" ] ||
    { echo "    expected $lines result line(s)"; return 1; }
  for n in $(seq 1 "$lines"); do
    expect "$log" "$n" version "$version" || return 1
    expect "$log" "$n" alpn hq-interop || return 1
    expect "$log" "$n" family "$family" || return 1
    # one of the two closed the connection, with no error
    value="$(field "$log" "$n" error)"
    case "$value" in
      application-local:0 | application-peer:0 | transport-peer:0) ;;
      *) echo "    result $n: error=$value"; return 1 ;;
    esac
  done
  case "$cell" in
    retry) expect "$log" 1 retry "$retry" || return 1 ;;
    resumption)
      expect "$log" 1 resumed no && expect "$log" 2 resumed yes &&
        expect "$log" 2 early-data not-attempted || return 1 ;;
    zerortt)
      expect "$log" 1 resumed no && expect "$log" 2 resumed yes &&
        expect "$log" 2 early-data accepted || return 1 ;;
    chacha20) expect "$log" 1 cipher 0x1303 || return 1 ;;
    keyupdate)
      # the endpoint's client initiates; its server is updated by the peer
      if [ "$role" = client ]; then
        expect "$log" 1 key-updates-local 1 || return 1
      else
        value="$(field "$log" 1 key-updates-peer)"
        [ "${value:-0}" -ge 1 ] || { echo "    no key update from the peer"; return 1; }
      fi ;;
    *) expect "$log" 1 retry no && expect "$log" 1 resumed no || return 1 ;;
  esac
}

# the datagram size two endpoints of this library settle on over loopback: the UDP payload of a
# link of 1500 bytes, which depends on the address family
check_mtu() { # <cell> <log> <lines>
  local want=1472 n
  [ "$1" = ipv6 ] && want=1452
  for n in $(seq 1 "$3"); do
    expect "$2" "$n" mtu "$want" || return 1
  done
}

check_files() { # <folder>
  local f
  for f in "${FILES[@]}"; do
    cmp -s "$RUN/www/$f" "$1/$f" || { echo "    file ${f:0:20} differs or is missing"; return 1; }
  done
}

# the loopback address of a cell, and the name its client asks the host to be
address_of() { # <cell>
  if [ "$1" = ipv6 ]; then ADDRESS='::1'; URL_HOST='[::1]'; HOST_NAME=ip6-localhost
  else ADDRESS=127.0.0.1; URL_HOST=127.0.0.1; HOST_NAME=localhost
  fi
}

urls_of() { # <host> <port> <name...>
  local host="$1" port="$2" f
  shift 2
  URLS=()
  for f in "$@"; do URLS+=("https://$host:$port/$f"); done
}

start_endpoint_server() { # <cell> <listen address> <port> <log>
  local testcase="$1"
  # to a server a client that moves is a transfer like any other
  [ "$testcase" != rebind ] || testcase=transfer
  "$ENDPOINT" server --testcase "$testcase" --listen "$2" --port "$3" --cert "$CERT" --key "$KEY" \
    --www "$WWW" > "$4" 2>&1 &
  SERVER_PID=$!
  wait_for_line "$4" '^listening on' 1
}

run_endpoint_client() { # <cell> <port> <downloads> <log>
  local cell="$1" port="$2" testcase="$1" extra=()
  address_of "$cell"
  urls_of "$URL_HOST" "$port" "${FILES[@]}"
  [ "$cell" != rebind ] || { testcase=transfer; extra=(--rebind); }
  ci_run_bounded 60 "$ENDPOINT" client --testcase "$testcase" --ca "$CA" \
    --server-name localhost --downloads "$(native "$3")" ${extra[@]+"${extra[@]}"} \
    "${URLS[@]}" > "$4" 2>&1
}

# ---- ngtcp2 ---------------------------------------------------------------------------------

ngtcp2_client_cell() { # <cell> <dir>: ngtcp2's client against the endpoint's server
  local cell="$1" dir="$2" port="$3" base=() resume=()
  address_of "$cell"
  start_endpoint_server "$cell" "$ADDRESS" "$port" "$dir/server.log" || return 1
  base=("$PEERS/ngtcp2/bin/h09client" "$ADDRESS" "$port" -q --sni localhost
    --download="$dir/downloads" --exit-on-all-streams-close)
  # for chacha20 the endpoint's server offers that suite alone: this peer's TLS library cannot
  # narrow the TLS 1.3 suites
  case "$cell" in
    keyupdate) base+=(--delay-stream=10ms --key-update=1ms) ;;
    v2) base+=(--available-versions=v2,v1) ;;
    resumption | zerortt)
      resume=(--session-file="$dir/session.pem" --tp-file="$dir/tp.txt" --wait-for-ticket)
      [ "$cell" = resumption ] && resume+=(--disable-early-data) ;;
  esac
  urls_of localhost "$port" "${FILES[@]}"
  if [ "${#resume[@]}" -gt 0 ]; then
    ci_run_bounded 60 "${base[@]}" "${resume[@]}" "${URLS[0]}" > "$dir/peer.log" 2>&1 || return 1
    ci_run_bounded 60 "${base[@]}" "${resume[@]}" "${URLS[@]:1}" >> "$dir/peer.log" 2>&1 ||
      return 1
    wait_for_line "$dir/server.log" '^result ' 2 || true
  else
    ci_run_bounded 60 "${base[@]}" "${URLS[@]}" > "$dir/peer.log" 2>&1 || return 1
    wait_for_line "$dir/server.log" '^result ' 1 || true
  fi
  stop_server
  check_files "$dir/downloads" && check_results "$cell" "$dir/server.log" server
}

ngtcp2_server_cell() { # <cell> <dir> <port>: the endpoint's client against ngtcp2's server
  local cell="$1" dir="$2" port="$3" args=()
  address_of "$cell"
  args=("$PEERS/ngtcp2/bin/h09server" "$ADDRESS" "$port" "$KEY" "$CERT" -d "$WWW" -q)
  case "$cell" in
    retry) args+=(-V) ;;
    v2) args+=(--preferred-versions=v2,v1) ;;
  esac
  "${args[@]}" > "$dir/peer.log" 2>&1 &
  SERVER_PID=$!
  wait_for_port "$port" || return 1
  run_endpoint_client "$cell" "$port" "$dir/downloads" "$dir/client.log" || return 1
  stop_server
  check_files "$dir/downloads" && check_results "$cell" "$dir/client.log" client &&
    check_moved "$cell" "$dir/client.log"
}

# ---- OpenSSL --------------------------------------------------------------------------------

# the hq-interop client writes into its working folder and takes its files from a list
openssl_get() { # <dir> <host> <port> <env assignment...> -- <name...>
  local dir="$1" host="$2" port="$3" envs=()
  shift 3
  while [ "$1" != -- ]; do envs+=("$1"); shift; done
  shift
  printf '%s ' "$@" | sed 's/ $//' > "$dir/requests.txt"
  (cd "$dir/downloads" &&
    ci_run_bounded 60 env SSL_CERT_FILE="$CA" ${envs[@]+"${envs[@]}"} \
      "$PEERS/openssl/bin/quic-hq-interop" "$host" "$port" ../requests.txt) \
    >> "$dir/peer.log" 2>&1
}

openssl_client_cell() { # <cell> <dir> <port>: OpenSSL's client against the endpoint's server
  local cell="$1" dir="$2" port="$3" lines=1 family=ipv4
  address_of "$cell"
  # this client takes the first address its host name resolves to, which for localhost may be
  # either loopback address
  if [ "$cell" != ipv6 ]; then
    case "$(getent ahosts "$HOST_NAME" | sed -n 1p)" in *:*) family=ipv6 ;; esac
  fi
  start_endpoint_server "$cell" '::' "$port" "$dir/server.log" || return 1
  case "$cell" in
    chacha20)
      openssl_get "$dir" "$HOST_NAME" "$port" SSL_CIPHER_SUITES=TLS_CHACHA20_POLY1305_SHA256 \
        -- "${FILES[@]}" || return 1 ;;
    keyupdate)
      openssl_get "$dir" "$HOST_NAME" "$port" KEY_UPDATE=yes -- "${FILES[@]}" || return 1 ;;
    resumption)
      lines=2
      openssl_get "$dir" "$HOST_NAME" "$port" SSL_SESSION_FILE=../session.db -- "${FILES[0]}" ||
        return 1
      openssl_get "$dir" "$HOST_NAME" "$port" SSL_SESSION_FILE=../session.db \
        -- "${FILES[@]:1}" || return 1 ;;
    *) openssl_get "$dir" "$HOST_NAME" "$port" -- "${FILES[@]}" || return 1 ;;
  esac
  wait_for_line "$dir/server.log" '^result ' "$lines" || true
  stop_server
  check_files "$dir/downloads" && check_results "$cell" "$dir/server.log" server "$family"
}

openssl_server_cell() { # <cell> <dir> <port>: the endpoint's client against OpenSSL's server
  local cell="$1" dir="$2" port="$3" envs=()
  [ "$cell" = retry ] || envs=(NO_ADDR_VALIDATE=yes)
  env FILEPREFIX="$WWW" ${envs[@]+"${envs[@]}"} "$PEERS/openssl/bin/quic-hq-interop-server" \
    "$port" "$CERT" "$KEY" > "$dir/peer.log" 2>&1 &
  SERVER_PID=$!
  wait_for_port "$port" || return 1
  run_endpoint_client "$cell" "$port" "$dir/downloads" "$dir/client.log" || return 1
  stop_server
  check_files "$dir/downloads" && check_results "$cell" "$dir/client.log" client
}

# ---- s_client -------------------------------------------------------------------------------

# one request over "openssl s_client -quic", whose advanced mode ends the stream on {fin}; it
# closes the connection at the end of its input, unless -quiet, which would keep it open. Not
# run on native Windows: with a piped stdin its loop reads the network only between reads of
# the input, so whether the response is read depends on packet timing. The input comes in
# timed parts, so that the handshake and then the response are read before the next part ends
# the stream and then the input
s_client_cell() { # <cell> <dir> <port>
  local cell="$1" dir="$2" port="$3"
  start_endpoint_server "$cell" 127.0.0.1 "$port" "$dir/server.log" || return 1
  # text, so that what s_client prints can be compared
  printf 'first line of the file\nsecond line of the file\n' > "$RUN/www/s_client.txt"
  {
    sleep 1
    printf 'GET /s_client.txt\r\n'
    sleep 2
    printf '{fin}\n'
    sleep 2
  } | ci_run_bounded 30 "$OPENSSL" s_client -quic -alpn hq-interop -adv \
    -connect "127.0.0.1:$port" -servername localhost -CAfile "$CA" -verify_return_error \
    > "$dir/peer.log" 2> "$dir/peer.err" || true
  wait_for_line "$dir/server.log" '^result ' 1 || true
  stop_server
  grep -q 'second line of the file' "$dir/peer.log" ||
    { echo "    s_client did not receive the file"; return 1; }
  [ "$(grep -c '^result ' "$dir/server.log")" -eq 1 ] &&
    check_results "$cell" "$dir/server.log" server
}

# ---- self -----------------------------------------------------------------------------------

# the endpoint's client against the endpoint's server, each a process of its own: the library's
# sockets, handshake and transfers end to end on a host that has no peer to run against
self_cell() { # <cell> <dir> <port>
  local cell="$1" dir="$2" port="$3" lines=1
  case "$cell" in resumption | zerortt) lines=2 ;; esac
  address_of "$cell"
  start_endpoint_server "$cell" "$ADDRESS" "$port" "$dir/server.log" || return 1
  run_endpoint_client "$cell" "$port" "$dir/downloads" "$dir/client.log" || return 1
  wait_for_line "$dir/server.log" '^result ' "$lines" || true
  stop_server
  check_files "$dir/downloads" && check_results "$cell" "$dir/server.log" server &&
    check_results "$cell" "$dir/client.log" client && check_moved "$cell" "$dir/client.log" &&
    check_mtu "$cell" "$dir/server.log" "$lines" && check_mtu "$cell" "$dir/client.log" "$lines"
}

# ---- the matrix -----------------------------------------------------------------------------

run_cell() { # <suite> <who is the server> <cell> <function>
  local name="$1 $2 $3" dir="$RUN/$1-$2-$3"
  mkdir -p "$dir/downloads"
  files_of "$3"
  NEXT_PORT=$((NEXT_PORT + 1))
  if "$4" "$3" "$dir" "$NEXT_PORT"; then
    echo "PASS    $name"
    PASSED=$((PASSED + 1))
  else
    echo "FAIL    $name"
    for log in "$dir"/*.log "$dir"/*.err; do
      [ -f "$log" ] || continue
      echo "    --- ${log##*/}"
      tail -n 15 "$log" | cut -c1-200 | sed 's/^/    /'
    done
    FAILED=$((FAILED + 1))
    FAILED_NAMES="$FAILED_NAMES; $name"
  fi
  stop_server
}

skip_cell() { # <suite> <who is the server> <cell> <why>
  echo "SKIPPED $1 $2 $3 ($4)"
  SKIPPED=$((SKIPPED + 1))
}

echo "endpoint: $ENDPOINT"
echo "openssl:  ${OPENSSL_VERSION_LINE:-unknown}"
echo "run:      $RUN"

for suite in $SUITES; do
  case "$suite" in
    self)
      for cell in $CELLS; do run_cell self both "$cell" self_cell; done ;;
    ngtcp2 | openssl)
      if [ -z "$PEERS" ]; then
        for cell in $CELLS; do
          skip_cell "$suite" "both roles" "$cell" "QUIC_PEERS_DIR is not set"
        done
        continue
      fi
      # a peers folder that lacks a program is an error, not a reason to skip
      if [ "$suite" = ngtcp2 ]; then needed="ngtcp2/bin/h09client ngtcp2/bin/h09server"
      else needed="openssl/bin/quic-hq-interop openssl/bin/quic-hq-interop-server"
      fi
      for program in $needed; do
        [ -x "$PEERS/$program" ] || { echo "ERROR: $PEERS/$program is missing"; exit 2; }
      done
      for cell in $CELLS; do
        # a client that moves is the endpoint's: ngtcp2's server alone takes part
        if [ "$cell" = rebind ]; then
          if [ "$suite" = ngtcp2 ]; then
            run_cell ngtcp2 server "$cell" ngtcp2_server_cell
          else
            skip_cell "$suite" "both roles" "$cell" "run against itself and ngtcp2's server"
          fi
          continue
        fi
        if [ "$suite" = ngtcp2 ]; then
          run_cell ngtcp2 client "$cell" ngtcp2_client_cell
          run_cell ngtcp2 server "$cell" ngtcp2_server_cell
          continue
        fi
        case "$cell" in
          zerortt | v2) skip_cell openssl "both roles" "$cell" "OpenSSL does not have it" ;;
          *)
            run_cell openssl client "$cell" openssl_client_cell
            run_cell openssl server "$cell" openssl_server_cell ;;
        esac
      done ;;
    s_client)
      case " $CELLS " in
        *" handshake "*)
          if ci_is_windows; then
            skip_cell s_client client handshake \
              "a native Windows s_client reads the network only between reads of its piped stdin"
            continue
          fi
          case "$OPENSSL_VERSION_LINE" in
            "OpenSSL 3."[2-9]* | "OpenSSL 3."[1-9][0-9]* | "OpenSSL "[4-9]* | "OpenSSL "[1-9][0-9]*)
              run_cell s_client client handshake s_client_cell ;;
            *)
              echo "::warning::s_client cell skipped: no OpenSSL >= 3.2"
              skip_cell s_client client handshake "needs OpenSSL >= 3.2" ;;
          esac ;;
      esac ;;
    *) echo "unknown suite: $suite" >&2; exit 2 ;;
  esac
done

echo "=== direct interop matrix: $PASSED passed, $FAILED failed, $SKIPPED skipped ==="
if [ "$FAILED" -ne 0 ]; then
  echo "failed:${FAILED_NAMES#;}"
  exit 1
fi
