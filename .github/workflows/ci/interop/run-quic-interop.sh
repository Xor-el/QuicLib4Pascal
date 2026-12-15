#!/usr/bin/env bash
# Runs the cells of quic-interop-allowlist.txt in the QUIC interop runner, one runner
# invocation each, so that no cell leans on another. Linux with Docker, Wireshark >= 4.5 and
# the runner's Python requirements. With no cell to run it fails: nothing was verified.
#
# usage: run-quic-interop.sh <runner-checkout> <log-folder>
#   QUICLIB_IMAGE  the endpoint image built from QuicLib.Interop/Docker (quiclib-interop)
#   OPENSSL_IMAGE  the image built from OpenSSL's test/quic-openssl-docker (openssl-interop)
#   PEERS, CELLS   comma-separated; run only these (all unless set)
#   UNLISTED=true  run the cells of quic-interop-targets.txt instead, and report without
#                  failing; how a cell is tried before it is listed
# A cell passes only when the runner says "succeeded": "unsupported" fails it too.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUNNER="${1:?usage: run-quic-interop.sh <runner-checkout> <log-folder>}"
LOGS="${2:?usage: run-quic-interop.sh <runner-checkout> <log-folder>}"
QUICLIB_IMAGE="${QUICLIB_IMAGE:-quiclib-interop}"
OPENSSL_IMAGE="${OPENSSL_IMAGE:-openssl-interop}"
PEERS="${PEERS:-}"
CELLS="${CELLS:-}"
UNLISTED="${UNLISTED:-false}"

if [ "$UNLISTED" = true ]; then LIST="$HERE/quic-interop-targets.txt"
else LIST="$HERE/quic-interop-allowlist.txt"
fi

# Prints "peer role cell" for what is to run
selected() {
  local peer role cell
  while read -r peer role cell; do
    case "$peer" in '' | '#'*) continue ;; esac
    if [ -n "$PEERS" ]; then case ",$PEERS," in *",$peer,"*) ;; *) continue ;; esac; fi
    if [ -n "$CELLS" ]; then case ",$CELLS," in *",$cell,"*) ;; *) continue ;; esac; fi
    echo "$peer $role $cell"
  done < <(tr -d '\r' < "$LIST")
}

SELECTION="$(selected)"
if [ -z "$SELECTION" ]; then
  echo "ERROR: nothing was verified: no cell of ${LIST##*/} is selected"
  exit 2
fi

RUNNER="$(cd "$RUNNER" && pwd)"
mkdir -p "$LOGS"
LOGS="$(cd "$LOGS" && pwd)"

# the runner learns of the two local images and of the pinned peer images
python3 -I - "$RUNNER/implementations_quic.json" "$HERE/quic-interop-peers.json" \
  "$QUICLIB_IMAGE" "$OPENSSL_IMAGE" <<'EOF'
import json, sys
path, pins, quiclib, openssl = sys.argv[1:]
with open(path) as f:
    implementations = json.load(f)
images = json.load(open(pins))["runner"]["images"]
for name in ("ngtcp2", "picoquic", "neqo", "quinn", "quiche"):
    implementations[name]["image"] = images[name]
for name, image in (("quiclib", quiclib), ("openssl", openssl)):
    implementations[name] = {"image": image, "url": "local", "role": "both"}
with open(path, "w") as f:
    json.dump(implementations, f, indent=2)
EOF

# the verdict of the one cell in a result file
verdict() { # <json>
  python3 -I -c 'import json, sys
results = json.load(open(sys.argv[1]))["results"]
print(results[0][0]["result"] if results and results[0] else "none")' "$1" 2>/dev/null ||
    echo none
}

# a runner that was killed leaves the containers of its network running, and the next cell
# needs their names
remove_containers() {
  docker rm -f sim server client iperf_server iperf_client > /dev/null 2>&1 || true
}

PASSED=0
FAILED=0
FAILED_NAMES=""
while read -r peer role cell; do
  if [ "$role" = server ]; then server=quiclib client="$peer"
  else server="$peer" client=quiclib
  fi
  name="$peer-$role-$cell"
  # the runner refuses a log folder that exists
  logdir="$LOGS/$name-$$-$((PASSED + FAILED))"
  status=0
  (cd "$RUNNER" && timeout -k 30 900 python3 run.py -p quic -s "$server" -c "$client" \
    -t "$cell" -l "$logdir" -j "$logdir.json") < /dev/null > "$logdir.out" 2>&1 || status=$?
  # 124: the time ran out; 137: the runner had to be killed
  if [ "$status" -eq 124 ] || [ "$status" -eq 137 ]; then remove_containers; fi
  result="$(verdict "$logdir.json")"
  if [ "$result" = succeeded ]; then
    echo "PASS    $peer, QuicLib $role, $cell"
    PASSED=$((PASSED + 1))
  else
    echo "FAIL    $peer, QuicLib $role, $cell ($result)"
    tail -n 20 "$logdir.out" | sed 's/^/    /'
    FAILED=$((FAILED + 1))
    FAILED_NAMES="$FAILED_NAMES; $name"
  fi
done <<< "$SELECTION"

echo "=== interop runner: $PASSED passed, $FAILED failed ==="
[ "$FAILED" -eq 0 ] || echo "failed:${FAILED_NAMES#;}"
if [ "$UNLISTED" = true ]; then
  echo "::warning::a trial of cells that are not on the allowlist: this run verifies nothing"
  # a green run is read from its summary later
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    echo "trial, nothing verified" >> "$GITHUB_STEP_SUMMARY"
  fi
elif [ "$FAILED" -ne 0 ]; then
  exit 1
fi
