#!/bin/bash
# The QUIC interop runner's entry point of the endpoint image. The runner gives ROLE, TESTCASE,
# REQUESTS, SSLKEYLOGFILE and QLOGDIR in the environment and mounts /certs, /www and
# /downloads; the program writes its key log and its qlog files where the last two name. The
# endpoint ends with 127, which the runner reads as "unsupported", for a test case it does not
# run.
set -euo pipefail

# the routing the network simulator needs
/setup.sh

case "${ROLE:?ROLE is required}" in
  client)
    /wait-for-it.sh sim:57832 -s -t 30
    # the runner's check that unknown test cases end with 127 gives no requests, so the program
    # judges the test case first and the empty list after
    # shellcheck disable=SC2086 # both are lists
    exec QuicInteropEndpoint client --testcase "${TESTCASE:?TESTCASE is required}" \
      --ca /certs/ca.pem --downloads /downloads ${CLIENT_PARAMS:-} ${REQUESTS:-}
    ;;
  server)
    # an IPv6 socket on all addresses takes IPv4 too
    # shellcheck disable=SC2086 # a list
    exec QuicInteropEndpoint server --testcase "${TESTCASE:?TESTCASE is required}" \
      --listen :: --port 443 --cert /certs/cert.pem --key /certs/priv.key --www /www \
      ${SERVER_PARAMS:-}
    ;;
  *)
    echo "unknown ROLE: $ROLE"
    exit 1
    ;;
esac
