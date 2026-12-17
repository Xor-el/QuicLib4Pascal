#!/usr/bin/env bash
# Writes a throwaway CA and a server certificate under it into a folder: ca.pem, leaf.pem and
# leaf.key. The certificate names localhost, ip6-localhost and the two loopback addresses.
# usage: quic-interop-certs.sh <openssl> <folder>
set -euo pipefail

OPENSSL="${1:?usage: quic-interop-certs.sh <openssl> <folder>}"
OUT="${2:?usage: quic-interop-certs.sh <openssl> <folder>}"
mkdir -p "$OUT"
cd "$OUT"

# its own configuration: a built openssl need not have one installed
cat > openssl.cnf <<'EOF'
[req]
distinguished_name = name
[name]
[ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
[leaf]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost,DNS:ip6-localhost,IP:127.0.0.1,IP:::1
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF

# a POSIX shell on Windows must not take the subjects for paths
export MSYS2_ARG_CONV_EXCL='/CN='

"$OPENSSL" req -x509 -config openssl.cnf -extensions ca -newkey ec \
  -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout ca.key -out ca.pem -days 7 \
  -subj "/CN=quic-interop-ca"
"$OPENSSL" req -new -config openssl.cnf -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -nodes -keyout leaf.key -out leaf.csr -subj "/CN=localhost"
"$OPENSSL" x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -set_serial 2 -days 7 \
  -extfile openssl.cnf -extensions leaf -out leaf.pem
