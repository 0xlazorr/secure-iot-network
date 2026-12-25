#!/usr/bin/env bash
set -euo pipefail
OUT_DIR="${1:-./certs}"
mkdir -p "$OUT_DIR"
umask 077

cat > "$OUT_DIR/ca.cnf" <<EOF
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no

[dn]
CN = IoT-Root-CA

[v3_ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EOF

openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -config "$OUT_DIR/ca.cnf" \
  -keyout "$OUT_DIR/ca.key" -out "$OUT_DIR/ca.crt" 2>/dev/null

openssl req -newkey rsa:2048 -nodes \
  -subj "/CN=localhost" \
  -keyout "$OUT_DIR/server.key" -out "$OUT_DIR/server.csr" 2>/dev/null

cat > "$OUT_DIR/ext.cnf" <<EOF
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost,IP:127.0.0.1
EOF

openssl x509 -req -in "$OUT_DIR/server.csr" \
  -CA "$OUT_DIR/ca.crt" -CAkey "$OUT_DIR/ca.key" -CAcreateserial \
  -days 365 -extfile "$OUT_DIR/ext.cnf" \
  -out "$OUT_DIR/server.crt" 2>/dev/null

rm -f "$OUT_DIR/ca.cnf" "$OUT_DIR/server.csr" "$OUT_DIR/ext.cnf"
