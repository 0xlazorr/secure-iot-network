#!/usr/bin/env bash
set -euo pipefail
OUT_DIR="${1:-./certs}"
mkdir -p "$OUT_DIR"
umask 077

openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -subj "/CN=IoT-Root-CA" \
  -keyout "$OUT_DIR/ca.key" -out "$OUT_DIR/ca.crt" 2>/dev/null

openssl req -newkey rsa:2048 -nodes \
  -subj "/CN=localhost" \
  -keyout "$OUT_DIR/server.key" -out "$OUT_DIR/server.csr" 2>/dev/null

cat > "$OUT_DIR/ext.cnf" <<EOF
subjectAltName = DNS:localhost,IP:127.0.0.1
extendedKeyUsage = serverAuth
EOF

openssl x509 -req -in "$OUT_DIR/server.csr" \
  -CA "$OUT_DIR/ca.crt" -CAkey "$OUT_DIR/ca.key" -CAcreateserial \
  -days 365 -extfile "$OUT_DIR/ext.cnf" \
  -out "$OUT_DIR/server.crt" 2>/dev/null

rm -f "$OUT_DIR/server.csr" "$OUT_DIR/ext.cnf"
