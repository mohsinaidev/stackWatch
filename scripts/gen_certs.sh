#!/usr/bin/env bash
# Manual local Private CA & SAN server certificate generator for stackWatch.
# NEVER run automatically at app startup. Transfer ONLY certs/ca.crt to authorized iPhones.
set -euo pipefail

OUT_DIR="${1:-./certs}"
HOST_DNS="${2:-stackwatch.local}"
HOST_IP="${3:-127.0.0.1}"

mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"

if [[ ! -f "$OUT_DIR/ca.key" ]]; then
  openssl genrsa -out "$OUT_DIR/ca.key" 4096
  chmod 600 "$OUT_DIR/ca.key"
  openssl req -x509 -new -nodes -key "$OUT_DIR/ca.key" -sha256 -days 825 \
    -subj "/CN=stackWatch Local Private Root CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$OUT_DIR/ca.crt"
fi

openssl genrsa -out "$OUT_DIR/server.key" 2048
chmod 600 "$OUT_DIR/server.key"

cat > "$OUT_DIR/server_ext.cnf" <<EOF
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:${HOST_DNS},DNS:localhost,IP:${HOST_IP},IP:127.0.0.1
EOF

openssl req -new -key "$OUT_DIR/server.key" -subj "/CN=${HOST_DNS}" -out "$OUT_DIR/server.csr"
openssl x509 -req -in "$OUT_DIR/server.csr" -CA "$OUT_DIR/ca.crt" -CAkey "$OUT_DIR/ca.key" \
  -CAcreateserial -out "$OUT_DIR/server.crt" -days 397 -sha256 -extfile "$OUT_DIR/server_ext.cnf"

rm -f "$OUT_DIR/server.csr" "$OUT_DIR/server_ext.cnf"
echo "Generated:"
echo "  Public Root CA (safe to copy to iPhone): $OUT_DIR/ca.crt"
echo "  Server cert: $OUT_DIR/server.crt"
echo "  Private keys (KEEP PRIVATE, chmod 600): $OUT_DIR/ca.key, $OUT_DIR/server.key"
echo "CA SHA-256 fingerprint:"
openssl x509 -in "$OUT_DIR/ca.crt" -noout -fingerprint -sha256
