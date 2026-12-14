#!/usr/bin/env bash
# Generate a lab-only self-signed cert for portal HTTPS (:8443).
# Writes under ~/.cache/wpmmcc-lab-tls (or LAB_TLS_DIR) and links into ./tls/.
# Do not commit private keys or host IPs.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
TLS_DIR="${LAB_TLS_DIR:-${HOME}/.cache/wpmmcc-lab-tls}"
mkdir -p "$TLS_DIR" "$ROOT/tls"
chmod 700 "$TLS_DIR"
if [[ ! -f "$TLS_DIR/cert.pem" || ! -f "$TLS_DIR/key.pem" ]]; then
  openssl req -x509 -newkey rsa:2048 -sha256 -nodes \
    -keyout "$TLS_DIR/key.pem" -out "$TLS_DIR/cert.pem" -days 825 \
    -subj "/CN=wpmmcc-lab-portal" \
    -addext "subjectAltName=DNS:localhost,DNS:wpmmcc-lab-c,IP:127.0.0.1"
  chmod 600 "$TLS_DIR/key.pem"
  chmod 644 "$TLS_DIR/cert.pem"
fi
# Copy (not symlink): Docker bind-mounts do not resolve host symlinks into the container.
cp -f "$TLS_DIR/cert.pem" "$ROOT/tls/cert.pem"
cp -f "$TLS_DIR/key.pem" "$ROOT/tls/key.pem"
chmod 644 "$ROOT/tls/cert.pem"
chmod 600 "$ROOT/tls/key.pem"
echo "lab tls ready: $TLS_DIR (copied into $ROOT/tls; do not commit PEMs)"
