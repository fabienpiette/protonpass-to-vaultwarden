#!/usr/bin/env bash
# Generate a self-signed CA + server cert for localhost into e2e/.certs/ (gitignored).
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p .certs && cd .certs
[ -f cert.pem ] && { echo "certs exist in e2e/.certs"; exit 0; }
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=pp2vw e2e CA" \
  -keyout ca.key -out ca.pem
openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" -keyout key.pem -out server.csr
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\n' > ext.cnf
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 365 \
  -extfile ext.cnf -out cert.pem
# readable by the container's user (throwaway key, bound to localhost only)
chmod 0644 key.pem cert.pem ca.pem
rm -f server.csr ext.cnf
