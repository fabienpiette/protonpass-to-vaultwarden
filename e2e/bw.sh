#!/usr/bin/env bash
# Extract the exact bw binary shipped in the image into e2e/.bin/ (gitignored),
# so the e2e test exercises the same bw-oss build as production.
set -euo pipefail
cd "$(dirname "$0")/.."
docker build -t pp2vw:dev .
mkdir -p e2e/.bin
cid=$(docker create pp2vw:dev)
trap 'docker rm -f "$cid" >/dev/null' EXIT
docker cp "$cid:/usr/local/bin/bw" e2e/.bin/bw
chmod 0755 e2e/.bin/bw
e2e/.bin/bw --version
