#!/usr/bin/env bash
set -euo pipefail
if [ "$#" -ne 1 ]; then echo 'usage: farm/conformance/start-extra.sh CERT_DIRECTORY' >&2; exit 2; fi
cert_dir=$(mkdir -p "$1" && cd "$1" && pwd)
root=$(cd "$(dirname "$0")" && pwd)
for spec in 'go-p384 8485 go-p384.pem SecP384r1MLKEM1024' 'go-pure 8486 go-pure.pem MLKEM1024'; do
  read -r name port cert group <<< "$spec"
  docker rm -f "pqdown-$name" >/dev/null 2>&1 || true
  docker run -d --name "pqdown-$name" --network host -v "$cert_dir:/certs" \
    pqdown-go:1.27.4 --addr "localhost:$port" --cert-out "/certs/$cert" \
    --groups "$group" >/dev/null
done
docker build -q -f "$root/Dockerfile.aws-lc" -t pqdown-aws-lc:v5.16.0 "$root" >/dev/null
docker rm -f pqdown-aws-lc >/dev/null 2>&1 || true
docker run -d --name pqdown-aws-lc -p 127.0.0.1:8487:8487 \
  -v "$cert_dir:/certs:ro" pqdown-aws-lc:v5.16.0 \
  server -accept 8487 -cert /certs/cert.pem -key /certs/key.pem \
  -curves X25519MLKEM768:X25519 -min-version tls1.3 -max-version tls1.3 -loop >/dev/null
for cert in go-p384.pem go-pure.pem; do
  for attempt in 1 2 3 4 5; do [ -s "$cert_dir/$cert" ] && break; sleep 1; done
  test -s "$cert_dir/$cert"
done
