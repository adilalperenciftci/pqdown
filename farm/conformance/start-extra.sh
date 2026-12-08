#!/usr/bin/env bash
set -euo pipefail
if [ "$#" -ne 1 ]; then echo 'usage: farm/conformance/start-extra.sh CERT_DIRECTORY' >&2; exit 2; fi
cert_dir=$(mkdir -p "$1" && cd "$1" && pwd)
for spec in 'go-p384 8485 go-p384.pem SecP384r1MLKEM1024' 'go-pure 8486 go-pure.pem MLKEM1024'; do
  read -r name port cert group <<< "$spec"
  docker rm -f "pqdown-$name" >/dev/null 2>&1 || true
  docker run -d --name "pqdown-$name" --network host -v "$cert_dir:/certs" \
    pqdown-go:1.27.4 --addr "localhost:$port" --cert-out "/certs/$cert" \
    --groups "$group" >/dev/null
done
for cert in go-p384.pem go-pure.pem; do
  for attempt in 1 2 3 4 5; do [ -s "$cert_dir/$cert" ] && break; sleep 1; done
  test -s "$cert_dir/$cert"
done
