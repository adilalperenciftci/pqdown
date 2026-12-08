#!/usr/bin/env bash
set -euo pipefail

for name in go-pq go-alternate go-only go-noresumption go-classic go-tls12 \
    openssl-pq openssl-classic openssl-allowed openssl-tls12 openssl-config \
    boringssl-pq boringssl-classic nginx-pq nginx-classic nginx-tls12 nginx-only \
    caddy haproxy apache envoy; do
    docker rm -f "pqdown-$name" >/dev/null 2>&1 || true
done
