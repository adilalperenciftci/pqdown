#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
go_bin=${GO_BIN:-go}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

cd "$root"
CGO_ENABLED=0 "$go_bin" build -o "$tmp/go-server" ./farm/go-server
docker build -f farm/Dockerfile.goserver -t pqdown-go:1.27.4 "$tmp"
docker build -f farm/Dockerfile.openssl -t pqdown-openssl:3.6.5 farm
docker build -f farm/Dockerfile.boringssl -t pqdown-boringssl:1008a51 farm
docker build -f farm/Dockerfile.nginx -t pqdown-nginx:1.30.8 farm
docker build -f farm/Dockerfile.apache -t pqdown-apache:ubuntu26 farm
