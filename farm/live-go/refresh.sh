#!/bin/sh
set -eu

cd "$(dirname "$0")/../.."
root=$(pwd)
temp=$(mktemp -d /tmp/pqdown-matrix.XXXXXXXX)
cleanup() {
  docker rm -f pqdown-matrix-go >/dev/null 2>&1 || true
  case "$temp" in /tmp/pqdown-matrix.*) rm -rf -- "$temp";; esac
}
trap cleanup EXIT

docker pull golang:1.27-alpine >/dev/null
docker run --rm --name pqdown-matrix-build -v "$root:/src:ro" -v "$temp:/out" -w /src golang:1.27-alpine \
  sh -c 'go build -o /out/go-server ./farm/go-server && go build -o /out/pqdown ./cmd/pqdown && go version > /out/go-version'
docker build -q -t pqdown-matrix-go -f farm/Dockerfile.goserver "$temp" >/dev/null
docker run -d --name pqdown-matrix-go -p 127.0.0.1:18443:8443 -v "$temp:/out" \
  pqdown-matrix-go -addr 0.0.0.0:8443 -cert-out /out/root.pem >/dev/null
for attempt in $(seq 1 30); do
  if docker logs pqdown-matrix-go 2>&1 | grep -q '^READY '; then break; fi
  sleep 1
done
docker logs pqdown-matrix-go 2>&1 | grep -q '^READY '
"$temp/pqdown" tls localhost:18443 --tests A1 --ca-file "$temp/root.pem" --json > "$temp/result.json" || true
python3 farm/live/result.py go "$temp" > "$temp/summary.tsv"
mkdir -p results/live-go
mv "$temp/summary.tsv" results/live-go/summary.tsv
