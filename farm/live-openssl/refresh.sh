#!/bin/sh
set -eu

cd "$(dirname "$0")/../.."
root=$(pwd)
temp=$(mktemp -d /tmp/pqdown-openssl.XXXXXXXX)
cleanup() {
  docker rm -f pqdown-matrix-openssl >/dev/null 2>&1 || true
  case "$temp" in /tmp/pqdown-openssl.*) rm -rf -- "$temp";; esac
}
trap cleanup EXIT

docker build --pull -q -t pqdown-matrix-openssl -f farm/live-openssl/Dockerfile . >/dev/null
docker pull golang:1.27-alpine >/dev/null
docker run --rm --name pqdown-matrix-openssl-cert -v "$temp:/out" pqdown-matrix-openssl \
  sh -c 'openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost -keyout /out/key.pem -out /out/cert.pem >/dev/null 2>&1 && openssl version > /out/version'
docker run --rm --name pqdown-matrix-openssl-build -v "$root:/src:ro" -v "$temp:/out" -w /src \
  golang:1.27-alpine go build -o /out/pqdown ./cmd/pqdown
docker run -d --name pqdown-matrix-openssl -p 127.0.0.1:18444:8443 -v "$temp:/out:ro" \
  pqdown-matrix-openssl openssl s_server -accept 8443 -cert /out/cert.pem -key /out/key.pem \
  -tls1_3 -groups X25519MLKEM768 -quiet >/dev/null
for attempt in $(seq 1 30); do
  if "$temp/pqdown" tls localhost:18444 --tests A1 --ca-file "$temp/cert.pem" --json > "$temp/result.json" 2> "$temp/error"; then break; fi
  sleep 1
done
python3 - "$temp" <<'PY' > "$temp/summary.tsv"
import datetime
import json
import pathlib
import re
import sys

temp = pathlib.Path(sys.argv[1])
version = re.search(r"OpenSSL (\d+\.\d+\.\d+)", (temp / "version").read_text())[1]
result = json.loads((temp / "result.json").read_text())
case = next(item for item in result["results"] if item["id"] == "A1")
if case["status"] != "pass":
    raise SystemExit(f"A1 returned {case['status']}: {(temp / 'error').read_text()}")
print("fixture\tversion\tcase\tstatus\ttested_at\treproduce")
print(f"OpenSSL\t{version}\tA1\t{case['status']}\t{datetime.datetime.now(datetime.timezone.utc).date()}\tsh farm/live-openssl/refresh.sh")
PY
mkdir -p results/live-openssl
mv "$temp/summary.tsv" results/live-openssl/summary.tsv
