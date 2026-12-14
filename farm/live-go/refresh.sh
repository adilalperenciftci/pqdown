#!/bin/sh
set -eu

cd "$(dirname "$0")/../.."
root=$(pwd)
temp=$(mktemp -d /tmp/pqdown-matrix.XXXXXXXX)
started=0
cleanup() {
  if [ "$started" = 1 ]; then docker rm -f pqdown-matrix-go >/dev/null 2>&1 || true; fi
  case "$temp" in /tmp/pqdown-matrix.*) rm -rf -- "$temp";; esac
}
trap cleanup EXIT

docker pull golang:1.27-alpine >/dev/null
docker run --rm --name pqdown-matrix-build -v "$root:/src:ro" -v "$temp:/out" -w /src golang:1.27-alpine \
  sh -c 'go build -o /out/go-server ./farm/go-server && go build -o /out/pqdown ./cmd/pqdown && go version > /out/go-version'
docker build -q -t pqdown-matrix-go -f farm/Dockerfile.goserver "$temp" >/dev/null
docker run -d --name pqdown-matrix-go -p 127.0.0.1:18443:8443 -v "$temp:/out" \
  pqdown-matrix-go -addr 0.0.0.0:8443 -cert-out /out/root.pem >/dev/null
started=1
for attempt in $(seq 1 30); do
  if docker logs pqdown-matrix-go 2>&1 | grep -q '^READY '; then break; fi
  sleep 1
done
docker logs pqdown-matrix-go 2>&1 | grep -q '^READY '
"$temp/pqdown" tls localhost:18443 --tests A1 --ca-file "$temp/root.pem" --json > "$temp/result.json"
mkdir -p results/live-go
python3 - "$temp" <<'PY' > results/live-go/summary.tsv
import datetime
import json
import pathlib
import re
import sys

temp = pathlib.Path(sys.argv[1])
version = re.search(r"go(1\.27\.\d+)", (temp / "go-version").read_text())[1]
result = json.loads((temp / "result.json").read_text())
case = next(item for item in result["results"] if item["id"] == "A1")
if case["status"] != "pass":
    raise SystemExit(f"A1 returned {case['status']}")
print("fixture\tversion\tcase\tstatus\ttested_at\treproduce")
print(f"Go crypto/tls\t{version}\tA1\t{case['status']}\t{datetime.datetime.now(datetime.timezone.utc).date()}\tsh farm/live-go/refresh.sh")
PY
