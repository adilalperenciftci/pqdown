#!/bin/sh
set -eu

cd "$(dirname "$0")/../.."
root=$(pwd)
temp=$(mktemp -d /tmp/pqdown-live-ssh.XXXXXXXX)
cleanup() {
  docker rm -f pqdown-live-openssh pqdown-live-dropbear >/dev/null 2>&1 || true
  case "$temp" in /tmp/pqdown-live-ssh.*) rm -rf -- "$temp";; esac
}
trap cleanup EXIT

tag=$(python3 - <<'PY'
import json
import os
import re
import urllib.request

headers = {"User-Agent": "pqdown-live-matrix"}
if os.environ.get("GH_TOKEN"):
    headers["Authorization"] = "Bearer " + os.environ["GH_TOKEN"]
request = urllib.request.Request("https://api.github.com/repos/mkj/dropbear/releases/latest", headers=headers)
with urllib.request.urlopen(request, timeout=15) as response:
    tag = json.load(response)["tag_name"]
if re.fullmatch(r"DROPBEAR_\d{4}\.\d+", tag) is None:
    raise SystemExit("unexpected Dropbear release tag")
print(tag)
PY
)
docker build --pull -q -t pqdown-live-openssh -f farm/ssh/Dockerfile.openssh-current farm/ssh >/dev/null
docker build --pull -q -t pqdown-live-dropbear --build-arg "DROPBEAR_TAG=$tag" -f farm/live-ssh/Dockerfile.dropbear farm/live-ssh >/dev/null
docker pull golang:1.27-alpine >/dev/null
docker run --rm --name pqdown-live-ssh-build -v "$root:/src:ro" -v "$temp:/out" -w /src \
  golang:1.27-alpine go build -o /out/pqdown ./cmd/pqdown
docker run --rm --name pqdown-live-openssh-version --entrypoint /usr/sbin/sshd pqdown-live-openssh -V > "$temp/openssh-version" 2>&1
docker run --rm --name pqdown-live-dropbear-version --entrypoint /usr/local/sbin/dropbear pqdown-live-dropbear -V > "$temp/dropbear-version" 2>&1
docker run -d --name pqdown-live-openssh -p 127.0.0.1:2222:2222 pqdown-live-openssh >/dev/null
docker run -d --name pqdown-live-dropbear -p 127.0.0.1:2227:2222 pqdown-live-dropbear >/dev/null

for app in openssh dropbear; do
  case "$app" in openssh) port=2222;; dropbear) port=2227;; esac
  ready=0
  for attempt in $(seq 1 30); do
    if python3 -c 'import socket,sys; socket.create_connection(("127.0.0.1", int(sys.argv[1])), 1).close()' "$port" 2>/dev/null; then ready=1; break; fi
    sleep 1
  done
  if [ "$ready" != 1 ]; then docker logs "pqdown-live-$app" >&2; exit 1; fi
  "$temp/pqdown" ssh "127.0.0.1:$port" --tests S1,S2,S3,S4,S5 --timeout 3s --interval 0 --json > "$temp/$app-s.json" || true
  "$temp/pqdown" conformance ssh "127.0.0.1:$port" --tests C1,C2,C3 --timeout 3s --interval 0 --json > "$temp/$app-c123.json" || true
  "$temp/pqdown" conformance ssh "127.0.0.1:$port" --tests C4 --group mlkem1024nistp384-sha384 --timeout 3s --interval 0 --json > "$temp/$app-c4.json" || true
done
python3 farm/live-ssh/collect.py "$temp" > "$temp/summary.tsv"
mkdir -p results/live-ssh
mv "$temp/summary.tsv" results/live-ssh/summary.tsv
