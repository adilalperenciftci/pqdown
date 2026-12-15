#!/bin/sh
set -eu

cd "$(dirname "$0")/../.."
group=${PQDOWN_LIVE_GROUP:-all}
if [ "$group" = all ]; then
  for group in gnutls rustls boringssl wolfssl system; do
    PQDOWN_LIVE_GROUP=$group sh farm/live-clients/refresh.sh
  done
  python3 -B farm/live-clients/merge.py results/live-clients > results/live-clients/summary.tsv
  exit
fi

case "$group" in
  gnutls|rustls|boringssl|wolfssl) clients=$group; image="pqdown-live-client-$group";;
  system) clients='nodejs python curl-openssl openssl go java'; image=pqdown-live-client-system;;
  *) echo "unknown TLS client group: $group" >&2; exit 2;;
esac

root=$(pwd)
temp=$(mktemp -d /tmp/pqdown-live-clients.XXXXXXXX)
cleanup() {
  case "$temp" in
    /tmp/pqdown-live-clients.*)
      docker run --rm -v "$temp:/out" golang:1.27-alpine chown -R "$(id -u):$(id -g)" /out >/dev/null 2>&1 || true
      rm -rf -- "$temp"
      ;;
  esac
}
trap cleanup EXIT

if [ "$group" = rustls ] || [ "$group" = wolfssl ]; then
  tag=$(python3 - "$group" <<'PY'
import json
import os
import re
import sys
import urllib.request

name = sys.argv[1]
repo, pattern = {"rustls": ("rustls/rustls", r"v/\d+\.\d+\.\d+"),
                 "wolfssl": ("wolfSSL/wolfssl", r"v\d+\.\d+\.\d+-stable")}[name]
headers = {"User-Agent": "pqdown-live-matrix"}
if os.environ.get("GH_TOKEN"):
    headers["Authorization"] = "Bearer " + os.environ["GH_TOKEN"]
request = urllib.request.Request(f"https://api.github.com/repos/{repo}/releases/latest", headers=headers)
with urllib.request.urlopen(request, timeout=15) as response:
    tag = json.load(response)["tag_name"]
if not re.fullmatch(pattern, tag):
    raise SystemExit(f"unexpected {name} release tag: {tag}")
print(tag)
PY
  )
fi

refresh_date=$(date -u +%Y-%m-%d)
case "$group" in
  gnutls|boringssl|system) docker build --pull --progress=plain -t "$image" --build-arg "REFRESH_DATE=$refresh_date" -f "farm/live-clients/Dockerfile.$group" farm/live-clients;;
  rustls|wolfssl) docker build --pull --progress=plain -t "$image" --build-arg "$(printf '%s' "$group" | tr '[:lower:]' '[:upper:]')_TAG=$tag" -f "farm/live-clients/Dockerfile.$group" farm/live-clients;;
esac

docker pull golang:1.27-alpine >/dev/null
docker run --rm --name "pqdown-live-$group-build" -v "$root:/src:ro" -v "$temp:/out" -w /src \
  golang:1.27-alpine sh -c 'CGO_ENABLED=0 go build -o /out/pqdown ./cmd/pqdown'
if [ "$group" = system ]; then
  docker run --rm --name pqdown-live-go-client-build -v "$root:/src:ro" -v "$temp:/out" -w /src \
    golang:1.27-alpine sh -c 'CGO_ENABLED=0 go build -o /out/go-tls-client ./farm/tls-clients/fixtures/GoTLSClient.go && go version > /out/go-version'
  docker run --rm --name pqdown-live-java-build -v "$root:/src:ro" -v "$temp:/out" -w /src \
    "$image" sh -c 'javac -d /out /src/farm/tls-clients/fixtures/TLSClient.java && java -version 2>&1 | head -1 > /out/java-version'
  docker run --rm "$image" node --version > "$temp/nodejs-version"
  docker run --rm "$image" python3 --version > "$temp/python-version"
  docker run --rm "$image" sh -c 'curl --version | head -1' > "$temp/curl-openssl-version"
  docker run --rm "$image" openssl version > "$temp/openssl-version"
elif [ "$group" = gnutls ]; then
  docker run --rm "$image" gnutls-cli --version | head -1 > "$temp/gnutls-version"
else
  docker run --rm "$image" cat /version > "$temp/$group-version"
fi

cases=baseline,R1-short,R1-long,R3-zero,R3-low-order,R5-unoffered,R6-other-length,R9-tls13-sentinel
for client in $clients; do
  case "$client" in
    gnutls) set -- gnutls-cli --x509cafile '{ca}' -p '{port}' localhost;;
    rustls) set -- tlsclient-mio localhost --port '{port}' --cafile '{ca}' --http;;
    boringssl) set -- bssl client -connect '127.0.0.1:{port}' -server-name localhost -root-certs '{ca}' -curves '{group}';;
    wolfssl) set -- wolfssl-client -h 127.0.0.1 -p '{port}' -A '{ca}' -v 4 -x -S localhost --pqc '{group}';;
    nodejs) set -- node /src/farm/tls-clients/fixtures/node-tls-client.js '{port}' '{ca}';;
    python) set -- python3 /src/farm/tls-clients/fixtures/python-tls-client.py '{port}' '{ca}';;
    curl-openssl) set -- curl --cacert '{ca}' --curves '{group}' -sS 'https://localhost:{port}/';;
    openssl) set -- openssl s_client -connect '127.0.0.1:{port}' -servername localhost -CAfile '{ca}' -groups '{group}';;
    go) set -- /out/go-tls-client '{port}' '{ca}' '{group}';;
    java) set -- java -cp /out TLSClient '{port}' '{ca}';;
  esac
  docker run --rm --name "pqdown-live-client-$client-run" --network host \
    -v "$root:/src:ro" -v "$temp:/out" -w /src \
    -e PQDOWN_BINARY=/out/pqdown -e PQDOWN_TLS_RESULTS=/out/traces -e "TLS_CASES=$cases" \
    -e "PQDOWN_CLIENT_CWD=$(if [ "$client" = wolfssl ]; then echo /wolfssl; else echo /src; fi)" \
    "$image" python3 -B /src/farm/tls-clients/smoke.py "$client" "$@"
  if [ ! -s "$temp/traces/$client/baseline.jsonl" ]; then
    cat "$temp/traces/$client/baseline-client.log" >&2
  fi
done
mkdir -p results/live-clients
PQDOWN_LIVE_CLIENTS=$(printf '%s' "$clients" | tr ' ' ',') \
  python3 -B farm/live-clients/collect.py "$temp" > "results/live-clients/$group.tsv"
