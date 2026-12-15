#!/bin/sh
set -eu

cd "$(dirname "$0")/../.."
root=$(pwd)
temp=$(mktemp -d /tmp/pqdown-live-clients.XXXXXXXX)
cleanup() {
  case "$temp" in /tmp/pqdown-live-clients.*) rm -rf -- "$temp";; esac
}
trap cleanup EXIT

python3 - "$temp" <<'PY'
import json
import os
import pathlib
import re
import sys
import urllib.request

headers = {"User-Agent": "pqdown-live-matrix"}
if os.environ.get("GH_TOKEN"):
    headers["Authorization"] = "Bearer " + os.environ["GH_TOKEN"]
for name, repo, pattern in (("rustls", "rustls/rustls", r"v/0\.23\.\d+"),
                            ("wolfssl", "wolfSSL/wolfssl", r"v\d+\.\d+\.\d+-stable")):
    request = urllib.request.Request(f"https://api.github.com/repos/{repo}/releases/latest", headers=headers)
    with urllib.request.urlopen(request, timeout=15) as response:
        tag = json.load(response)["tag_name"]
    if not re.fullmatch(pattern, tag):
        raise SystemExit(f"unexpected {name} release tag: {tag}")
    (pathlib.Path(sys.argv[1]) / f"{name}-tag").write_text(tag)
PY

rustls_tag=$(cat "$temp/rustls-tag")
wolfssl_tag=$(cat "$temp/wolfssl-tag")
refresh_date=$(date -u +%Y-%m-%d)
docker build --pull -q -t pqdown-live-client-gnutls --build-arg "REFRESH_DATE=$refresh_date" -f farm/live-clients/Dockerfile.gnutls farm/live-clients > "$temp/gnutls-build.log" 2>&1 & gnutls_pid=$!
docker build --pull -q -t pqdown-live-client-boringssl --build-arg "REFRESH_DATE=$refresh_date" -f farm/live-clients/Dockerfile.boringssl farm/live-clients > "$temp/boringssl-build.log" 2>&1 & boringssl_pid=$!
docker build --pull -q -t pqdown-live-client-wolfssl --build-arg "WOLFSSL_TAG=$wolfssl_tag" -f farm/live-clients/Dockerfile.wolfssl farm/live-clients > "$temp/wolfssl-build.log" 2>&1 & wolfssl_pid=$!
docker build --pull -q -t pqdown-live-client-rustls --build-arg "RUSTLS_TAG=$rustls_tag" -f farm/live-clients/Dockerfile.rustls farm/live-clients > "$temp/rustls-build.log" 2>&1 & rustls_pid=$!
docker build --pull -q -t pqdown-live-client-system --build-arg "REFRESH_DATE=$refresh_date" -f farm/live-clients/Dockerfile.system farm/live-clients > "$temp/system-build.log" 2>&1 & system_pid=$!
failed=0
for entry in "gnutls:$gnutls_pid" "boringssl:$boringssl_pid" "wolfssl:$wolfssl_pid" "rustls:$rustls_pid" "system:$system_pid"; do
  name=${entry%%:*}
  pid=${entry#*:}
  if ! wait "$pid"; then cat "$temp/$name-build.log" >&2; failed=1; fi
done
[ "$failed" = 0 ] || exit 1

docker pull golang:1.27-alpine >/dev/null
docker run --rm --name pqdown-live-clients-build -v "$root:/src:ro" -v "$temp:/out" -w /src \
  golang:1.27-alpine sh -c 'CGO_ENABLED=0 go build -o /out/pqdown ./cmd/pqdown && CGO_ENABLED=0 go build -o /out/go-tls-client ./farm/tls-clients/fixtures/GoTLSClient.go && go version > /out/go-version'
docker run --rm --name pqdown-live-java-build -v "$root:/src:ro" -v "$temp:/out" -w /src \
  pqdown-live-client-system sh -c 'javac -d /out /src/farm/tls-clients/fixtures/TLSClient.java && java -version 2>&1 | head -1 > /out/java-version'

docker run --rm pqdown-live-client-gnutls gnutls-cli --version | head -1 > "$temp/gnutls-version"
for client in boringssl wolfssl rustls; do
  docker run --rm "pqdown-live-client-$client" cat /version > "$temp/$client-version"
done
docker run --rm pqdown-live-client-system node --version > "$temp/nodejs-version"
docker run --rm pqdown-live-client-system python3 --version > "$temp/python-version"
docker run --rm pqdown-live-client-system sh -c 'curl --version | head -1' > "$temp/curl-openssl-version"
docker run --rm pqdown-live-client-system openssl version > "$temp/openssl-version"

cases=baseline,R1-short,R1-long,R3-zero,R3-low-order,R5-unoffered,R6-other-length,R9-tls13-sentinel
for client in gnutls rustls boringssl wolfssl nodejs python curl-openssl openssl go java; do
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
  image="pqdown-live-client-$client"
  case "$client" in nodejs|python|curl-openssl|openssl|go|java) image=pqdown-live-client-system;; esac
  docker run --rm --name "pqdown-live-client-$client-run" --network host \
    -v "$root:/src:ro" -v "$temp:/out" -w /src \
    -e PQDOWN_BINARY=/out/pqdown -e PQDOWN_TLS_RESULTS=/out/traces -e "TLS_CASES=$cases" \
    -e "PQDOWN_CLIENT_CWD=$(if [ "$client" = wolfssl ]; then echo /wolfssl; else echo /src; fi)" \
    "$image" python3 -B /src/farm/tls-clients/smoke.py "$client" "$@" > "$temp/$client-run.log"
done
python3 -B farm/live-clients/collect.py "$temp" > "$temp/summary.tsv"
mkdir -p results/live-clients
mv "$temp/summary.tsv" results/live-clients/summary.tsv
