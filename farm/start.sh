#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 1 ]; then
    echo "usage: farm/start.sh CERT_DIRECTORY" >&2
    exit 2
fi
root=$(cd "$(dirname "$0")/.." && pwd)
cert_dir=$(mkdir -p "$1" && cd "$1" && pwd)
loopback=$(getent ahostsv4 localhost | awk 'NR == 1 { print $1 }')
test -n "$loopback"

docker run --rm --network host -v "$cert_dir:/certs" pqdown-openssl:3.6.5 \
    req -config /dev/null -x509 -newkey rsa:2048 -noenc -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost -days 1 \
    -keyout /certs/key.pem -out /certs/cert.pem >/dev/null 2>&1
cat "$cert_dir/cert.pem" "$cert_dir/key.pem" > "$cert_dir/combined.pem"
cp "$cert_dir/key.pem" "$cert_dir/envoy-key.pem"
chmod 644 "$cert_dir/envoy-key.pem"

start_go() {
    local name=$1 port=$2 certificate=$3; shift 3
    docker rm -f "pqdown-$name" >/dev/null 2>&1 || true
    docker run -d --name "pqdown-$name" --network host -v "$cert_dir:/certs" \
        pqdown-go:1.27.4 --addr "localhost:$port" \
        --cert-out "/certs/$certificate" "$@" >/dev/null
}
start_go go-pq 8450 go-container.pem --groups X25519MLKEM768,X25519
start_go go-alternate 8451 go-alternate.pem --groups X25519MLKEM768,X25519 --alternate
start_go go-only 8452 go-only.pem --groups X25519MLKEM768
start_go go-noresumption 8457 go-noresumption.pem --groups X25519MLKEM768,X25519 --resumption=false
start_go go-classic 8461 go-classic.pem --groups X25519
start_go go-tls12 8462 go-tls12.pem --groups X25519MLKEM768,X25519 --tls12

start_openssl() {
    local name=$1 port=$2; shift 2
    docker rm -f "pqdown-$name" >/dev/null 2>&1 || true
    docker run -d --name "pqdown-$name" --network host -v "$cert_dir:/certs:ro" \
        pqdown-openssl:3.6.5 s_server -accept "localhost:$port" \
        -cert /certs/cert.pem -key /certs/key.pem -quiet "$@" >/dev/null
}
start_openssl openssl-pq 8448 -tls1_3 -groups X25519MLKEM768:X25519 -num_tickets 2
start_openssl openssl-classic 8453 -tls1_3 -groups X25519 -num_tickets 0
start_openssl openssl-allowed 8459 -tls1_3 -groups X25519:X25519MLKEM768 -num_tickets 2
start_openssl openssl-tls12 8460 -groups X25519MLKEM768:X25519 -num_tickets 2
docker rm -f pqdown-openssl-config >/dev/null 2>&1 || true
docker run -d --name pqdown-openssl-config --network host -v "$cert_dir:/certs:ro" \
    -v "$root/farm/openssl-system.cnf:/opt/openssl/ssl/openssl.cnf:ro" \
    -e OPENSSL_CONF=/opt/openssl/ssl/openssl.cnf pqdown-openssl:3.6.5 \
    s_server -accept localhost:8477 -cert /certs/cert.pem -key /certs/key.pem -quiet >/dev/null

start_boringssl() {
    local name=$1 port=$2 curves=$3
    docker rm -f "pqdown-$name" >/dev/null 2>&1 || true
    docker run -d --name "pqdown-$name" -p "$loopback:$port:$port" \
        -v "$cert_dir:/certs:ro" pqdown-boringssl:1008a51 \
        server -accept "$port" -key /certs/key.pem -cert /certs/cert.pem \
        -curves "$curves" -min-version tls1.3 -max-version tls1.3 -loop >/dev/null
}
start_boringssl boringssl-pq 8449 X25519MLKEM768:X25519
start_boringssl boringssl-classic 8454 X25519

start_nginx() {
    local name=$1 config=$2
    docker rm -f "pqdown-$name" >/dev/null 2>&1 || true
    docker run -d --name "pqdown-$name" --network host \
        -v "$cert_dir:/certs:ro" -v "$root/farm/$config:/etc/nginx/nginx.conf:ro" \
        pqdown-nginx:1.30.8 nginx -g 'daemon off;' >/dev/null
}
start_nginx nginx-pq nginx.conf
start_nginx nginx-classic nginx-classic.conf
start_nginx nginx-tls12 nginx-tls12.conf
start_nginx nginx-only nginx-only.conf

for name in caddy haproxy apache envoy; do docker rm -f "pqdown-$name" >/dev/null 2>&1 || true; done
docker run -d --name pqdown-caddy --network host -v "$cert_dir:/certs:ro" \
    -v "$root/farm/Caddyfile.pqdown:/etc/caddy/Caddyfile:ro" \
    caddy@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0 \
    caddy run --config /etc/caddy/Caddyfile >/dev/null
docker run -d --name pqdown-haproxy --network host -v "$cert_dir:/certs:ro" \
    -v "$root/farm/haproxy.pqdown.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro" \
    haproxy@sha256:f7733fbd346144f5ed41f6cfbf0f739cbba0dd6a47321ce77e1b58c22fdc8893 \
    haproxy -f /usr/local/etc/haproxy/haproxy.cfg >/dev/null
docker run -d --name pqdown-apache --network host -v "$cert_dir:/certs:ro" \
    pqdown-apache:ubuntu26 >/dev/null
docker run -d --name pqdown-envoy --network host -v "$cert_dir:/certs:ro" \
    -v "$root/farm/envoy.pqdown.yaml:/etc/envoy/envoy.yaml:ro" \
    envoyproxy/envoy@sha256:d9b4a70739d92b3e28cd407f106b0e90d55df453d7d87773efd22b4429777fe8 \
    envoy -c /etc/envoy/envoy.yaml >/dev/null

for certificate in cert.pem go-container.pem go-alternate.pem go-only.pem go-noresumption.pem go-classic.pem go-tls12.pem; do
    for attempt in 1 2 3 4 5; do
        if [ -s "$cert_dir/$certificate" ]; then break; fi
        sleep 1
    done
    test -s "$cert_dir/$certificate"
done
echo "Fixtures started. Run farm/run.sh with this certificate directory."
