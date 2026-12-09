#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 2 ]; then
    echo 'usage: farm/tls-servers/run.sh PQDOWN_BINARY OUTPUT_DIRECTORY' >&2
    exit 2
fi

binary=$(realpath "$1")
output=$(mkdir -p "$2" && realpath "$2")
source_dir=$(cd "$(dirname "$0")" && pwd)
scratch=$(mktemp -d)
node_pid= java_pid= bc_pid=
cleanup() {
    for pid in "$node_pid" "$java_pid" "$bc_pid"; do
        if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; fi
    done
    sudo -n docker rm -f pqdown-dotnet-extra pqdown-erlang-extra >/dev/null 2>&1 || true
    sudo -n chown -R "$(id -u):$(id -g)" "$scratch"
    rm -rf "$scratch"
}
trap cleanup EXIT

for port in 8490 8491 8492 8493 8494; do
    if ss -H -ltn "sport = :$port" | grep -q .; then
        echo "loopback port $port is occupied" >&2
        exit 2
    fi
done

openssl req -x509 -newkey rsa:2048 -noenc -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost -days 1 \
    -keyout "$scratch/key.pem" -out "$scratch/cert.pem" >/dev/null 2>&1
openssl pkcs12 -export -in "$scratch/cert.pem" -inkey "$scratch/key.pem" \
    -out "$scratch/server.p12" -passout pass:labpass >/dev/null 2>&1
chmod 644 "$scratch/key.pem"

bc_cp=$(find "$HOME/.m2/repository/org/bouncycastle" -type f -name '*-1.86.jar' | paste -sd:)
test -n "$bc_cp"
javac -cp "$bc_cp" -d "$scratch" "$source_dir/JavaTLSServer.java"
cp -r "$source_dir/dotnet" "$scratch/dotnet"
sudo -n docker run --rm --network none -v "$scratch:/work" -w /work/dotnet \
    mcr.microsoft.com/dotnet/sdk:10.0 dotnet build -c Release -o /work/dotnet-out \
    > "$output/dotnet-build.log" 2>&1

node "$source_dir/NodeTLSServer.js" 8490 "$scratch/cert.pem" "$scratch/key.pem" \
    > "$output/node-server.log" 2>&1 < /dev/null & node_pid=$!
java -cp "$scratch:$bc_cp" JavaTLSServer 8491 "$scratch/server.p12" labpass \
    > "$output/jsse-server.log" 2>&1 < /dev/null & java_pid=$!
java -cp "$scratch:$bc_cp" JavaTLSServer 8492 "$scratch/server.p12" labpass bc \
    > "$output/bouncycastle-server.log" 2>&1 < /dev/null & bc_pid=$!
sudo -n docker run -d --rm --name pqdown-dotnet-extra --network host \
    -v "$scratch:/work:ro" -w /work/dotnet-out mcr.microsoft.com/dotnet/sdk:10.0 \
    dotnet DotnetTLSServer.dll 8493 /work/cert.pem /work/key.pem >/dev/null
sudo -n docker run -d --rm --name pqdown-erlang-extra --network host \
    -v "$scratch:/work:ro" -v "$source_dir:/app:ro" -w /app erlang:28 \
    escript ErlangTLSServer.escript 8494 /work/cert.pem /work/key.pem >/dev/null

for port in 8490 8491 8492 8493 8494; do
    for attempt in $(seq 1 50); do
        if ss -H -ltn "sport = :$port" | grep -q .; then break; fi
        sleep 0.1
    done
    if ! ss -H -ltn "sport = :$port" | grep -q .; then
        echo "server on port $port did not start" >&2
        exit 2
    fi
done

for entry in node:8490 jsse:8491 bouncycastle:8492 dotnet:8493 erlang:8494; do
    name=${entry%:*}
    port=${entry#*:}
    "$binary" tls "localhost:$port" --server-name localhost \
        --ca-file "$scratch/cert.pem" --json > "$output/$name.json" || true
done
python3 "$source_dir/summarize.py" "$output" "$source_dir/expected.tsv"
