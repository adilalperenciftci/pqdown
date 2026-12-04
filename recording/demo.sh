#!/usr/bin/env bash
set -euo pipefail

if [ -z "${CERT_DIR:-}" ]; then
    echo "Set CERT_DIR to the directory containing the generated fixture roots." >&2
    exit 2
fi
summarize() {
    local port=$1 certificate=$2
    local output code
    output=$(mktemp)
    set +e
    pqdown tls "localhost:$port" --server-name localhost \
        --ca-file "$CERT_DIR/$certificate" --tests B6 --require-pq --json > "$output"
    code=$?
    set -e
    python3 -c 'import json,sys; r=json.load(open(sys.argv[1])); print("B6:", r["results"][0]["status"], "grade:", r["grade"])' "$output"
    rm -f "$output"
    printf 'exit: %d\n' "$code"
}
printf '$ pqdown tls localhost:8461 --tests B6 --require-pq\n'
summarize 8461 go-classic.pem
sleep 1
printf '\n$ pqdown tls localhost:8452 --tests B6 --require-pq\n'
summarize 8452 go-only.pem
