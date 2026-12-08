#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
state="$root/.audit-certs"
mkdir -p "$state"
cd "$root"
CGO_ENABLED=0 go build -o farm/auditcert/auditcert ./farm/auditcert
sudo -n docker build -q -t pqdown-auditcert:go127 farm/auditcert >/dev/null
while IFS=$'\t' read -r name port leaf intermediate group; do
    if [ "$name" = fixture ] || [ -z "$name" ]; then continue; fi
    sudo -n docker rm -f "pqdown-audit-$name" >/dev/null 2>&1 || true
    sudo -n docker run -d --name "pqdown-audit-$name" -p "127.0.0.1:$port:$port" -v "$state:/certs" pqdown-auditcert:go127 \
        --port "$port" --leaf "$leaf" --intermediate "$intermediate" --group "$group" --root-out "/certs/$name-root.pem" >/dev/null
done < farm/auditcert/fixtures.tsv
