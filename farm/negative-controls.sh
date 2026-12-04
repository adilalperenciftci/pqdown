#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 1 ]; then
    echo "usage: farm/negative-controls.sh CERT_DIRECTORY" >&2
    exit 2
fi
root=$(cd "$(dirname "$0")/.." && pwd)
cert_dir=$(cd "$1" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/src"
cp -a "$root/." "$tmp/src/"
export CONTROL_SRC="$tmp/src"
python3 - <<'PY'
import os
from pathlib import Path

root = Path(os.environ['CONTROL_SRC'])
for file, old in [
    ('internal/catalog/catalog_b1.go', 'if result.Verified {'),
    ('internal/catalog/catalog_b2.go', 'if out.Verified {'),
    ('internal/catalog/catalog_b5.go', 'if modernErr == nil && modern.Verified && !legacy.DowngradeSentinel {'),
]:
    path = root / file
    text = path.read_text()
    if text.count(old) != 1:
        raise SystemExit(f'unexpected control site in {file}')
    replacement = 'if true {'
    if file.endswith('catalog_b5.go'):
        replacement = 'if modernErr == nil && modern.Verified {'
    path.write_text(text.replace(old, replacement, 1))
PY
cd "$tmp/src"
CGO_ENABLED=0 "${GO_BIN:-go}" build -o "$tmp/pqdown-control" ./cmd/pqdown
printf 'test\tstatus\texit\n'
for id in B1 B2 B5; do
    port=8450
    certificate=go-container.pem
    if [ "$id" = B5 ]; then
        port=8462
        certificate=go-tls12.pem
    fi
    set +e
    "$tmp/pqdown-control" tls "localhost:$port" --server-name localhost \
        --ca-file "$cert_dir/$certificate" --tests "$id" --json > "$tmp/$id.json"
    code=$?
    set -e
    status=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["results"][0]["status"])' "$tmp/$id.json")
    printf '%s\t%s\t%d\n' "$id" "$status" "$code"
    test "$status" = fail && test "$code" -eq 1
done
