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
]:
    path = root / file
    text = path.read_text()
    if text.count(old) != 1:
        raise SystemExit(f'unexpected control site in {file}')
    path.write_text(text.replace(old, 'if true {', 1))
PY
cd "$tmp/src"
CGO_ENABLED=0 "${GO_BIN:-go}" build -o "$tmp/pqdown-control" ./cmd/pqdown
printf 'test\tstatus\texit\n'
for id in B1 B2; do
    set +e
    "$tmp/pqdown-control" tls localhost:8450 --server-name localhost \
        --ca-file "$cert_dir/go-container.pem" --tests "$id" --json > "$tmp/$id.json"
    code=$?
    set -e
    status=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["results"][0]["status"])' "$tmp/$id.json")
    printf '%s\t%s\t%d\n' "$id" "$status" "$code"
    test "$status" = fail && test "$code" -eq 1
done
