#!/usr/bin/env bash
set -euo pipefail
if [ "$#" -ne 2 ]; then
    echo 'usage: farm/audit-run.sh BINARY OUTPUT_DIRECTORY' >&2
    exit 2
fi
binary=$1
output=$2
root=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$output"
: > "$output/summary.tsv"
printf 'protocol\tfixture\tpolicy\tgrade\terror\n' >> "$output/summary.tsv"
for policy in baseline nsa-2026-12 cnsa-2.0; do
    while IFS=$'\t' read -r fixture port certificate mode tests; do
        if [ "$fixture" = fixture ] || [ -z "$fixture" ]; then continue; fi
        file="$output/tls-$fixture-$policy.json"
        "$binary" audit "localhost:$port" --proto tls --server-name localhost --insecure --policy "$policy" --json > "$file" || true
        python3 - "$file" "$fixture" "$policy" >> "$output/summary.tsv" <<'PY'
import json,sys
p=json.load(open(sys.argv[1])); print('tls',sys.argv[2],sys.argv[3],p['grade'],p.get('error',''),sep='\t')
PY
    done < "$root/farm/fixtures.tsv"
    while IFS=$'\t' read -r fixture port mode s1 s2 s3 s4; do
        if [ "$fixture" = fixture ] || [ -z "$fixture" ]; then continue; fi
        file="$output/ssh-$fixture-$policy.json"
        "$binary" audit "localhost:$port" --proto ssh --policy "$policy" --json > "$file" || true
        python3 - "$file" "$fixture" "$policy" >> "$output/summary.tsv" <<'PY'
import json,sys
p=json.load(open(sys.argv[1])); print('ssh',sys.argv[2],sys.argv[3],p['grade'],p.get('error',''),sep='\t')
PY
    done < "$root/farm/ssh/expected.tsv"
done
cat "$output/summary.tsv"
