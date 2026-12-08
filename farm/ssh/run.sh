#!/usr/bin/env bash
set -euo pipefail
if [ "$#" -ne 2 ]; then
    echo 'usage: farm/ssh/run.sh BINARY OUTPUT_DIRECTORY' >&2
    exit 2
fi
binary=$1
output=$2
root=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$output"
while IFS=$'\t' read -r fixture port mode s1 s2 s3 s4 s5; do
    if [ "$fixture" = fixture ] || [ -z "$fixture" ]; then continue; fi
    args=(ssh "localhost:$port" --json)
    if [ "$mode" = strict ]; then args+=(--require-pq); fi
    "$binary" "${args[@]}" > "$output/$fixture.json" || status=$?
    unset status
done < "$root/expected.tsv"
python3 - "$root/expected.tsv" "$output" <<'PY'
import csv, json, pathlib, sys
expected, output = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
ok = True
print('fixture\tS1\tS2\tS3\tS4\tS5\tmatch')
for row in csv.DictReader(expected.open(), delimiter='\t'):
    doc = json.loads((output / (row['fixture'] + '.json')).read_text())
    got = {r['id']: r['status'] for r in doc['results']}
    match = all(got.get(k) == row[k] for k in ('S1', 'S2', 'S3', 'S4', 'S5'))
    ok &= match
    print(row['fixture'], *(got.get(k, 'missing') for k in ('S1', 'S2', 'S3', 'S4', 'S5')), 'yes' if match else 'NO', sep='\t')
sys.exit(0 if ok else 1)
PY
