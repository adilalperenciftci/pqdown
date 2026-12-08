#!/usr/bin/env bash
set -euo pipefail
if [ "$#" -ne 3 ]; then echo 'usage: farm/conformance/run.sh BINARY CERT_DIRECTORY OUTPUT_DIRECTORY' >&2; exit 2; fi
binary=$1
cert_dir=$2
output=$3
root=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$output"
while IFS=$'\t' read -r name port cert group; do
  if [ "$name" = name ] || [ -z "$name" ]; then continue; fi
  "$binary" conformance tls "127.0.0.1:$port" --server-name localhost \
    --ca-file "$cert_dir/$cert" --tests C1,C2,C3,C4,C5,C6,C7 \
    --groups "$group" --json > "$output/$name.json" || true
  "$binary" tls "127.0.0.1:$port" --server-name localhost \
    --ca-file "$cert_dir/$cert" --tests B1 --json > "$output/$name-transcript.json" || true
done < "$root/fixtures.tsv"
python3 - "$root/fixtures.tsv" "$output" <<'PY'
import csv, json, pathlib, sys
rows = list(csv.DictReader(open(sys.argv[1]), delimiter='\t'))
out = pathlib.Path(sys.argv[2])
print('implementation\tC1\tC2\tC3\tC4\tC5\tC6\tC7\tC8')
for row in rows:
    doc = json.loads((out / (row['name'] + '.json')).read_text())
    grouped = {}
    for result in doc['results']:
        grouped.setdefault(result['id'], set()).add(result['status'])
    cells = [','.join(sorted(grouped.get('C'+str(i), {'not-supported'}))) for i in range(1, 8)]
    transcript = json.loads((out / (row['name'] + '-transcript.json')).read_text())
    cells.append(next(r['status'] for r in transcript['results'] if r['id'] == 'B1'))
    print(row['name'], *cells, sep='\t')
PY
