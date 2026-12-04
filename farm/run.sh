#!/usr/bin/env bash
set -u

if [ "$#" -ne 3 ]; then
    echo "usage: farm/run.sh BINARY CERT_DIRECTORY OUTPUT_DIRECTORY" >&2
    exit 2
fi

binary=$1
cert_dir=$2
output_dir=$3
mkdir -p "$output_dir"
: > "$output_dir/exits.tsv"

while IFS=$'\t' read -r fixture port certificate mode tests; do
    if [ "$fixture" = fixture ] || [ -z "$fixture" ]; then continue; fi
    args=(tls "localhost:$port" --server-name localhost --ca-file "$cert_dir/$certificate" --json)
    if [ "$mode" = strict ]; then args+=(--require-pq); fi
    if [ "$tests" != all ]; then args+=(--tests "$tests"); fi
    "$binary" "${args[@]}" > "$output_dir/$fixture.json"
    code=$?
    printf '%s\t%d\n' "$fixture" "$code" >> "$output_dir/exits.tsv"
done < "$(dirname "$0")/fixtures.tsv"

python3 "$(dirname "$0")/summarize.py" "$output_dir"
