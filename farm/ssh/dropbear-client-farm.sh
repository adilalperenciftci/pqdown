#!/usr/bin/env bash
set -euo pipefail

if (( $# != 2 )); then
    echo "usage: farm/ssh/dropbear-client-farm.sh PQDOWN_BINARY OUTPUT_DIRECTORY" >&2
    exit 2
fi

binary=$(realpath "$1")
output=$(realpath -m "$2")
expected=$(dirname "$0")/client-expected.tsv
mkdir -p "$output"
tmp=$(mktemp -d -t pqdown-client.XXXXXX)
current_pid=
cleanup() {
    if [[ -n "$current_pid" ]]; then kill "$current_pid" 2>/dev/null || true; wait "$current_pid" 2>/dev/null || true; fi
    if [[ "$tmp" == /tmp/pqdown-client.* ]]; then rm -rf -- "$tmp"; fi
}
trap cleanup EXIT INT TERM

printf 'version\tcase\texpected NEWKEYS\tobserved NEWKEYS\tmatch\n' | tee "$output/summary.tsv"
version_last=
index=0
while IFS=$'\t' read -r version test_case expected_newkeys tag_sha; do
    if [[ "$version" == \#* || -z "$version" ]]; then continue; fi
    if [[ "$version" != "$version_last" ]]; then
        source="$tmp/source-$version"
        if [[ -n "${PQDOWN_DROPBEAR_SOURCE_ROOT:-}" ]]; then
            cached="$PQDOWN_DROPBEAR_SOURCE_ROOT/dropbear-$version"
            if [[ "$version" == 2026.94 && ! -d "$cached/.git" ]]; then cached="$PQDOWN_DROPBEAR_SOURCE_ROOT/dropbear-release"; fi
            test "$(git -C "$cached" rev-parse HEAD)" = "$tag_sha"
            mkdir -p "$source"
            git -C "$cached" archive HEAD | tar -x -C "$source"
        else
            git clone -q --depth 1 --branch "DROPBEAR_$version" https://github.com/mkj/dropbear "$source"
            test "$(git -C "$source" rev-parse HEAD)" = "$tag_sha"
        fi
        (
            cd "$source"
            ./configure > "$output/$version-configure.log" 2>&1
            make -j12 PROGRAMS=dbclient > "$output/$version-build.log" 2>&1
        )
        version_last=$version
    fi
    port=$((8800 + index))
    index=$((index + 1))
    trace="$output/$version-$test_case.jsonl"
    "$binary" respond ssh --listen "127.0.0.1:$port" --case "$test_case" > "$trace" 2> "$output/$version-$test_case-responder.log" &
    current_pid=$!
    sleep 0.15
    kill -0 "$current_pid"
    set +e
    timeout 8 "$source/dbclient" -y -y -T -p "$port" -l nobody 127.0.0.1 true </dev/null > "$output/$version-$test_case-client.log" 2>&1
    exit_code=$?
    set -e
    for _ in {1..25}; do
        if [[ -s "$trace" ]]; then break; fi
        sleep 0.1
    done
    kill "$current_pid" 2>/dev/null || true
    wait "$current_pid" 2>/dev/null || true
    current_pid=
    python3 - "$trace" "$version" "$test_case" "$expected_newkeys" "$exit_code" <<'PY' | tee -a "$output/summary.tsv"
import json, sys
path, version, case, expected, exit_code = sys.argv[1:]
with open(path, encoding='utf-8') as f:
    row = json.loads(f.readline())
observed = str(row['client_newkeys']).lower()
match = observed == expected and int(exit_code) != 124 and bool(row['client_hex']) and bool(row['server_hex'])
print('\t'.join((version, case, expected, observed, 'yes' if match else 'no')))
if not match:
    sys.exit(1)
PY
done < "$expected"
