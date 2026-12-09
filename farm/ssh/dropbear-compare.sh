#!/usr/bin/env bash
set -euo pipefail

if (( $# != 2 )); then
    echo "usage: farm/ssh/dropbear-compare.sh PQDOWN_BINARY OUTPUT_DIRECTORY" >&2
    exit 2
fi

binary=$(realpath "$1")
output=$(realpath -m "$2")
mkdir -p "$output"
tmp=$(mktemp -d -t pqdown-dropbear.XXXXXX)
pids=()
cleanup() {
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    wait 2>/dev/null || true
    if [[ "$tmp" == /tmp/pqdown-dropbear.* ]]; then rm -rf -- "$tmp"; fi
}
trap cleanup EXIT

declare -A commits=(
    [2025.89]=179de98f7b9584a309ffc48e39c61da940760740
    [2026.94]=28216cd9af822732a1549b78621c2ea9a76a0fe5
    [2026.95]=c83774d6d8271172def0d430af521b4605133e0d
)

expected_file=$(dirname "$0")/dropbear-expected.tsv
test -f "$expected_file"

printf 'version\tC1 expected\tC1 observed\tC2 expected\tC2 observed\tC3 expected\tC3 observed\tmatch\n' | tee "$output/summary.tsv"
index=0
for version in 2025.89 2026.94 2026.95; do
    tag="DROPBEAR_$version"
    source="$tmp/source-$version"
    if [[ -n "${PQDOWN_DROPBEAR_SOURCE_ROOT:-}" ]]; then
        cached="$PQDOWN_DROPBEAR_SOURCE_ROOT/dropbear-$version"
        test -d "$cached/.git"
        test "$(git -C "$cached" rev-parse HEAD)" = "${commits[$version]}"
        mkdir -p "$source"
        git -C "$cached" archive HEAD | tar -x -C "$source"
    else
        git clone -q --depth 30 --branch "$tag" https://github.com/mkj/dropbear "$source"
        test "$(git -C "$source" rev-parse HEAD)" = "${commits[$version]}"
    fi
    (
        cd "$source"
        ./configure > "$output/$version-configure.log" 2>&1
        make -j12 PROGRAMS='dropbear dropbearkey' > "$output/$version-build.log" 2>&1
        ./dropbearkey -t ed25519 -f "$tmp/hostkey-$version" > "$output/$version-keygen.log" 2>&1
    )
    port=$((8521 + index))
    index=$((index + 1))
    "$source/dropbear" -F -E -s -g -p "127.0.0.1:$port" -r "$tmp/hostkey-$version" > "$output/$version-server.log" 2>&1 &
    pid=$!
    pids+=("$pid")
    sleep 0.4
    kill -0 "$pid"
    set +e
    "$binary" conformance ssh "127.0.0.1:$port" --tests C1,C2,C3 --json --timeout 5s --interval 200ms > "$output/$version.json"
    code=$?
    set -e
    python3 - "$output/$version.json" "$version" "$code" "$expected_file" <<'PY' | tee -a "$output/summary.tsv"
import json
import sys

path, version, code, expected_file = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
with open(path, encoding='utf-8') as f:
    rows = json.load(f)['results']
with open(expected_file, encoding='utf-8') as f:
    expected_rows = [line.rstrip('\n').split('\t') for line in f if not line.startswith('#') and line.strip()]
expected_row = next(row for row in expected_rows if row[0] == version)
expected_c1 = expected_row[2]
expected = {'C1': (expected_c1, 3), 'C2': (expected_row[3], 2), 'C3': (expected_row[4], 1)}
observed = {}
match = len(rows) == 6
for check, (status, count) in expected.items():
    cells = [r['status'] for r in rows if r['id'] == check]
    observed[check] = ','.join(sorted(set(cells))) if cells else 'missing'
    match &= len(cells) == count and all(s == status for s in cells)
match &= code == (0 if expected_c1 == 'pass' else 1)
print('\t'.join([version, expected['C1'][0], observed['C1'], expected['C2'][0], observed['C2'], expected['C3'][0], observed['C3'], 'yes' if match else 'no']))
if not match:
    sys.exit(1)
PY
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
done
