#!/usr/bin/env bash
set -euo pipefail
while IFS=$'\t' read -r name port leaf intermediate group; do
    if [ "$name" = fixture ] || [ -z "$name" ]; then continue; fi
    sudo -n docker rm -f "pqdown-audit-$name" >/dev/null 2>&1 || true
done < "$(dirname "$0")/fixtures.tsv"
