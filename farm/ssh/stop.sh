#!/usr/bin/env bash
set -euo pipefail
for name in current hybrid classic old v96 dropbear asyncssh upstream91; do
    docker rm -f "pqdown-ssh-$name" >/dev/null 2>&1 || true
done
