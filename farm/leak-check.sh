#!/usr/bin/env bash
set -u
cd "$(dirname "$0")/.." || exit 2

printf '$ rg -n identity and local paths\n'
rg -n 'Administ[r]ator|BIJKRP[O]|Blue[x]|/s[r]v/|/h[o]me/|[A-Z]:\\' .
printf 'exit=%d\n\n' "$?"

printf '$ rg -n IPv4 literals\n'
rg -n -P '\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b' .
printf 'exit=%d\n\n' "$?"

printf '$ rg -n email addresses except the commit address\n'
rg -n -P '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' . | rg -v '134228585\+adilalperenciftci@users\.noreply\.github\.com'
printf 'exit=%d\n\n' "$?"

printf '$ rg -n writing exclusions in README and docs\n'
rg -n ', not |not only|—|robust|seamless|comprehensive|leverage|crucial|delve' README.md docs
printf 'exit=%d\n' "$?"
