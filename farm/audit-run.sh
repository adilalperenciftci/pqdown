#!/usr/bin/env bash
set -euo pipefail
if [ "$#" -ne 3 ]; then
    echo 'usage: farm/audit-run.sh BINARY OUTPUT_DIRECTORY CERT_DIRECTORY' >&2
    exit 2
fi
binary=$1
output=$2
cert_dir=$3
root=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$output"
# The alternate-choice fixture counts connections. Reset it before this table
# so earlier farm runs cannot change the expected baseline.
if docker inspect pqdown-go-alternate >/dev/null 2>&1; then
    docker restart pqdown-go-alternate >/dev/null
elif sudo -n docker inspect pqdown-go-alternate >/dev/null 2>&1; then
    sudo -n docker restart pqdown-go-alternate >/dev/null
else
    echo 'pqdown-go-alternate is unavailable; start the TLS farm first' >&2
    exit 2
fi
sleep 1
: > "$output/summary.tsv"
printf 'protocol\tfixture\tpolicy\tgrade\terror\n' >> "$output/summary.tsv"
for policy in baseline nsa-2026-12 cnsa-2.0; do
    while IFS=$'\t' read -r fixture port certificate mode tests; do
        if [ "$fixture" = fixture ] || [ -z "$fixture" ]; then continue; fi
        file="$output/tls-$fixture-$policy.json"
        "$binary" audit "localhost:$port" --proto tls --server-name localhost --ca-file "$cert_dir/$certificate" --policy "$policy" --json > "$file" || true
        python3 - "$file" "$fixture" "$policy" >> "$output/summary.tsv" <<'PY'
import json,sys
p=json.load(open(sys.argv[1])); print('tls',sys.argv[2],sys.argv[3],p['grade'],p.get('error',''),sep='\t')
PY
    done < "$root/farm/fixtures.tsv"
    while IFS=$'\t' read -r fixture port leaf intermediate group; do
        if [ "$fixture" = fixture ] || [ -z "$fixture" ]; then continue; fi
        file="$output/tls-$fixture-$policy.json"
        "$binary" audit "localhost:$port" --proto tls --server-name localhost --ca-file "$root/.audit-certs/$fixture-root.pem" --policy "$policy" --json > "$file" || true
        python3 - "$file" "$fixture" "$policy" >> "$output/summary.tsv" <<'PY'
import json,sys
p=json.load(open(sys.argv[1])); print('tls',sys.argv[2],sys.argv[3],p['grade'],p.get('error',''),sep='\t')
PY
    done < "$root/farm/auditcert/fixtures.tsv"
    while IFS=$'\t' read -r fixture port mode s1 s2 s3 s4 s5; do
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
python3 - "$output" "$root/farm/audit-expected.tsv" <<'PY'
import csv,json,pathlib,sys
output=pathlib.Path(sys.argv[1])
rows=list(csv.DictReader((output/'summary.tsv').open(),delimiter='\t'))
expected=list(csv.DictReader(open(sys.argv[2]),delimiter='\t'))
key=lambda r:(r['protocol'],r['fixture'],r['policy'])
want={key(r):r['grade'] for r in expected}
got={key(r):r['grade'] for r in rows}
problems=[]
if len(want)!=len(expected) or len(got)!=len(rows) or want!=got:
    problems.append('grade table differs from audit-expected.tsv')
for row in rows:
    k=key(row)
    if row['error'] or row['grade']=='inconclusive': problems.append(f'{k}: {row["error"] or row["grade"]}')
    page=json.load((output/f'{row["protocol"]}-{row["fixture"]}-{row["policy"]}.json').open())
    inv=page['inventory']
    if row['protocol']=='tls':
        if not inv.get('presented_certificates') or inv.get('certificate_note'):
            problems.append(f'{k}: certificate chain missing or unverified')
        if inv.get('tls_1_2')=='accepted' and not inv.get('tls_1_2_key_exchange'):
            problems.append(f'{k}: TLS 1.2 key exchange missing')
    elif not any(h.get('verified') for h in inv.get('host_keys',[])):
        problems.append(f'{k}: no verified SSH host key')
positive=[r for r in rows if r['fixture']=='mldsa87-leaf-mldsa87-ca' and r['policy']=='cnsa-2.0']
if len(positive)!=1 or positive[0]['grade']!='pass': problems.append('CNSA positive fixture did not pass')
if problems:
    print('audit farm mismatch:',*problems,sep='\n',file=sys.stderr)
    sys.exit(1)
PY
