#!/usr/bin/env bash
set -eu
port="$1"
ca="$2"
group="$3"
export LD_LIBRARY_PATH=/srv/pqdown/matrix/dist/Release/lib
bin=/srv/pqdown/matrix/dist/Release/bin
db=$(mktemp -d)
trap 'rm -rf "$db"' EXIT
"$bin/certutil" -N -d "sql:$db" --empty-password >/dev/null
"$bin/certutil" -A -d "sql:$db" -n lab-root -t 'C,,' -i "$ca" >/dev/null
printf 'GET / HTTP/1.1\r\nHost: localhost\r\n\r\n' > "$db/request"
case "$group" in
  X25519MLKEM768) group=x25519mlkem768 ;;
  SecP384r1MLKEM1024) group=secp384r1mlkem1024 ;;
  X25519MLKEM768:X25519:SecP384r1MLKEM1024) group=x25519mlkem768,x25519,secp384r1mlkem1024 ;;
  X25519) group=x25519 ;;
esac
versions=tls1.3:tls1.3
if [ "$group" = x25519 ]; then versions=tls1.2:tls1.3; fi
"$bin/tstclnt" -4 -f -d "sql:$db" -h localhost -p "$port" -a localhost -I "$group" -V "$versions" -A "$db/request" </dev/null
