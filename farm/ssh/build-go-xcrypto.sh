#!/usr/bin/env bash
set -euo pipefail
if [ "$#" -ne 1 ]; then
    echo 'usage: farm/ssh/build-go-xcrypto.sh FIXTURE_ROOT' >&2
    exit 2
fi
root=$(cd "$(dirname "$0")" && pwd)
target=$1/go-ssh-client
mkdir -p "$target"
cp "$root/fixture-go-client.go.txt" "$target/client.go"
cp "$root/fixture-go-server.go.txt" "$target/server.go"
cd "$target"
if [ ! -f go.mod ]; then go mod init pqdown-ssh-fixture; fi
go get golang.org/x/crypto@v0.59.0
go build -o client client.go
go build -o server server.go
echo "Go x/crypto/ssh 0.59.0 client and server built in $target"
