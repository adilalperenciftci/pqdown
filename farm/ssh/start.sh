#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")" && pwd)
docker build -q -f "$root/Dockerfile.openssh-current" -t pqdown-sshd:ubuntu26 "$root" >/dev/null
docker build -q -f "$root/Dockerfile.openssh-96" -t pqdown-sshd:ubuntu24 "$root" >/dev/null
docker build -q -f "$root/Dockerfile.openssh-old" -t pqdown-sshd:ubuntu22 "$root" >/dev/null
docker build -q -f "$root/Dockerfile.dropbear" -t pqdown-dropbear:ubuntu26 "$root" >/dev/null
docker build -q -f "$root/Dockerfile.openssh-upstream91" -t pqdown-sshd:upstream91 "$root" >/dev/null
docker build -q -f "$root/Dockerfile.asyncssh" -t pqdown-asyncssh:2.24.2 "$root" >/dev/null

start() {
    local name=$1 port=$2 image=$3; shift 3
    docker rm -f "pqdown-ssh-$name" >/dev/null 2>&1 || true
    docker run -d --name "pqdown-ssh-$name" -p "127.0.0.1:$port:2222" "$image" "$@" >/dev/null
}
start current 2222 pqdown-sshd:ubuntu26
start hybrid 2223 pqdown-sshd:ubuntu26 /usr/sbin/sshd -D -e -f /etc/pqdown/sshd_config -o KexAlgorithms=mlkem768x25519-sha256
start classic 2224 pqdown-sshd:ubuntu26 /usr/sbin/sshd -D -e -f /etc/pqdown/sshd_config -o KexAlgorithms=curve25519-sha256
start old 2225 pqdown-sshd:ubuntu22
start v96 2226 pqdown-sshd:ubuntu24
start dropbear 2227 pqdown-dropbear:ubuntu26
start asyncssh 2228 pqdown-asyncssh:2.24.2
start upstream91 2229 pqdown-sshd:upstream91
echo 'SSH fixtures started on 127.0.0.1 ports 2222-2229'
