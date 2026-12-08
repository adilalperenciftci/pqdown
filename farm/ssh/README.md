# SSH fixtures

Run `sudo ./farm/ssh/start.sh` from the repository, then `./farm/ssh/run.sh ./pqdown /tmp/pqdown-ssh-results`. The start script builds local images and binds the six servers to 127.0.0.1. The run script writes one JSON report per row and compares S1-S4 with `expected.tsv`. It sends no username and does not authenticate. Run `sudo ./farm/ssh/stop.sh` to remove these six containers.

Observed package versions on 2026-12-08: OpenSSH 10.2p1 Ubuntu-2ubuntu3.8 (current, hybrid, classic), OpenSSH 9.6p1 Ubuntu-3ubuntu13.20 (v96), OpenSSH 8.9p1 Ubuntu-3ubuntu0.18 (old), and Dropbear 2025.89. Ubuntu backported strict key exchange to OpenSSH 8.9, so that fixture passes S4. The older fixture has `sntrup761x25519-sha512@openssh.com` but no `mlkem768x25519-sha256`; S2 currently reports not-applicable.

The OpenSSH 10.2 default `KexAlgorithms` order from `sshd -T` is `mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521`. The wire inventory agrees on those names. OpenSSH adds its strict key exchange marker to KEXINIT.
