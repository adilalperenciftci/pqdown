# SSH fixtures

Run `sudo ./farm/ssh/start.sh` from the repository, then `./farm/ssh/run.sh ./pqdown /tmp/pqdown-ssh-results`. The start script builds local images and binds eight servers to 127.0.0.1. The run script writes one JSON report per row and compares S1-S4 with `expected.tsv`. It sends no username and does not authenticate. Run `sudo ./farm/ssh/stop.sh` to remove these eight containers.

Observed package versions on 2026-12-08: OpenSSH 10.2p1 Ubuntu-2ubuntu3.8 (current, hybrid, classic), OpenSSH 9.6p1 Ubuntu-3ubuntu13.20 (v96), OpenSSH 8.9p1 Ubuntu-3ubuntu0.18 (old), and Dropbear 2025.89. Ubuntu backported strict key exchange to OpenSSH 8.9, so that fixture passes S4. The pristine upstream OpenSSH 9.1p1 fixture lacks strict key exchange and warns on S4. Its source tarball came from the OpenBSD release server; GPG verified the release signature with the published release key, fingerprint `7168 B983 815A 5EEF 59A4 ADFD 2A3F 414E 7360 60BA`. The tarball SHA-256 was `19f85009c7e3e23787f0236fbb1578392ab4d4bf9f8ec5fe6bc1cd7e8bfdd288`.

The AsyncSSH fixture uses version 2.24.2 with a classical-only `curve25519-sha256` offer. It also advertises the strict key exchange marker, unlike pristine OpenSSH 9.1p1. The older OpenSSH fixtures have `sntrup761x25519-sha512@openssh.com` but no `mlkem768x25519-sha256`; S2 currently reports not-applicable.

The OpenSSH 10.2 default `KexAlgorithms` order from `sshd -T` is `mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521`. The wire inventory agrees on those names. OpenSSH adds its strict key exchange marker to KEXINIT.
