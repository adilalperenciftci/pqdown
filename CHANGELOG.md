# Changelog

## 0.2.0

- Add `pqdown ssh` with checks S1-S5: advertised key exchange algorithms, a verified mlkem768x25519-sha256 exchange, the classical-only client path, strict key exchange, and a changed KEXINIT transcript check.
- Add `--host-key` to pin an SSH host key fingerprint.
- Add `pqdown audit` with TLS and SSH endpoint inventories, three sourced policies, human and JSON reports, SARIF, target files, and fixture-tested configuration examples.
- Add explicit `pqdown conformance tls` checks for malformed ML-KEM and hybrid key shares. C5 and C6 report `unspecified` because the server-side rejection is optional in RFC 8446.
- Test SSH against OpenSSH 10.2, 9.6, 9.1p1, older distribution builds, Dropbear, and AsyncSSH. Correct KEXINIT inventory for Dropbear's guess marker and accept pre-identification lines.
- Add container and GitHub Action wrappers for the audit command.

## 0.1.0

- Add a verified TLS 1.3 client for classical, ML-KEM and hybrid key shares.
- Add support and preference tests A1-A5 and downgrade-resistance tests B1-B6.
- Add bounded TLS codecs, TLS 1.2 fallback verification, JSON and human reports, and CI exit codes.
- Add pinned Go, OpenSSL, BoringSSL and nginx fixture definitions.
