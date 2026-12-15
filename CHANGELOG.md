# Changelog

## 0.3.1

- Explain the first TLS result and its grade at the top of the README; label measured and fixed rows with dates on the matrix page.
- Refresh 100 dated TLS and SSH matrix cells weekly from current containers, including ten TLS clients and OpenSSH and Dropbear server checks.
- Record an OpenSSL TLS server row and keep failed live measurements visible before the refresh job alerts.
- Show the farm-tested Go certificate-chain example for CNSA 2.0 TLS findings.
- Check the macOS arm64 and Windows arm64 release binaries on native runners with a loopback TLS handshake.
- Report the scanner process peak RSS for the 500-target local run.

## 0.3.0

- Map GitHub code scanning findings to the input target file while retaining the endpoint in SARIF properties.
- Refresh a Go TLS server A1 row weekly from the current Go 1.27 container and render its tested version and date in the matrix.
- Audit an authorized live target from the root action and upload its SARIF findings before applying the exit code.
- Add bounded fleet scans with JSON, SARIF and standalone HTML reports, policy counts and baseline comparisons.
- Publish a tagged container image to GHCR after a local image smoke check in CI.
- Upload saved audit findings to GitHub code scanning with the [root action](docs/ci.md#audit-action).

- Compare saved audits with [pqreport](docs/report.md). Export a standalone HTML report or a JSON summary. Reuse the audit SARIF format for current findings.
- Generate the [compatibility matrix](docs/static-matrix.md) from committed fixture results. Publish changed pages and check the served file against the build artifact.

## 0.2.0

- Classify Windows TCP aborts and resets as client closes in TLS responder tests.
- Add a loopback TLS 1.3 responder with transcript-consistent ServerHello and HelloRetryRequest cases, signed and encrypted server flights, and client Finished verification. Record 315 cells from 21 TLS client builds, including explicit inconclusive and unsupported cases, with a prepared-lab rerun command. Classify Botan and Erlang TLS 1.3 marker rejection as stricter-than-required behavior.
- Extend the SSH client matrix to twelve PQ-capable clients. Record the PuTTY plink 0.83 R6 observation in the [client table](results/client-matrix/summary.tsv). Check capability for Erlang/OTP 28 ssh, Node ssh2 1.17.0 and TinySSH 20261101.
- Add an encrypted SSH rekey fixture with a same-key control and a changed-key case. Record three first-key-pinned client rejections, a Dropbear policy difference and explicit inconclusive cells for drivers that do not reach a repeated exchange or lack a pin.
- Add five loopback TLS server fixtures for JSSE, BCJSSE, Node.js, .NET and Erlang; record all A1-B6 statuses, including undecidable controls.
- Add opt-in SSH client response checks for changed hybrid replies, with loopback-only listening and bidirectional wire traces. The prepared lab covers eleven PQ-capable client builds.
- Record Dropbear 2025.89 and 2026.94 failing the ML-KEM encapsulation-key validation check and Dropbear 2026.95 passing after upstream commit `9578b644`, with patch credit to György Bolyki.
- Extend the SSH server conformance fixtures with Go x/crypto/ssh 0.59.0 and Paramiko 5.1.0.
- Add `pqdown ssh` with checks S1-S5: advertised key exchange algorithms, a verified mlkem768x25519-sha256 exchange, the classical-only client path, strict key exchange, and a changed KEXINIT transcript check.
- Add `--host-key` to pin an SSH host key fingerprint.
- Add `pqdown audit` with TLS and SSH endpoint inventories, three sourced policies, human and JSON reports, SARIF, target files, and fixture-tested configuration examples.
- Add explicit `pqdown conformance tls` checks for malformed ML-KEM and hybrid key shares and a changed second ClientHello after HelloRetryRequest. C5-C7 report `unspecified` where server-side rejection is not mandatory in RFC 8446; the farm reuses TLS B1 for C8.
- Test SSH against OpenSSH 10.2, 9.6, 9.1p1, older distribution builds, Dropbear, and AsyncSSH. Correct KEXINIT inventory for Dropbear's guess marker and accept pre-identification lines.
- Add container and GitHub Action wrappers for the audit command.

## 0.1.0

- Add a verified TLS 1.3 client for classical, ML-KEM and hybrid key shares.
- Add support and preference tests A1-A5 and downgrade-resistance tests B1-B6.
- Add bounded TLS codecs, TLS 1.2 fallback verification, JSON and human reports, and CI exit codes.
- Add pinned Go, OpenSSL, BoringSSL and nginx fixture definitions.
