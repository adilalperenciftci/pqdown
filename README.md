# pqdown

pqdown shows whether your TLS or SSH server completes post-quantum key exchange and which verified path still uses a classical exchange.

Install with Go 1.27 or newer:

```sh
go install github.com/adilalperenciftci/pqdown/cmd/pqdown@v0.3.1
```

Run it against a server you own or are permitted to assess:

```sh
pqdown tls host:443
```

`A1` checks whether a post-quantum group completes a verified handshake. `B5`
checks TLS 1.2 fallback and the downgrade marker. `B6` lists verified paths
without fresh post-quantum key exchange. This output came from a classical-only
Docker network fixture with its test root in `SSL_CERT_FILE`:

```text
$ pqdown tls classic:8443 --server-name localhost --tests A1,B5,B6
Authorized systems only. Handshake probes can affect server logs.
Target: classic:8443
Time: 2026-12-15T08:52:20Z
Version: 0.3.1
A1  warn           Supported key exchange groups
B5  warn           TLS 1.2 acceptance and downgrade marker
B6  info           Required PQ policy
Grade: mixed
A1: No PQ group completed
  Reproduce: pqdown tls classic:8443 --tests A1 --server-name localhost
B5: TLS 1.2 completed; downgrade marker present
  Reproduce: pqdown tls classic:8443 --tests B5 --server-name localhost
B6: Verified paths without fresh PQ: TLS 1.3 x25519, TLS 1.2
  Reproduce: pqdown tls classic:8443 --tests B6 --server-name localhost
```

`Grade: mixed` means A1 found no completed post-quantum group while the TLS
1.2 fallback check warned; B6 names the verified classical paths. The grade
summarizes observed checks; use `--require-pq` or an audit policy to fail a
classical-only path.

Run the same command from the container image:

```sh
docker run --rm ghcr.io/adilalperenciftci/pqdown:v0.3.1 tls host:443
```

`pqdown --version` prints the build version. Audit returns 0 for pass or mixed,
1 for a policy failure and 2 for invalid input or an inconclusive result.
For multiple reports, the highest exit code wins. See [JSON fields](docs/json.md).
Use [pqreport](docs/report.md) to compare saved audit files offline.

`pqdown scan` reads a target file and writes JSON, SARIF or a standalone HTML report.
It compares a new scan with `--baseline previous.json`. See [fleet scans](docs/scan.md).
A scan of 500 local TLS endpoints with 32 workers and 100 target starts per second
finished in 7.70 seconds. The scanner process reached 69.07 MiB peak RSS
(`VmHWM` sampled from `/proc/PID/status` every 50 ms). The run wrote
1,500 policy records and returned 1 because 500 CNSA 2.0 records failed. See the
[farm setup and measurement](docs/scan.md#local-500-target-check).

## fixture results

The [compatibility matrix](https://adilalperenciftci.github.io/pqdown/) links each recorded case to its source row.
See [how to rebuild the page](docs/static-matrix.md).

| SSH server fixture | C1 malformed ML-KEM key | C2 length | C3 zero X25519 |
| --- | --- | --- | --- |
| Dropbear 2025.89 | fail | pass | pass |
| Dropbear 2026.94 | fail | pass | pass |
| Dropbear 2026.95 | pass | pass | pass |
| Go x/crypto/ssh 0.59.0 | pass | pass | pass |
| Paramiko 5.1.0 | pass | pass | pass |
| russh 0.66.1 | pass | pass | pass |
| Apache MINA SSHD 2.20.0 | pass | pass | pass |

Five more TLS server drivers were exercised on loopback: Node.js 18.19.1, OpenJDK 25 JSSE, Bouncy Castle JSSE 1.86, .NET 10 SslStream, and Erlang/OTP 28 ssl. The [checked table](results/tls-server-extra/summary.tsv) records each A1-B6 status. Several B2 or ticket-path cells are explicitly inconclusive for these short-lived fixture servers.

| SSH client fixture | Valid baseline | R1 short/long | R3 zero | R5 unoffered | R6 other length | R8 bad signature | R8 rekey key |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Dropbear 2026.94 | NEWKEYS | abort | abort | no key exchange | abort | abort | continued with changed key |
| Dropbear 2026.95 | NEWKEYS | abort | abort | no key exchange | abort | abort | continued with changed key |
| wolfSSH 1.6.0 | NEWKEYS | abort | abort | no key exchange | abort | abort | inconclusive |
| libssh 0.12.2 | NEWKEYS | abort | abort | no key exchange | abort | reject after NEWKEYS | inconclusive |
| OpenSSH 10.2p1 | NEWKEYS | abort | abort | no key exchange | abort | abort | reject |
| Paramiko 5.1.0 | NEWKEYS | abort | abort | no key exchange | abort | abort | inconclusive |
| AsyncSSH 2.24.2 | NEWKEYS | abort | abort | no key exchange | abort | abort | inconclusive |
| JSch 2.28.9 | NEWKEYS | abort | abort | no key exchange | abort | abort | inconclusive |
| Apache MINA SSHD 2.20.0 | NEWKEYS | abort | abort | no key exchange | abort | abort | inconclusive |
| russh 0.66.1 | NEWKEYS | abort | abort | no key exchange | abort | abort | inconclusive |
| Go x/crypto/ssh 0.59.0 | NEWKEYS | abort | abort | no key exchange | abort | abort | reject |
| PuTTY plink 0.83 | NEWKEYS | abort | abort | no key exchange | encoding leniency; encrypted session completed | abort | reject |

| TLS client group | Tested builds | Case cells | Result |
| --- | ---: | ---: | --- |
| Hybrid-capable libraries and tools | 16 | 240 | decided or explicitly inconclusive |
| Classical-only first flights | 5 | 75 | capability and applicable checks recorded |

The [TLS client matrix](docs/tls-client-matrix.md) records all 315 cells across 21 builds. The responder first completed a valid TLS 1.3 handshake and verified client Finished. Changed ServerHello and HelloRetryRequest cases have separate decision rules; a missing first-flight hybrid share is recorded as a capability limit. The TLS 1.3 marker cells for Botan and Erlang record stricter-than-required behavior, with source lines in the matrix notes. PuTTY R6 is recorded as encoding leniency without demonstrated security impact. In the prepared lab, `farm/tls-clients/run-all.py ./pqdown ../matrix ../matrix/tls-traces results/tls-client-matrix.tsv` reruns the client table.

The Dropbear rekey clients accepted a different signed host key after an authenticated first exchange; the proposed policy tightening is prepared locally without an upstream submission. The client rows come from `farm/ssh/client-matrix.py ./pqdown results/client-matrix` in the prepared lab. The encrypted rekey rows come from `farm/ssh/rekey-matrix.py ../matrix ../matrix/rekey-traces`; its [full table](results/client-rekey/summary.tsv) retains the inconclusive reasons. The additional server rows come from `farm/ssh/server-extra.py ./pqdown results/server-extra`. The responder records the bytes in both directions and whether the client sent NEWKEYS. libssh sends NEWKEYS before verifying the host signature, then rejects the changed signature before authentication. P-384 results, fixture setup and untested cases are in [client-matrix.md](docs/client-matrix.md).

The same C1 check flags both affected Dropbear releases and passes 2026.95. Upstream fixed the missing validation in commit `9578b644` ("Validate mlkem key before encapsulating"), with a patch credited to György Bolyki. The maintainer noted no expected security impact because the encapsulation key is covered by the exchange hash. This project did not report the issue upstream. Reproduce the three rows with `farm/ssh/dropbear-compare.sh ./pqdown results/dropbear-comparison` in a lab with build tools and loopback access.

```text
version   C1 expected  C1 observed  C2 expected  C2 observed  C3 expected  C3 observed  match
2025.89  fail         fail         pass         pass         pass         pass         yes
2026.94  fail         fail         pass         pass         pass         pass         yes
2026.95  pass         pass         pass         pass         pass         pass         yes
```

![Terminal demonstration of a failed and a passing PQ policy check](recording/demo.svg)

## usage

Run `pqdown tls host:port`, `pqdown ssh host:port`, or `pqdown audit host:port`. Audit inventories key exchange, certificate or SSH host keys, and protocol fallback under a named policy. `--require-pq` applies a strict path policy in the TLS and SSH checks; `--json` retains handshake evidence. Use `--ca-file` for a private TLS trust root. `--insecure` skips certificate chain verification while keeping handshake signature and Finished checks; it marks every result and the grade.

## captured reports

These reports came from local container fixtures. The commands were run from the directory containing each generated root certificate.

PQ-enabled server:

```text
$ pqdown tls localhost:8450 --server-name localhost --ca-file go-container.pem
Authorized systems only. Handshake probes can affect server logs.
Target: localhost:8450
Time: 2026-12-08T21:36:34Z
Version: 0.2.0
A1  pass           Supported key exchange groups
A2  pass           Server choice with mixed key shares
A3  pass           PQ offered without a first-flight PQ share
A4  pass           Repeated preference order
A5  pass           PQ first flight and HRR paths
B1  pass           PQ offer stripped in transit
B2  pass           HelloRetryRequest handling
B3  pass           Selected group consistency
B4  warn           Resumption without a fresh PQ share
B5  pass           TLS 1.2 acceptance and downgrade marker
B6  info           Required PQ policy
Grade: mixed
B4: No fresh PQ exchange in: psk_ke (full handshake, x25519), psk_dhe_ke (PSK resumption, x25519)
  Reproduce: pqdown tls localhost:8450 --tests B4 --server-name localhost --ca-file go-container.pem
B6: Verified paths without fresh PQ: TLS 1.3 x25519, resumption path x25519
  Reproduce: pqdown tls localhost:8450 --tests B6 --server-name localhost --ca-file go-container.pem
```

Classical-only server:

```text
$ pqdown tls localhost:8461 --server-name localhost --ca-file go-classic.pem
Authorized systems only. Handshake probes can affect server logs.
Target: localhost:8461
Time: 2026-12-08T21:36:39Z
Version: 0.2.0
A1  warn           Supported key exchange groups
A2  warn           Server choice with mixed key shares
A3  warn           PQ offered without a first-flight PQ share
A4  pass           Repeated preference order
A5  not-applicable PQ first flight and HRR paths
B1  pass           PQ offer stripped in transit
B2  pass           HelloRetryRequest handling
B3  pass           Selected group consistency
B4  not-applicable Resumption without a fresh PQ share
B5  pass           TLS 1.2 acceptance and downgrade marker
B6  info           Required PQ policy
Grade: mixed
A1: No PQ group completed
  Reproduce: pqdown tls localhost:8461 --tests A1 --server-name localhost --ca-file go-classic.pem
A2: Classical group selected
  Reproduce: pqdown tls localhost:8461 --tests A2 --server-name localhost --ca-file go-classic.pem
A3: Classical handshake completed
  Reproduce: pqdown tls localhost:8461 --tests A3 --server-name localhost --ca-file go-classic.pem
A5: No PQ group accepted a direct first-flight share
  Reproduce: pqdown tls localhost:8461 --tests A5 --server-name localhost --ca-file go-classic.pem
B4: No PQ group completed to establish a ticket
  Reproduce: pqdown tls localhost:8461 --tests B4 --server-name localhost --ca-file go-classic.pem
B6: Verified paths without fresh PQ: TLS 1.3 x25519
  Reproduce: pqdown tls localhost:8461 --tests B6 --server-name localhost --ca-file go-classic.pem
```

Many scanners report whether a PQ group is supported. The A and B tests also show the server's choice from mixed offers, HRR behavior, transcript rejection after an edited ClientHello, resumption paths, and TLS 1.2 fallback. A classical choice from an offered classical share is permitted by TLS; B6 expresses the local PQ requirement.

## ssh

`pqdown ssh host[:port]` runs the same question against an SSH server. It reads the server's KEXINIT, completes `mlkem768x25519-sha256` and `curve25519-sha256` exchanges separately, and verifies the host key signature over each exchange hash. S5 changes the client KEXINIT through a loopback relay and checks that the signature catches the changed transcript. It stops before NEWKEYS and never sends a username or attempts authentication. `--host-key SHA256:...` pins the expected host key; without it the report says the key was not pinned.

This run is against OpenSSH 10.2 with its default key exchange list:

```text
$ pqdown ssh 127.0.0.1:2222
Authorized systems only. Handshake probes can affect server logs.
Target: 127.0.0.1:2222
Time: 2026-12-08T21:45:35Z
Version: 0.2.0
S1  pass           Advertised key exchange algorithms
S2  pass           Verified PQ key exchange
S3  warn           Classical-only client
S4  pass           Strict key exchange
S5  pass           Changed KEXINIT transcript
Grade: mixed (host key not pinned)
S3: curve25519-sha256 completed without a PQ KEM; ssh-ed25519 host key [fingerprint omitted] signed the exchange hash
  Reproduce: pqdown ssh 127.0.0.1:2222 --tests S3
```

In SSH the client's preference order picks the algorithm. S3 completes the classical path when the server still accepts `curve25519-sha256`. A server configured with only hybrid algorithms passes S1-S4; S5 is not applicable because the classical path is absent. The OpenSSH 10.2 default list starts with `mlkem768x25519-sha256`, followed by both `sntrup761x25519-sha512` names and classical groups. `sntrup761x25519-sha512` is inventoried but is not exercised by S2 yet.

## CI and limits

```sh
pqdown tls "$TARGET" --require-pq --json > pqdown.json
```

Exit 0 means no failed selected test, 1 means a failed test, and 2 means invalid input or an undecidable connection. The grade rules are in [grades.md](docs/grades.md), and the per-test rules are in [tests.md](docs/tests.md). The tool completes handshakes without sending application requests. Input-validation and parser-stress checks are listed in [roadmap.md](docs/roadmap.md).

Test only systems you own or are authorized to assess. The command accepts one target and spaces connections by 200 ms by default. The SSH checks open at most three connections.
