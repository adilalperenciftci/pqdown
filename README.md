# pqdown

![Terminal demonstration of a failed and a passing PQ policy check](recording/demo.svg)

`pqdown` checks whether a TLS server completes verified post-quantum handshakes and which classical paths remain available.

## install

Once the repository is published, install with `go install github.com/adilalperenciftci/pqdown/cmd/pqdown@latest`. From this archive, run `CGO_ENABLED=0 go build -o pqdown ./cmd/pqdown`. Tagged releases will include static binaries for Linux, macOS and Windows on amd64 and arm64, checksums, and an SBOM; verify the checksum before using a downloaded binary.

Run `pqdown tls host:port` for one endpoint. `pqdown tls --help` lists all flags. `--require-pq` applies a strict policy; `--json` retains full handshake evidence; `--verbose` shows bounded hex evidence in the human report. Use `--ca-file` for a private trust root. `--insecure` skips certificate chain verification while keeping handshake signature and Finished checks; it marks every result and the grade.

## captured reports

These complete reports came from local container fixtures. The commands were run from the directory containing each generated root certificate.

PQ-enabled server:

```text
$ pqdown tls localhost:8450 --server-name localhost --ca-file go-container.pem
Authorized systems only. Handshake probes can affect server logs.
Target: localhost:8450
Time: 2026-12-04T07:18:01Z
Version: 0.1.0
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
B6: Verified paths without fresh PQ: TLS 1.3 x25519, resumption path x25519, resumption path x25519
  Reproduce: pqdown tls localhost:8450 --tests B6 --server-name localhost --ca-file go-container.pem
```

Classical-only server:

```text
$ pqdown tls localhost:8461 --server-name localhost --ca-file go-classic.pem
Authorized systems only. Handshake probes can affect server logs.
Target: localhost:8461
Time: 2026-12-04T07:18:05Z
Version: 0.1.0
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

## CI and limits

```sh
pqdown tls "$TARGET" --require-pq --json > pqdown.json
```

Exit 0 means no failed selected test, 1 means a failed test, and 2 means invalid input or an undecidable connection. The grade rules are in [grades.md](docs/grades.md), and the per-test rules are in [tests.md](docs/tests.md). The tool completes handshakes without sending application requests. Input-validation and parser-stress checks are listed in [roadmap.md](docs/roadmap.md).

Test only systems you own or are authorized to assess. The command accepts one target and spaces connections by 200 ms by default.
