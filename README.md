# pqdown

`pqdown` completes TLS handshakes to check which post-quantum groups a server actually uses and whether edited handshake flights can lead to a verified classical connection. It reports the wire evidence and keeps protocol behavior separate from a local requirement for PQ.

## Build and run

Install Go 1.27 or newer, clone this repository, then run `CGO_ENABLED=0 go build -o pqdown ./cmd/pqdown`. The binary has no external runtime dependency. Use one target at a time:

```sh
./pqdown tls example.com:443
./pqdown tls example.com:443 --require-pq --json
./pqdown tls example.com:443 --tests A2,B1,B6
```

Only test systems you own or are authorized to assess. The default interval is 200 ms between connections, and each connection has a five-second deadline. The program has no address-range or target-list mode.

These outputs were captured from local container fixtures with their generated trust roots. `CERT_DIR` points to the directory holding those roots.

```text
$ ./pqdown --version
0.1.0

$ ./pqdown tls localhost:8452 --server-name localhost --ca-file "$CERT_DIR/go-only.pem" --tests B6 --require-pq
Authorized systems only. Handshake probes can affect server logs.
Target: localhost:8452
Time: 2026-12-04T06:49:54Z
Version: 0.1.0
B6  pass           Required PQ policy
Grade: pass

$ ./pqdown tls localhost:8461 --server-name localhost --ca-file "$CERT_DIR/go-classic.pem" --tests B6 --require-pq --json | python3 -c 'import sys,json; r=json.load(sys.stdin); print(r["results"][0]["status"],r["grade"])'
fail fail
```

The last `pqdown` invocation exits 1; the example pipeline reports the filter's exit status. Use the tool directly in CI: exit 0 means no failed selected test, 1 means a failure, and 2 means invalid input or an undecidable connection. Grades are `pass`, `mixed`, `fail`, and `inconclusive`; the exact rules are in [grades.md](docs/grades.md).

## Scope

Version 0.1 covers TLS 1.3 group support and preference, HelloRetryRequest controls, a one-target ClientHello relay, resumption without fresh PQ key exchange, TLS 1.2 fallback, and a local `--require-pq` policy. It verifies certificate chains and Finished messages before calling a handshake complete. Application traffic decryption and the input-validation and parser-stress cases in [roadmap.md](docs/roadmap.md) are outside this release.

See [tests.md](docs/tests.md) for every ID and rule, [matrix.md](docs/matrix.md) for the container results, [ci.md](docs/ci.md) for the JSON schema and CI use, and [faq.md](docs/faq.md) for interpretation.
