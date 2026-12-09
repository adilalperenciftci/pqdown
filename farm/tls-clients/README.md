# TLS client fixtures

`smoke.py NAME CLIENT_COMMAND...` runs the responder once per case, passing a fresh loopback port and temporary certificates to the client command. Place `{port}`, `{ca}`, `{leaf}` and `{group}` in command arguments as needed. `TLS_CASES` selects a comma-separated subset; `TLS_GROUPS` overrides the normal group list. Set `PQDOWN_BINARY` to the built `pqdown` path and `PQDOWN_TLS_RESULTS` to a private result directory. The default paths target the prepared lab under `/srv/pqdown/matrix/verify-round2`. The runner writes one JSONL trace, a root certificate, a leaf certificate and a client log per case. It prints the responder's wire verdict. Client exit status is recorded separately: browsers can finish TLS but fail navigation because the responder deliberately sends no HTTP data.

Run `run-all.py PQDOWN_BINARY LAB_ROOT TRACE_DIRECTORY OUTPUT_TSV` in the prepared lab to execute all 21 client recipes and collect their results in one command. Set `PQDOWN_GO` to the Go 1.27 binary if it is not on `PATH`. The runner uses the released builds, images and local fixture module listed below; it does not fetch or build those third-party clients. `collect.py TRACE_DIRECTORY OUTPUT_TSV` can rebuild the table from retained traces. It emits exactly 15 rows for each of the 21 named builds and exits nonzero if a responder trace is missing. It records TLS 1.3 marker rejection as `stricter-than-required` when a fatal alert is observed. The public output is `results/tls-client-matrix.tsv`.

The `fixtures/` files are small client drivers. `GoTLSClient.go` uses Go crypto/tls; `TLSClient.java` uses JSSE or BCJSSE; `node-tls-client.js`, `python-tls-client.py`, `erlang-tls-client.erl` and `dotnet/` use their standard TLS APIs. `nss-tls-client.sh` sets up a temporary NSS certificate database. `browser-tls-client.js` uses Playwright's headless Chromium or Firefox. The Botan policy files select the hybrid groups. These drivers make one connection to localhost and have no credentials. Use a separate lab account or disposable container for the root import. The Chromium driver pins the ephemeral leaf SPKI for its one connection because the tested headless build did not accept the imported lab root; this does not test normal chain validation. Firefox accepts the imported root.

Build notes for the tested prepared lab:

| Client | Source or package | Tested version |
| --- | --- | --- |
| curl/OpenSSL | Ubuntu 26.04 signed package, Dockerfile.curl-openssl | curl 8.18.0, OpenSSL 3.5.5 |
| curl/GnuTLS | Ubuntu 26.04 signed package, Dockerfile.curl-gnutls | curl 8.18.0, GnuTLS 3.8.12 |
| curl/wolfSSL | curl 8.18.0 source linked to wolfSSL 5.9.4 | 8.18.0 / 5.9.4 |
| curl/rustls | curl 8.18.0 source and rustls-ffi tag 0.15.7 | 8.18.0 / 0.15.7 |
| wolfSSL example | official wolfSSL source tag | 5.9.4 |
| Bouncy Castle TLS | official BCJSSE JAR and JDK 25 | 1.86 |
| Java JSSE | OpenJDK package | 25.0.5.1 |
| Go crypto/tls | official Go toolchain | 1.27.4 |
| rustls | official Rust crate and example client | 0.23.48 |
| BoringSSL bssl | official source tag | 1008a51 |
| AWS-LC bssl | official source tag | 5.16.0 |
| OpenSSL s_client | official source tag | 3.6.5 |
| NSS tstclnt | official NSS source | 3.117 |
| s2nc | official s2n-tls source tag | 1.7.15 |
| Botan | official source tag | 3.14.1 |
| Node.js | Ubuntu signed package | 18.19.1 |
| Python ssl | Ubuntu signed package | 3.12 / OpenSSL 3.0.13 |
| .NET SslStream | official .NET SDK container | 10 |
| Erlang ssl | official erlang:28 container | OTP 28, SSL 11.6.0.8 |
| Chromium, Firefox | Playwright browser distribution | 159.0.8154.6, 159.0 |

The two curl Dockerfiles reproduce signed-package builds. The other source builds used separate lab directories; they are not bundled as binaries. Build and package commands were run only inside the lab VM or its containers. The HTTPS driver must connect to `localhost:{port}` while the responder listens on `127.0.0.1:{port}` so the temporary leaf hostname matches. For a TLS 1.2 marker run, set `TLS_CASES=R9-tls12-sentinel` and make the client offer TLS 1.3; do not force TLS 1.2 on the client. For P-384, use `TLS_CASES=baseline-p384,R4-off-curve,R4-infinity` with a client build that supports `SecP384r1MLKEM1024`.
