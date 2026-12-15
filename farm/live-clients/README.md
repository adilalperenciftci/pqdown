# Current TLS clients

Run `sh farm/live-clients/refresh.sh` from the repository root to build and
measure all ten clients. Each client connects to the local `pqdown respond tls`
fixture on 127.0.0.1. The script writes 80 dated rows to
`results/live-clients/summary.tsv`.

The hosted workflow runs `PQDOWN_LIVE_GROUP=gnutls`, `rustls`, `boringssl`,
`wolfssl` and `system` on separate 20-minute runners. Each group writes its own
TSV artifact; `merge.py` checks the expected eight cases per client and writes
the public table. `system` runs Node.js, Python, curl/OpenSSL, OpenSSL and
OpenJDK from signed Ubuntu packages, plus a client built from the current Go
image. The other four groups build their named backends
independently. A `no-pq-share` cell means that case received no required
first-flight hybrid share. A baseline can still complete after a retry.
