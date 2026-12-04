# Grades and exit codes

The grade summarizes the selected tests. It does not claim that a server is secure in every TLS configuration.

| Grade | Rule | Exit |
| --- | --- | ---: |
| pass | No `fail`, `warn`, or `error` result. `info` and `not-applicable` are allowed. | 0 |
| mixed | At least one `warn`, with no `fail` or `error`. | 0 |
| fail | At least one `fail`, with no `error`. | 1 |
| inconclusive | At least one `error`; other results remain visible. | 2 |

An invalid command, unreadable trust file, or connection setup failure also exits 2. `--require-pq` makes a verified path without fresh PQ key exchange fail in A1 or B6. A server may lawfully choose a classical group when the client offered it. A4 failures describe inconsistent selection, B1-B3 failures describe client-side control failures, and B5 failures describe the downgrade-marker check. See [tests.md](tests.md) for each rule.

With `--insecure`, the certificate chain is skipped. The handshake transcript, CertificateVerify or TLS 1.2 server key-exchange signature, and Finished checks still run. Every result and the grade line state `certificate not verified`. Use `--ca-file` to trust a private root while retaining certificate verification.
