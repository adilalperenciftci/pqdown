# Grades and exit codes

The grade summarizes the selected tests. It does not claim that a server is secure in every TLS configuration.

| Grade | Rule | Exit |
| --- | --- | ---: |
| pass | No `fail`, `warn`, or `error` result. `info` and `not-applicable` are allowed. | 0 |
| mixed | At least one `warn`, with no `fail` or `error`. | 0 |
| fail | At least one `fail`, with no `error`. | 1 |
| inconclusive | At least one `error`; other results remain visible. | 2 |

An invalid command, unreadable trust file, or connection setup failure also exits 2. `--require-pq` makes a verified classical-only handshake a failure. A server may lawfully choose a classical group when the client offered it. Such a result still matters to a deployment policy. A B1 failure means the local client accepted a changed ClientHello despite TLS authentication; A and B6 failures generally describe server capability or policy. See [tests.md](tests.md) for each rule.
