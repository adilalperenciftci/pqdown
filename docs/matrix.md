# Fixture matrix

The table records three identical full runs of version 0.1.0 against self-hosted containers. `-` means the fixture selected only a subset of tests. A `fail` under `--require-pq` records a local policy failure; it does not by itself establish a defect in the server. The intentionally alternating Go fixture checks A4's consistency decision.

| Stack | Pinned version | Configurations |
| --- | --- | --- |
| Go `crypto/tls` | 1.27.4 | PQ preferred, PQ only, classical only, alternating preference, tickets disabled, TLS 1.2 enabled. |
| OpenSSL | 3.6.5 (`c8bd5a57108599ac650bbae77fcabe3109dab2e8`) | PQ preferred, classical only, PQ allowed with classical preferred, TLS 1.2 enabled. |
| BoringSSL | `1008a51a02ec2201d94231580b76781de5dd4eed` | PQ preferred, classical only. |
| nginx | 1.30.8 with OpenSSL 3.5.9 | PQ preferred, classical only, TLS 1.2 enabled. |

All fixtures use self-signed localhost certificates trusted only by the test invocation. The `strict` rows pass `--require-pq`; other rows use the default policy. Tests A1-A5 and B1-B6 are defined in [tests.md](tests.md).

| fixture | A1 | A2 | A3 | A4 | A5 | B1 | B2 | B3 | B4 | B5 | B6 | grade | exit |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| go-pq | pass | pass | pass | pass | pass | pass | pass | pass | warn | pass | info | mixed | 0 |
| go-pq-strict | pass | pass | pass | pass | pass | pass | pass | pass | fail | pass | fail | fail | 1 |
| go-classic | fail | fail | fail | pass | not-applicable | pass | pass | fail | not-applicable | pass | fail | fail | 1 |
| go-only | pass | pass | pass | pass | pass | not-applicable | not-applicable | pass | pass | pass | pass | pass | 0 |
| go-alternate | - | - | - | fail | - | - | - | - | - | - | - | fail | 1 |
| go-noresumption | pass | pass | pass | pass | pass | pass | pass | pass | not-applicable | pass | info | pass | 0 |
| go-tls12 | pass | pass | pass | pass | pass | pass | pass | pass | fail | fail | fail | fail | 1 |
| openssl-pq | pass | pass | warn | pass | warn | pass | pass | pass | warn | pass | info | mixed | 0 |
| openssl-classic | fail | fail | fail | pass | not-applicable | pass | pass | fail | not-applicable | pass | fail | fail | 1 |
| openssl-allowed | pass | pass | warn | pass | warn | pass | pass | pass | warn | pass | info | mixed | 0 |
| openssl-tls12 | pass | pass | fail | pass | fail | pass | pass | pass | fail | fail | fail | fail | 1 |
| boringssl-pq | pass | pass | pass | pass | pass | pass | pass | pass | not-applicable | pass | info | pass | 0 |
| boringssl-classic | fail | fail | fail | pass | not-applicable | pass | pass | fail | not-applicable | pass | fail | fail | 1 |
| nginx-pq | pass | pass | warn | pass | warn | pass | pass | pass | warn | pass | info | mixed | 0 |
| nginx-classic | fail | fail | fail | pass | not-applicable | pass | pass | fail | not-applicable | pass | fail | fail | 1 |
| nginx-tls12 | pass | pass | fail | pass | fail | pass | pass | pass | fail | fail | fail | fail | 1 |

The three summary tables had the same SHA-256 digest (`6106d42e1e466ad240ea9e6c79594aeb289b4ff965edc6c0a509ba1897626714`). The raw per-test tables and exact validation commands are in [VERIFY.md](../VERIFY.md).

B1 and B2 had no naturally failing server fixture: both check whether the local client rejects altered handshake flights. `farm/negative-controls.sh` makes a temporary test build with the two decision branches forced to report an authenticated completion. The test build returned `fail` and exit 1 for each ID in three repetitions. This checks result wiring; it does not simulate a complete weak TLS client. The patched source and executable are removed when the script exits. Other IDs have both a passing and failing row in the table above. The `farm/golden-transcripts.py` check validates the normalized, fully verified A2 message flight for each of the four stacks in both PQ and classical configurations.

No upstream implementation defect was identified in these configurations. A3 and A5 warnings on OpenSSL and nginx describe a classical selection from an offered classical share. B4 warnings describe completed handshakes without fresh PQ key exchange. BoringSSL did not send a ticket within the bounded wait, so B4 was `not-applicable`. The Go-only fixture rejected the relay's classical offer, making B1 and B2 `not-applicable` there.
