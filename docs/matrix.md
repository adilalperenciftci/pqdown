# Fixture matrix

The table records three identical full runs of version 0.1.0 against self-hosted containers. `-` means the fixture selected only A4. A `fail` under `--require-pq` records a local policy failure; it does not by itself establish a defect in the server. The intentionally alternating Go fixture checks A4's consistency decision.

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
| go-pq-strict | pass | pass | pass | pass | pass | pass | pass | pass | warn | pass | fail | fail | 1 |
| go-classic | fail | warn | warn | pass | not-applicable | pass | pass | pass | not-applicable | pass | fail | fail | 1 |
| go-only | pass | pass | pass | pass | pass | not-applicable | not-applicable | pass | pass | pass | pass | pass | 0 |
| go-alternate | - | - | - | fail | - | - | - | - | - | - | - | fail | 1 |
| go-noresumption | pass | pass | pass | pass | pass | pass | pass | pass | not-applicable | pass | info | pass | 0 |
| go-tls12 | pass | pass | pass | pass | pass | pass | pass | pass | warn | warn | fail | fail | 1 |
| openssl-pq | pass | pass | warn | pass | warn | pass | pass | pass | warn | pass | info | mixed | 0 |
| openssl-classic | fail | warn | warn | pass | not-applicable | pass | pass | pass | not-applicable | pass | fail | fail | 1 |
| openssl-allowed | pass | pass | warn | pass | warn | pass | pass | pass | warn | pass | info | mixed | 0 |
| openssl-tls12 | pass | pass | warn | pass | warn | pass | pass | pass | warn | warn | fail | fail | 1 |
| boringssl-pq | pass | pass | pass | pass | pass | pass | pass | pass | not-applicable | pass | info | pass | 0 |
| boringssl-classic | fail | warn | warn | pass | not-applicable | pass | pass | pass | not-applicable | pass | fail | fail | 1 |
| nginx-pq | pass | pass | warn | pass | warn | pass | pass | pass | warn | pass | info | mixed | 0 |
| nginx-classic | fail | warn | warn | pass | not-applicable | pass | pass | pass | not-applicable | pass | fail | fail | 1 |
| nginx-tls12 | pass | pass | warn | pass | warn | pass | pass | pass | warn | warn | fail | fail | 1 |

B3 passes on the classical-only fixtures under `--require-pq` because the client rejects the forged, unoffered group. A1 and B6 carry the lack-of-PQ and required-PQ decisions. A2, A3, A5, B4 and B5 report observed classical paths as warnings. B5 still fails if a TLS 1.3-capable server completes TLS 1.2 without the required downgrade marker.

B1 and B2 have no naturally failing server fixture: both check whether the local client rejects altered handshake flights. `farm/negative-controls.sh` makes a temporary test build that forces those two decision branches to report authenticated completion. It also forces B5's missing-marker decision against a TLS 1.2-capable fixture. The test build returned `fail` and exit 1 for each ID in three repetitions. These controls check result wiring; they do not simulate a complete weak client or a server that genuinely omits the marker. A2, A3, A5, B4 and B5 use warning fixtures for protocol-permitted classical paths; their strict-policy failure appears in B6. `farm/golden-transcripts.py` checks the normalized, fully verified A2 message flight for each stack in PQ and classical configurations.

The three farm tables have SHA-256 `674dc318f5baf877103bf3ec646bfda9ef83cc5ed04891fd3de4778d82d13746`. The full tables, real-host observations, and build checks are in [VERIFY.md](../VERIFY.md). The real-host observations are limited to the two owner-authorized names shown there. An initial misspelled name had no DNS answer; the corrected name completed all probes.
