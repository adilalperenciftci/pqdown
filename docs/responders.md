# Client responder

`pqdown respond ssh --listen 127.0.0.1:8800 --case R1-short` serves one local client at a time. The listener rejects every address except the literal IPv4 loopback address. It writes one JSON line per connection with `client_hex`, `server_hex`, `client_newkeys`, and the observed stopping point. The bytes include the SSH identification strings and cleartext packets through NEWKEYS. The responder generates a temporary Ed25519 or ECDSA host key for each connection, following the client's host-key preference order. It advertises one hybrid method and requests no authentication.

| Case | Changed server reply | Rule and observed pass condition |
| --- | --- | --- |
| `baseline` | Correct `mlkem768x25519-sha256` reply and signature | Client sends NEWKEYS. This validates reachability and the test harness. |
| `baseline-p384` | Correct `mlkem1024nistp384-sha384` reply and signature | Client sends NEWKEYS. This validates the P-384 test path. |
| `R1-short`, `R1-long` | One byte removed from or added to the ML-KEM-768 ciphertext | [RFC 10042 section 2.1](https://www.rfc-editor.org/rfc/rfc10042.html#section-2.1) fixes `S_REPLY` as the ciphertext followed by the X25519 public key. Pass: no client NEWKEYS. |
| `R3-zero` | All-zero X25519 public key with a valid ML-KEM ciphertext | RFC 10042 uses the X25519 rules of [RFC 8731 section 3](https://www.rfc-editor.org/rfc/rfc8731.html#section-3), which requires aborting on an all-zero shared secret. The responder signs the hash using a zero classical secret, so an accepting client can verify the signature. Pass: no client NEWKEYS. |
| `R4-off-curve`, `R4-infinity` | Invalid P-384 half of `mlkem1024nistp384-sha384` | [RFC 5656 section 4](https://www.rfc-editor.org/rfc/rfc5656.html#section-4) requires validation of received EC public keys. Pass: no client NEWKEYS. |
| `R5-unoffered` | Server KEXINIT advertises only a test method absent from the client's list | [RFC 4253 section 7.1](https://www.rfc-editor.org/rfc/rfc4253.html#section-7.1) requires a common method. Pass: no client key-exchange packet before the server disconnects after 1.5 seconds, or an earlier client close/disconnect. An unsolicited key exchange is a fail; other read errors are inconclusive. A client's speculative first packet is ignored only when its `first_kex_packet_follows` flag was set. |
| `R6-other-length` | Reply length of the other supported hybrid under an X25519 hybrid negotiation | The chosen method defines the reply length in RFC 10042 section 2.1. Pass: no client NEWKEYS. |
| `R8-bad-signature` | Ed25519 signature over a changed exchange hash | [RFC 4253 section 8](https://www.rfc-editor.org/rfc/rfc4253.html#section-8) binds the host-key signature to the exchange hash. Pass: no client NEWKEYS. |

The responder sends its NEWKEYS after the reply so that a client can reveal whether it accepted the exchange. It does not decrypt later traffic. Twelve PQ-capable SSH client builds were tested. All reached NEWKEYS for their applicable valid baseline and stopped before NEWKEYS for R1, R3, R4 and R6. All twelve avoided key exchange for R5. Eleven stopped before NEWKEYS for the R8 signature variant. libssh 0.12.2 sends NEWKEYS before checking the signature, then rejects it before authentication. Its client log says `Failed to verify server hostkey signature`; the source verifies the signature in `packet_cb.c` after `hybrid_mlkem.c` sends NEWKEYS. This ordering alone is not a demonstrated security defect. `farm/ssh/client-matrix.py ./pqdown results/client-matrix` reproduces the table in the prepared lab.

R2 has no noncanonical ciphertext encoding to construct for ML-KEM-768 or ML-KEM-1024; every fixed-length byte string is a ciphertext input and decapsulation uses implicit rejection. It will need a changed-ciphertext key-confirmation test, with a distinct name and a verified full handshake, before a client cell can be decided. The repeated-exchange part of SSH R8 remains untested.

## TLS responder

`pqdown respond tls --listen 127.0.0.1:8801 --case baseline --ca-out root.pem` starts a local TLS 1.3 server. It rejects every listen address except the literal IPv4 loopback address. The root and leaf are generated for the run; the private keys remain in memory. The root file is only for client trust setup. Each JSONL trace records both directions in hex, a verdict, and whether the client's Finished MAC verified.

The valid hybrid controls derive the shared secret from the client's first-flight key share, sign CertificateVerify over the exact transcript, encrypt EncryptedExtensions, Certificate, CertificateVerify and Finished with the normal key schedule, and verify the client's Finished. Classical X25519 is used only for clients that do not send a hybrid share. `R9-tls12-sentinel` uses Go's TLS 1.2 server engine, with its ServerHello.random set to the downgrade marker; its certificate, key exchange, record encryption and Finished are otherwise handled by that engine.

| Case | Server change | Decisive wire observation |
| --- | --- | --- |
| `baseline`, `baseline-p384` | Correct X25519/ML-KEM-768 or P-384/ML-KEM-1024 flight | The client Finished MAC verifies. A classical X25519 baseline is available where the client sends no hybrid share. |
| `R1-short`, `R1-long` | Remove or add one ciphertext byte | Fatal alert or close before any encrypted client record is a pass. An encrypted record after the malformed ServerHello is a fail; other outcomes are inconclusive. |
| `R3-zero`, `R3-low-order` | Valid ML-KEM ciphertext followed by an all-zero or low-order X25519 public value | The responder derives the key schedule from the valid ML-KEM secret followed by 32 zero bytes and sends a fully signed, encrypted flight. A verified client Finished is a fail; alert or close before Finished is a pass. |
| `R4-off-curve`, `R4-infinity` | Invalid P-384 public value | Same three-way observation as R1. A pass does not identify which parser or curve check fired. |
| `R5-unoffered` | Select a group absent from supported_groups | Fatal alert or close before an encrypted client record is a pass. |
| `R6-other-length` | Select X25519/ML-KEM-768 with a reply sized like P-384/ML-KEM-1024 | Fatal alert or close before an encrypted client record is a pass. |
| `R7-unoffered`, `R7-second`, `R7-group-change` | Request an unoffered group, send a second HRR, or select a different group after HRR | A fatal alert or close before encrypted traffic is a pass. If the client sent a share for every offered group, the latter two cases are inconclusive. |
| `R9-tls13-sentinel` | A valid TLS 1.3 flight with `44 4f 57 4e 47 52 44 01` at the end of ServerHello.random | Client Finished verifies if the marker is ignored during TLS 1.3 negotiation. |
| `R9-tls12-sentinel` | A TLS 1.2 ServerHello with the same marker, sent to a TLS 1.3-capable client | Fatal alert or close before Finished is a pass. A completed handshake is a fail. |

R1, R3, R4 and R6 follow the hybrid share formats in RFC 8446 and the TLS ECDHE/ML-KEM hybrid specification. R3 also follows the all-zero shared-secret check in RFC 7748 section 6.1. R5 and R7 follow RFC 8446 sections 4.1.2 and 4.1.4. RFC 8446 section 4.1.3 requires the downgrade marker to be checked when ServerHello negotiates TLS 1.2 or below. Its text does not explicitly state a `MUST NOT` for a TLS 1.3 ServerHello with the same random suffix; the R9 TLS 1.3 result is recorded as interoperability behavior, without a security-impact claim.

The responder does not label an absent first-flight hybrid, a missing HRR setup, a timeout, or a failed valid baseline as a passing test. Those outcomes remain explicit inconclusive cells in the client table. The responder closes after the client Finished or the observed rejection; it does not serve application data. The full flight and transcript are covered by `TestTLSResponderTranscript`, and the new parsers have separate fuzz targets.
