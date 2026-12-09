# Client responder

`pqdown respond ssh --listen 127.0.0.1:8800 --case R1-short` serves one local client at a time. The listener rejects every address except the literal IPv4 loopback address. It writes one JSON line per connection with `client_hex`, `server_hex`, `client_newkeys`, and the observed stopping point. The bytes include the SSH identification strings and cleartext packets through NEWKEYS. The responder generates a temporary Ed25519 host key for each connection, advertises one hybrid method, and requests no authentication.

| Case | Changed server reply | Rule and observed pass condition |
| --- | --- | --- |
| `baseline` | Correct `mlkem768x25519-sha256` reply and signature | Client sends NEWKEYS. This validates reachability and the test harness. |
| `R1-short`, `R1-long` | One byte removed from or added to the ML-KEM-768 ciphertext | [RFC 10042 section 2.1](https://www.rfc-editor.org/rfc/rfc10042.html#section-2.1) fixes `S_REPLY` as the ciphertext followed by the X25519 public key. Pass: no client NEWKEYS. |
| `R3-zero` | All-zero X25519 public key with a valid ML-KEM ciphertext | RFC 10042 uses the X25519 rules of [RFC 8731 section 3](https://www.rfc-editor.org/rfc/rfc8731.html#section-3), which requires aborting on an all-zero shared secret. Pass: no client NEWKEYS. |
| `R4-off-curve`, `R4-infinity` | Invalid P-384 half of `mlkem1024nistp384-sha384` | [RFC 5656 section 4](https://www.rfc-editor.org/rfc/rfc5656.html#section-4) requires validation of received EC public keys. Pass: no client NEWKEYS. |
| `R6-other-length` | Reply length of the other supported hybrid under an X25519 hybrid negotiation | The chosen method defines the reply length in RFC 10042 section 2.1. Pass: no client NEWKEYS. |
| `R8-bad-signature` | Ed25519 signature over a changed exchange hash | [RFC 4253 section 8](https://www.rfc-editor.org/rfc/rfc4253.html#section-8) binds the host-key signature to the exchange hash. Pass: no client NEWKEYS. |

The responder sends its NEWKEYS after the reply so that a client can reveal whether it accepted the exchange. It does not decrypt later traffic. Dropbear 2026.94 and 2026.95 were tested from clean client-only builds. Both sent NEWKEYS for `baseline` and closed before NEWKEYS for R1, R3, R6 and the R8 signature variant. `farm/ssh/dropbear-client-farm.sh ./pqdown results/client-dropbear-verified` reproduces this table with one command.

R2 has no noncanonical ciphertext encoding to construct for ML-KEM-768 or ML-KEM-1024; every fixed-length byte string is a ciphertext input and decapsulation uses implicit rejection. It will need a changed-ciphertext key-confirmation test, with a distinct name and a verified full handshake, before a client cell can be decided. R5, R7, the repeated-exchange part of R8, R9, and TLS response cases have not been implemented or tested.
