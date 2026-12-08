# TLS conformance checks

Run these checks only against a server you operate. They are outside the default TLS test set. The command sends deliberately invalid key shares and records the sent ClientHello and any received ServerHello in JSON.

```sh
pqdown conformance tls localhost:8450 --tests C1,C2,C3,C5,C6 --groups X25519MLKEM768 --server-name localhost --ca-file go-container.pem --json
```

The client first completes a valid, certificate-verified baseline for each configured group. It then makes one new connection per variant. `pass` means the peer sent a fatal alert or closed before a ServerHello or encrypted handshake flight. `fail` means an encrypted flight was observed or a full verified handshake completed after the invalid share. A timeout or a close after ServerHello without encrypted records is `inconclusive`. C5 and C6 always report `unspecified`: RFC 8446 permits, but does not require, server-side rejection. The tool does not claim that a close proves which internal check rejected an input.

| Check | Input and source rule | Wire result |
| --- | --- | --- |
| C1 | An ML-KEM encapsulation key encodes q=3329 at the first, middle or last coefficient. FIPS 203 section 7.2: "ML-KEM.Encaps shall not be run with an encapsulation key that has not been checked as above." | Early alert or close passes; an encrypted flight fails. |
| C2 | The encapsulation key is one byte short or long. FIPS 203 section 7.2 requires an array of length 384k + 32 for the parameter set. | Early alert or close passes; an encrypted flight fails. |
| C3 | The X25519 half is all zero while the ML-KEM half is valid. RFC 8446 section 7.4: "Implementations MUST check whether the computed Diffie-Hellman shared secret is the all-zero value and abort if so". | Early alert or close passes; an encrypted flight fails. |
| C4 | The P-256 or P-384 half is off curve or the point at infinity. RFC 8446 section 4.2.8.2 requires peers to validate each other's public point on the curve. | Early alert or close passes; an encrypted flight fails. |
| C5 | The client sends a share absent from supported_groups. RFC 8446 section 4.2.8 says servers "MAY check for violations of these rules". | Rejection or continuation is recorded as `unspecified`. |
| C6 | The client sends two shares for one group. The same RFC 8446 sentence applies. | Rejection or continuation is recorded as `unspecified`. |

The group layouts are X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM768 and MLKEM1024. C3 applies to X25519 hybrids; C4 applies to NIST-curve hybrids. C2 changes the total key share length because each hybrid has one fixed-length ML-KEM key. It does not send an invalid ciphertext to the server.

## Lab observations

`farm/conformance/start-extra.sh CERT_DIRECTORY` adds the Go P-384 and pure ML-KEM fixtures after `farm/start.sh`. `farm/conformance/run.sh BINARY CERT_DIRECTORY OUTPUT_DIRECTORY` writes one JSON document per fixture and prints this table. All connections are loopback. `not-supported` in this table means the fixture's configured group does not expose the classical half required by that check; it does not describe all capabilities of the underlying library.

| Fixture and version | C1 | C2 | C3 | C4 | C5 | C6 |
| --- | --- | --- | --- | --- | --- | --- |
| Go crypto/tls 1.27.4, X25519MLKEM768 | pass | pass | pass | not-supported | unspecified | unspecified |
| Go crypto/tls 1.27.4, SecP384r1MLKEM1024 | pass | pass | not-supported | pass | unspecified | unspecified |
| Go crypto/tls 1.27.4, MLKEM1024 | pass | pass | not-supported | not-supported | unspecified | unspecified |
| OpenSSL 3.6.5 | pass | pass | pass | not-supported | unspecified | unspecified |
| BoringSSL 1008a51 | pass | pass | pass | not-supported | unspecified | unspecified |
| nginx 1.30.8 with OpenSSL | pass | pass | pass | not-supported | unspecified | unspecified |
| Caddy 2.11.9 with Go TLS | pass | pass | pass | not-supported | unspecified | unspecified |
| HAProxy 3.3.19 with OpenSSL | pass | pass | pass | not-supported | unspecified | unspecified |
| Apache 2.4.66 with OpenSSL | pass | pass | pass | not-supported | unspecified | unspecified |
| Envoy 1.37.0 with BoringSSL | pass | pass | pass | not-supported | unspecified | unspecified |

The last five rows test application packaging and configuration of the same TLS engines, so they are not five independent cryptographic implementations. C7, the changed second ClientHello after HelloRetryRequest, and cross-stack C8 transcript checks are not implemented in this command. TLS B1 already tests an edited ClientHello against its fixture farm.
