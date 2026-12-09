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
| C7 | After a valid HelloRetryRequest, the second ClientHello changes one random byte. RFC 8446 section 4.1.2: "the client MUST send the same ClientHello without modification, except as follows". | The server response is recorded as `unspecified`; the server-side rejection requirement is not explicit. `not-supported` means this fixture did not complete a valid HRR baseline. |
| C8 | Run the existing TLS B1 edited ClientHello transcript check on the same fixture. RFC 8446 sections 4.4.1 and 4.4.4 require transcript-bound authentication. | Authenticated rejection passes; a server without a classical fallback returns `not-applicable`. |

The group layouts are X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM768 and MLKEM1024. C3 applies to X25519 hybrids; C4 applies to NIST-curve hybrids. C2 changes the total key share length because each hybrid has one fixed-length ML-KEM key. It does not send an invalid ciphertext to the server.

## Lab observations

`farm/conformance/start-extra.sh CERT_DIRECTORY` adds the Go P-384 and pure ML-KEM fixtures after `farm/start.sh`. `farm/conformance/run.sh BINARY CERT_DIRECTORY OUTPUT_DIRECTORY` writes one JSON document per fixture and prints this table. All connections are loopback. `not-supported` in this table means the fixture's configured group does not expose the classical half required by that check; it does not describe all capabilities of the underlying library.

| Fixture and version | C1 | C2 | C3 | C4 | C5 | C6 | C7 | C8 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Go crypto/tls 1.27.4, X25519MLKEM768 | pass | pass | pass | not-supported | unspecified | unspecified | unspecified | pass |
| Go crypto/tls 1.27.4, SecP384r1MLKEM1024 | pass | pass | not-supported | pass | unspecified | unspecified | unspecified | not-applicable |
| Go crypto/tls 1.27.4, MLKEM1024 | pass | pass | not-supported | not-supported | unspecified | unspecified | unspecified | not-applicable |
| OpenSSL 3.6.5 | pass | pass | pass | not-supported | unspecified | unspecified | not-supported | pass |
| BoringSSL 1008a51 | pass | pass | pass | not-supported | unspecified | unspecified | unspecified | pass |
| AWS-LC 5.16.0 | pass | pass | pass | not-supported | unspecified | unspecified | unspecified | pass |
| nginx 1.30.8 with OpenSSL | pass | pass | pass | not-supported | unspecified | unspecified | not-supported | pass |
| Caddy 2.11.9 with Go TLS | pass | pass | pass | not-supported | unspecified | unspecified | unspecified | not-applicable |
| HAProxy 3.3.19 with OpenSSL | pass | pass | pass | not-supported | unspecified | unspecified | unspecified | not-applicable |
| Apache 2.4.66 with OpenSSL | pass | pass | pass | not-supported | unspecified | unspecified | unspecified | not-applicable |
| Envoy 1.37.0 with BoringSSL | pass | pass | pass | not-supported | unspecified | unspecified | unspecified | not-applicable |

The last five rows test application packaging and configuration of the same TLS engines, so they are not five independent cryptographic implementations. AWS-LC was built from tag `v5.16.0` at `aadfbaa4c5d9ca44715cba9848157354c56c21bb` with CMake `-DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF -DDISABLE_GO=ON`; the fixture runs `bssl server` with `-curves X25519MLKEM768:X25519 -min-version tls1.3 -max-version tls1.3 -loop`. C8 is executed by the farm through the existing B1 check rather than duplicated in the `conformance` command. SSH uses S5 for the corresponding KEXINIT transcript check.

## SSH conformance checks

`pqdown conformance ssh 127.0.0.1:2222 --tests C1,C2,C3 --json` runs only when these checks are selected. Add `--group mlkem1024nistp384-sha384 --tests C1,C2,C4` for the P-384 hybrid. The tool first completes a valid exchange for the selected method and verifies the host-key signature. Use `--host-key SHA256:...` to pin the baseline host key. Without a pin, the result says so. Each variant then opens a separate connection, sends one changed `SSH_MSG_KEX_ECDH_INIT`, reads the server response, and stops before NEWKEYS. JSON includes the exact sent message and any received reply. A disconnect or close before a key exchange reply passes; a key exchange reply fails; a timeout is inconclusive.

| Check | Rule | Changed input |
| --- | --- | --- |
| C1 | [RFC 10042 section 2.1](https://www.rfc-editor.org/rfc/rfc10042.html#section-2.1) requires the FIPS 203 check before ciphertext production. [FIPS 203 section 7.2](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=41): "ML-KEM.Encaps shall not be run with an encapsulation key that has not been checked as above." | The first, middle or last coefficient of a valid ML-KEM encapsulation key is changed to q=3329. |
| C2 | [RFC 10042 section 2.1](https://www.rfc-editor.org/rfc/rfc10042.html#section-2.1): "server MUST check that the length of the C_INIT is the sum of the expected length of each public key". | The ML-KEM half is one byte short or long; the classical half is retained. |
| C3 | RFC 10042 section 2.1 incorporates [RFC 8731 section 3](https://www.rfc-editor.org/rfc/rfc8731.html#section-3): "implementations MUST check whether the computed Diffie-Hellman shared secret is the all-zero value and abort if so". | The X25519 half is all zero while the ML-KEM half remains valid. |
| C4 | RFC 10042 section 2.1 incorporates [RFC 5656 section 4](https://www.rfc-editor.org/rfc/rfc5656.html#section-4): "All elliptic curve public keys MUST be validated after they are received." | With a valid ML-KEM-1024 half, the P-384 half is an off-curve uncompressed point or the infinity encoding. |

The lab used released OpenSSH, Dropbear, libssh and wolfSSH servers on loopback. The cells below are observations from the tested fixtures. `not-supported` means the configured build did not negotiate the method needed for that check. C5-C7 describe TLS ClientHello and HelloRetryRequest fields and have no SSH equivalent. S5 is the SSH transcript check corresponding to C8.

| Fixture and version | C1 | C2 | C3 | C4 | C5 | C6 | C7 | C8 (S5) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| OpenSSH 10.2, default | pass | pass | pass | not-supported | not-applicable | not-applicable | not-applicable | pass |
| OpenSSH 10.2, hybrid-only | pass | pass | pass | not-supported | not-applicable | not-applicable | not-applicable | not-applicable |
| OpenSSH 10.2, classical-only | not-supported | not-supported | not-supported | not-supported | not-applicable | not-applicable | not-applicable | not-applicable |
| OpenSSH 9.6, 9.1 and 8.9 fixtures | not-supported | not-supported | not-supported | not-supported | not-applicable | not-applicable | not-applicable | not-applicable |
| Dropbear 2025.89 | fail | pass | pass | not-supported | not-applicable | not-applicable | not-applicable | pass |
| Dropbear 2026.94 | fail | pass | pass | not-supported | not-applicable | not-applicable | not-applicable | not-tested |
| Dropbear 2026.95 | pass | pass | pass | not-supported | not-applicable | not-applicable | not-applicable | not-tested |
| libssh 0.12.2 | pass | pass | pass | not-supported | not-applicable | not-applicable | not-applicable | pass |
| libssh 0.12.2 with OpenSSL 3.6.5, P-384 hybrid | pass | pass | not-supported | pass | not-applicable | not-applicable | not-applicable | pass |
| wolfSSH 1.6.0 with wolfSSL 5.9.4 | pass | pass | pass | not-supported | not-applicable | not-applicable | not-applicable | pass |
| AsyncSSH 2.24.2, classical-only fixture | not-supported | not-supported | not-supported | not-supported | not-applicable | not-applicable | not-applicable | not-applicable |
| Go x/crypto/ssh 0.59.0 | pass | pass | pass | not-tested | not-applicable | not-applicable | not-applicable | not-tested |
| Paramiko 5.1.0 | pass | pass | pass | not-tested | not-applicable | not-applicable | not-applicable | not-tested |
| russh 0.66.1 | pass | pass | pass | not-tested | not-applicable | not-applicable | not-applicable | not-tested |
| Apache MINA SSHD 2.20.0 | pass | pass | pass | not-tested | not-applicable | not-applicable | not-applicable | not-tested |

The P-384 libssh fixture used the same 0.12.2 source as the earlier X25519 row. A separate CMake Release build linked to OpenSSL 3.6.5 at `c8bd5a57` with `WITH_SERVER=ON`, `WITH_EXAMPLES=ON` and `HAVE_MLKEM1024=1`. A valid P-384 hybrid exchange and its host-key signature verified before the C1, C2 and C4 variants ran. S5 passed on this same build using the existing X25519 hybrid and classical fallback; it does not test a P-384-specific KEXINIT change. The original system-OpenSSL build had `HAVE_MLKEM1024` undefined.

Dropbear 2026.95 fixed the missing encapsulation-key validation in upstream commit `9578b644` ("Validate mlkem key before encapsulating"), with a patch credited to György Bolyki. The upstream note says there should be no security impact because the encapsulation key is covered by the exchange hash. The three released versions were built from their official tags and tested with `farm/ssh/dropbear-compare.sh ./pqdown results/dropbear-comparison`. The script checks each row against `farm/ssh/dropbear-expected.tsv`; it does not send a username or enter NEWKEYS. The check flags 2025.89 and 2026.94 and passes 2026.95. We did not report the issue upstream.

Client-side SSH reply checks and their distinct completion rule are in [responders.md](responders.md) and [client-matrix.md](client-matrix.md). The repeated-exchange R8 check uses the separate encrypted rekey fixture and a same-key control; its 12-row public table is [client-rekey/summary.tsv](../results/client-rekey/summary.tsv).

The TLS responder and its 21-client matrix are described in [responders.md](responders.md) and [tls-client-matrix.md](tls-client-matrix.md). The TLS client cases are distinct from the server-side C1-C8 checks above: they supply a changed ServerHello or HelloRetryRequest to the client, then classify what the client actually sent.

Five additional TLS servers are driven by `farm/tls-servers/run.sh ./pqdown results/tls-server-extra`. Its [expected table](../farm/tls-servers/expected.tsv) covers Node.js, OpenJDK JSSE, Bouncy Castle JSSE, .NET SslStream and Erlang ssl. Each JSON report is in [results/tls-server-extra](../results/tls-server-extra/summary.tsv). B2 may remain `error` when a separate connection selects a different cipher suite while the local relay constructs its HRR control. B4 is `not-applicable` when the fixture does not deliver a ticket. These statuses are recorded as undecidable behavior, not counted as passes.

The four additional server rows use released source builds in the prepared lab and are reproduced by `farm/ssh/server-extra.py ./pqdown results/server-extra`. Each valid hybrid baseline completed and verified the server's host-key signature before the changed inputs were sent. Go x/crypto/ssh used 0.59.0 in a separate fixture module. Paramiko used 5.1.0. russh used 0.66.1. MINA used 2.20.0 with a temporary RSA host key. Their raw JSON and the expected summary are in `results/server-extra/` and `farm/ssh/server-extra-expected.tsv`. No username or authentication request was sent.
