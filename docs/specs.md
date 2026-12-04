# Protocol sources and wire values

Checked on 2026-12-04 against the published specifications and the IANA TLS Supported Groups registry. The implementation treats the wire values below as fixed constants. It records the negotiated group from a verified handshake instead of inferring support from a ServerHello alone.

## Source versions

| Source | Version and role |
| --- | --- |
| [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446) | TLS 1.3, August 2018; requested baseline for the test catalog. |
| [RFC 9846](https://www.rfc-editor.org/rfc/rfc9846) | TLS 1.3, July 2026; obsoletes RFC 8446 and is the current protocol text. |
| [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | ML-KEM, final publication August 13, 2024. NIST posted a planning note on November 17, 2025 about a future correction. |
| [RFC 9954](https://www.rfc-editor.org/rfc/rfc9954) | Hybrid key exchange design for TLS 1.3, July 2026. |
| [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024) | X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024, August 2026. |
| [draft-ietf-tls-mlkem-11](https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/) | Standalone ML-KEM for TLS 1.3, September 16, 2026. Still an Internet-Draft at this check. |
| [IANA TLS Supported Groups](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8) | Current registry checked on 2026-12-04. |

Two status changes matter for interoperability. RFC 9846 replaced RFC 8446 in July 2026. The hybrid design and named groups, previously drafts, became RFCs 9954 and 10024. Standalone ML-KEM remains a draft; its registered group values are available in IANA. The TLS 1.3 core rules in this tool follow RFC 9846, with RFC 8446 retained in the test references for continuity.

## Supported groups

| Name | Decimal | Hex | Client share bytes | Server share bytes | Secret bytes | Source |
| --- | ---: | --- | ---: | ---: | ---: | --- |
| secp256r1 | 23 | 0x0017 | 65 | 65 | 32 | RFC 9846, IANA |
| secp384r1 | 24 | 0x0018 | 97 | 97 | 48 | RFC 9846, IANA |
| x25519 | 29 | 0x001d | 32 | 32 | 32 | RFC 9846, IANA |
| MLKEM768 | 513 | 0x0201 | 1184 | 1088 | 32 | draft-ietf-tls-mlkem-11, IANA |
| MLKEM1024 | 514 | 0x0202 | 1568 | 1568 | 32 | draft-ietf-tls-mlkem-11, IANA |
| SecP256r1MLKEM768 | 4587 | 0x11eb | 1249 | 1153 | 64 | RFC 10024, IANA |
| X25519MLKEM768 | 4588 | 0x11ec | 1216 | 1120 | 64 | RFC 10024, IANA |
| SecP384r1MLKEM1024 | 4589 | 0x11ed | 1665 | 1665 | 80 | RFC 10024, IANA |

The client sends an ML-KEM encapsulation key. The server sends an ML-KEM ciphertext. Standalone ML-KEM uses each value directly as `key_exchange`; its 32-byte shared secret enters the TLS 1.3 key schedule in place of ECDHE.

For X25519MLKEM768, the client share is ML-KEM key then X25519 share, the server share is ML-KEM ciphertext then X25519 share, and the shared secret is ML-KEM secret then X25519 secret. RFC 10024 calls out this historical reverse ordering. For the P-256 and P-384 hybrids, ECDHE comes first in the client share, server share, and shared secret. NIST curve shares use uncompressed points. Every parsed part has an exact length check. ECDHE shares and ML-KEM encapsulation keys receive the validity checks specified by their underlying algorithms.

## Handshake rules used by the catalog

`supported_groups` is extension 10 and `key_share` is extension 51. A ServerHello group must match a client key share. A HelloRetryRequest can select an offered group that lacks a first-flight share; it cannot request a group already present in the first ClientHello key shares. A second HelloRetryRequest is rejected. Its transcript uses the synthetic `message_hash` construction from TLS 1.3 section 4.4.1. Its special random value is `cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c`.

TLS 1.3 binds both ClientHello and ServerHello to the Finished check. Altering a ClientHello in transit causes a transcript mismatch for an honest client and server. A successful classical handshake following a locally offered classical share is therefore a policy observation, even when the client also offered PQ. It is not proof that an attacker defeated TLS authentication.

For TLS 1.2 negotiation by a TLS 1.3 capable server, the last eight ServerHello random bytes are `44 4f 57 4e 47 52 44 01`. For TLS 1.1 or earlier they are `44 4f 57 4e 47 52 44 00`. The sentinel signals a version downgrade to a client that originally offered TLS 1.3. It does not, by itself, prohibit a deliberate TLS 1.2 connection. PSK resumption modes are `psk_ke` = 0 and `psk_dhe_ke` = 1; the former has no fresh key share and cannot provide fresh PQ key establishment.

Cipher suites and signature schemes use their RFC 9846 codepoints. The engine verifies certificate chains, CertificateVerify, Finished, and any resumed PSK binder before marking a handshake complete.
