# Design

`pqdown tls host:port` runs a bounded sequence of TLS 1.3 handshakes against one address. It sends a notice that tests require authorization. The target adapter resolves one endpoint, sets a per-connection deadline, and spaces connections by default. There is no target expansion or application-data inspection.

## Components

| Package | Responsibility |
| --- | --- |
| `internal/wire` | TLS record and handshake message codecs, bounded readers, extension lists, raw byte preservation. |
| `internal/groups` | Named-group constants, classical ECDHE and ML-KEM key share creation and validation. |
| `internal/handshake` | Client state machine, transcript, key schedule, AEAD records, certificate and Finished verification, HRR, PSK tickets. |
| `internal/target` | One TCP target, DNS resolution, deadlines, rate control, custom trust roots. |
| `internal/intercept` | In-process relay that edits one permitted handshake flight while retaining both raw byte streams. |
| `internal/catalog` | Stable test IDs, fixture-independent decisions, specification references, explanation text. |
| `internal/report` | Human and versioned JSON rendering, grade and exit-code calculation. |
| `cmd/pqdown` | CLI argument parsing and command dispatch. |

The codecs preserve exact wire bytes for evidence and transcript hashing. A test can build a ClientHello as an ordered extension list and edit, omit, duplicate, reorder, or replace a field. The production path uses normal encoders, SNI for DNS targets, and ALPN values `h2` and `http/1.1`. The probe path uses explicit mutations. Parsers impose record, handshake, extension, certificate, and total-flight size limits before allocating memory.

## Client state machine

`start -> client_hello -> server_hello_or_hrr -> [second_client_hello] -> server_hello -> encrypted_extensions -> [certificate_request] -> certificate -> certificate_verify -> finished -> client_finished -> [new_session_ticket] -> complete`.

An alert, malformed message, failed authentication, timeout, or forbidden transition ends the attempt with a typed error. A handshake is `complete` only after the server certificate chain, CertificateVerify signature, and server Finished have been verified, and the client Finished has been sent. PSK resumption sends a binder derived from the ticket secret and verifies the server Finished; certificate messages are absent on a resumed handshake. Application data is outside the test scope.

Each cipher suite selects its hash and AEAD. The TLS 1.3 HKDF labels, early secret, handshake secret, traffic secrets, key and IV derivation, nonce sequence, and transcript are implemented here with standard cryptographic primitives. The transcript includes both actual ClientHello messages and the `message_hash` construction after HRR. The group package hands the key schedule a byte string with the exact order specified for that group. Certificate validation uses the platform trust store or explicit test roots. `--insecure` skips the certificate chain check while retaining handshake signature and Finished verification; each result and the grade disclose that choice.

## Test execution and decisions

Each test returns a stable ID, spec reference, status, exact rule, evidence with sent and received handshake bytes, and a reproduction command. Statuses are `pass`, `fail`, `warn`, `info`, `not-applicable`, and `error`. `not-applicable` requires a named unmet precondition; `error` requires the concrete failed operation. A status never follows from a missing reply alone when a timeout or parsing error could explain it.

A1 probes one group per connection. A2 offers PQ and classical shares together. A3 offers PQ in `supported_groups` with a classical first-flight share. A4 repeats the same offer and records any preference change. A5 compares first-flight and HRR paths. The default verdicts distinguish server capability from policy. `--require-pq` makes any verified classical-only completion a failure. A classical group selected from a client offer is a policy failure under that flag. TLS permits that choice when the client offered it.

The relay in B1 forwards between the local client engine and the chosen server and edits only ClientHello group extensions. It logs the original bytes, edited bytes, server reply, and the client authentication result. If the server takes the classical path, an honest client's transcript check must still reject the changed flight. B2 tests HRR acceptance rules in the client state machine with controlled relay messages. B3 tests selected-group validation and records the normal server selection without applying policy. B4 uses a ticket from a completed PQ handshake and separately offers `psk_ke` and `psk_dhe_ke` without PQ shares. B5 negotiates TLS 1.2 and checks the ServerHello sentinel with an original TLS 1.3 offer. B6 applies the local policy to verified TLS 1.3, resumption, and TLS 1.2 paths.

The JSON schema carries the tool version, source specification versions, target, UTC time, per-attempt transcript summaries, test results, and overall grade. Raw evidence is hex encoded; ticket and PSK bytes are redacted and identified by hash. The default human report shows the table, grade, one reason line and a reproduction command for each non-passing result. `--verbose` shows bounded attempt details and at most 64 bytes of each hex field. Human output uses the same result objects, so the two formats cannot disagree on verdicts. Exit code 0 means no `fail` or `error`; 1 means any `fail` without an `error`; 2 means invalid usage, a connection setup failure, or an undecidable test. Tests with `error` remain visible and cannot silently become `pass`.

## Extension points

The target adapter isolates dialing and transport, so a later QUIC or SSH adapter can reuse the catalog and reporters where the protocol rules match. Group registration isolates future KEMs. A later `serve` command can reuse codecs and the state machine transitions with a server role. Parser fuzz targets operate on the codecs with bounded input. The fixture farm runs several server configurations and includes intentionally altered fixtures to exercise both sides of every rule.
