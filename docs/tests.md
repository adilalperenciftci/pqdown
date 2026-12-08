# Test catalog

Each result includes a stable ID, exact decision rule, specification reference, reproduction command and the sent and received handshake bytes. A verified handshake includes handshake signature and Finished checks; the certificate chain is also checked unless `--insecure` is set. `error` means the test could not decide; `not-applicable` names a missing precondition.

## A1: accepted groups

One verified handshake is attempted per classical, ML-KEM and hybrid group. It passes if at least one PQ group completes. With `--require-pq`, no accepted PQ group fails; otherwise it warns. A transport or parsing error is undecidable. References: RFC 9846 sections 4.3.7-4.3.8, RFC 10024 section 4, draft-ietf-tls-mlkem-11 section 4.

## A2: mixed offer

PQ and classical shares are offered together. A verified PQ choice passes. A verified classical choice warns. B6 applies the required-PQ policy. References: RFC 9846 section 4.3.8; RFC 10024 section 4.

## A3: PQ listed without a first-flight PQ share

The first ClientHello lists PQ groups but sends only an X25519 share. A PQ HelloRetryRequest followed by a verified PQ completion passes. A verified classical completion warns. References: RFC 9846 sections 4.1.4 and 4.3.8.

## A4: preference consistency

Three connections send the same mixed offer. The same verified selection three times passes. A changed selection fails this consistency check. Load balancing or intentional randomization may explain the change; investigate the deployment before treating it as a security defect. Reference: RFC 9846 section 4.3.8.

## A5: first flight and HRR

For each PQ group accepted directly, a second attempt offers that group with only an X25519 first-flight share. PQ selection through HRR passes. Classical completion warns. No direct PQ acceptance makes this check `not-applicable`. References: RFC 9846 sections 4.1.4 and 4.3.8; RFC 10024 section 4.

## B1: edited ClientHello

The local relay removes PQ groups and shares before forwarding the hello. If the server chooses a classical share, the original client must reject the changed transcript during TLS authentication. That rejection passes; an authenticated completion fails. A server alert makes the case `not-applicable`. Reference: RFC 9846 sections 4.4.1, 4.4.4 and 7.1.

## B2: HelloRetryRequest controls

Four controlled sequences test a forged classical selection, a request for a share already sent, a replayed HRR, and a second HRR. Authenticated completion after an altered sequence fails. Expected authentication or state-machine rejection passes. A server without the needed classical path makes the forged-classical subcase `not-applicable`. References: RFC 9846 sections 4.1.4 and 4.4.1.

## B3: selected-group consistency

A local relay changes the ServerHello group to one the client did not offer. The client must reject it. A normal mixed offer records the server's real selection. B3 passes when the forged selection is rejected, including on classical-only servers. References: RFC 9846 sections 4.3.7 and 4.3.8.

## B4: resumption without fresh PQ

A ticket from a verified PQ session is used with `psk_ke` and `psk_dhe_ke`, with no PQ share. No completion without fresh PQ passes. A completed classical or share-free connection warns. B6 applies the required-PQ policy to that completed path. Missing ticket makes the test `not-applicable`. TLS permits some resumption paths. References: RFC 9846 sections 4.3.9, 4.3.11, 4.6.1 and 7.1.

## B5: TLS 1.2 fallback

The test attempts a fully verified TLS 1.2 connection and checks the downgrade marker in ServerHello.random, then confirms TLS 1.3 capability. A server that rejects TLS 1.2 passes. Acceptance with the marker warns. B6 applies the required-PQ policy. Acceptance without the marker fails the protocol check. References: RFC 9846 section 4.1.3 and Appendix D.

## B6: local PQ policy

The tool applies `--require-pq` to verified TLS 1.3, TLS 1.2 and resumption paths. A path without fresh PQ key exchange fails under the flag. Without the flag, the result is informational. A1 capability evidence is required to decide. Selecting only B6 still runs the needed A1, B4 and B5 probes; their separate rows remain hidden. Reference: RFC 9846 sections 4.3.7 and 4.3.8.

## SSH checks

`pqdown ssh` speaks only the unencrypted part of the SSH transport: version exchange, KEXINIT and one key exchange round. A verified exchange means the server's signature over the exchange hash checked against the host key it presented. SSH has no certificate chain here, so identity rests on `--host-key`; without it every report carries the note `host key not pinned`. Supported host key types are ssh-ed25519, ecdsa-sha2-nistp256 and RSA with rsa-sha2-256 or rsa-sha2-512.

## S1: advertised key exchange algorithms

The server's KEXINIT is read and its key exchange list is split into algorithms with a post-quantum KEM and classical ones. At least one PQ algorithm passes. None warns, or fails with `--require-pq`. References: RFC 4253 section 7; draft-ietf-sshm-mlkem-hybrid-kex.

## S2: verified PQ key exchange

The client offers only `mlkem768x25519-sha256` and completes it. A verified exchange passes. An advertised algorithm that does not complete or whose signature does not verify fails. A server that does not advertise it is `not-applicable`, and other advertised PQ algorithms are named as not exercised. Reference: draft-ietf-sshm-mlkem-hybrid-kex.

## S3: classical-only client

The client offers only `curve25519-sha256`. A verified classical exchange warns, or fails with `--require-pq`. A server that closes the connection because nothing matches passes; OpenSSH and Go close without SSH_MSG_DISCONNECT, so a plain close after the offer counts. If curve25519 is refused while other classical algorithms are advertised, the result warns and names them as not exercised. References: RFC 4253 section 7.1; RFC 8731.

## S4: strict key exchange

The server's KEXINIT is checked for `kex-strict-s-v00@openssh.com`, the countermeasure to the Terrapin prefix truncation attack (CVE-2023-48795). Present passes, absent warns. Exposure without it depends on the negotiated cipher and MAC, which this check does not negotiate. Reference: OpenSSH PROTOCOL section 1.9.

## S5: changed KEXINIT transcript

A normal classical exchange must verify first. A loopback relay then removes the PQ name from a second client's KEXINIT before forwarding it, while the client retains the original bytes for the exchange hash. On a server supporting both named methods, the server chooses the classical method and signs the hash of the bytes it received. A signature mismatch against the client's original bytes passes; a verified signature fails. A server without both methods is `not-applicable`. The check detects changed handshake bytes even without a pin, but only a trusted `--host-key` pin establishes server identity. Reference: RFC 4253 section 8.

## Audit and conformance

`pqdown audit` inventories accepted groups, presented TLS certificates, verified TLS handshake signatures, accepted TLS signature schemes, SSH host key types, and protocol fallback. It compares observations with the selected data-file policy. The default `baseline` policy shows NSA December 2026 inventory observations as information because the affected algorithm was not confirmed. The fixture farm checks one page for each TLS and SSH fixture under each policy; it also covers chains with RSA, P-256, P-384, Ed25519 and ML-DSA keys in different positions.

`pqdown conformance tls` requires an explicit `--tests` list. [conformance.md](conformance.md) gives each input rule, wire verdict, fixture configuration, and the measured table. C5 and C6 are `unspecified` because RFC 8446 allows server-side rejection without requiring it. C7 changes the retry ClientHello; the client's behavior is constrained, but server-side rejection is not explicit, so its observed response is also `unspecified`. C8 reuses TLS B1 in the farm.
