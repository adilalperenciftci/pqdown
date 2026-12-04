# Test catalog

Each result includes a stable ID, exact decision rule, specification reference, reproduction command and the sent and received handshake bytes. A verified handshake includes certificate and Finished checks. `error` means the test could not decide; `not-applicable` names a missing precondition.

## A1: accepted groups

One verified handshake is attempted per classical, ML-KEM and hybrid group. It passes if at least one PQ group completes. With `--require-pq`, no accepted PQ group fails; otherwise it warns. A transport or parsing error is undecidable. References: RFC 9846 sections 4.3.7-4.3.8, RFC 10024 section 4, draft-ietf-tls-mlkem-11 section 4.

## A2: mixed offer

PQ and classical shares are offered together. A verified PQ choice passes. A verified classical choice warns, or fails under `--require-pq`. References: RFC 9846 section 4.3.8; RFC 10024 section 4.

## A3: PQ listed without a first-flight PQ share

The first ClientHello lists PQ groups but sends only an X25519 share. A PQ HelloRetryRequest followed by a verified PQ completion passes. A verified classical completion warns, or fails under `--require-pq`. References: RFC 9846 sections 4.1.4 and 4.3.8.

## A4: preference consistency

Three connections send the same mixed offer. The same verified selection three times passes. A changed selection fails this consistency check. Load balancing or intentional randomization may explain the change; investigate the deployment before treating it as a security defect. Reference: RFC 9846 section 4.3.8.

## A5: first flight and HRR

For each PQ group accepted directly, a second attempt offers that group with only an X25519 first-flight share. PQ selection through HRR passes. Classical completion warns, or fails under `--require-pq`. No direct PQ acceptance makes this check `not-applicable`. References: RFC 9846 sections 4.1.4 and 4.3.8; RFC 10024 section 4.

## B1: edited ClientHello

The local relay removes PQ groups and shares before forwarding the hello. If the server chooses a classical share, the original client must reject the changed transcript during TLS authentication. That rejection passes; an authenticated completion fails. A server alert makes the case `not-applicable`. Reference: RFC 9846 sections 4.4.1, 4.4.4 and 7.1.

## B2: HelloRetryRequest controls

Four controlled sequences test a forged classical selection, a request for a share already sent, a replayed HRR, and a second HRR. Authenticated completion after an altered sequence fails. Expected authentication or state-machine rejection passes. A server without the needed classical path makes the forged-classical subcase `not-applicable`. References: RFC 9846 sections 4.1.4 and 4.4.1.

## B3: selected-group consistency

A local relay changes the ServerHello group to one the client did not offer. The client must reject it. A normal mixed offer then records the server's real selection; a classical choice is a policy failure under `--require-pq`. References: RFC 9846 sections 4.3.7 and 4.3.8.

## B4: resumption without fresh PQ

A ticket from a verified PQ session is used with `psk_ke` and `psk_dhe_ke`, with no PQ share. No completion without fresh PQ passes. A completed classical or share-free connection warns, or fails under `--require-pq`. Missing ticket makes the test `not-applicable`. TLS permits some resumption paths; this is a fresh-key policy check. References: RFC 9846 sections 4.3.9, 4.3.11, 4.6.1 and 7.1.

## B5: TLS 1.2 fallback

The test attempts a fully verified TLS 1.2 connection and checks the downgrade marker in ServerHello.random, then confirms TLS 1.3 capability. A server that rejects TLS 1.2 passes. Acceptance with the marker warns, or fails under `--require-pq`. Acceptance without the marker fails the protocol check. References: RFC 9846 section 4.1.3 and Appendix D.

## B6: local PQ policy

The tool applies `--require-pq` to completed handshakes. Any verified classical-only completion fails. Without that flag, the result is informational. A1 capability evidence is required to decide. Reference: RFC 9846 sections 4.3.7 and 4.3.8.
