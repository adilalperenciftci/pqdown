# Roadmap

Remaining work after the v0.2 code:

- More independent TLS implementations in the conformance farm.
- More SSH conformance checks beyond the changed KEXINIT transcript check.
- SSH exchanges for sntrup761x25519-sha512, mlkem768nistp256-sha256 and mlkem1024nistp384-sha384.
- Parser-stress probes for fragmentation and oversized certificate chains.
- A QUIC target adapter.
- TLS client coverage for alternate key-share layouts and browser trust stores beyond the temporary lab root or leaf-key pin.
- SSH response checks for changed ML-KEM ciphertext key confirmation, unoffered method negotiation, and host-key continuity across repeated exchanges.
- Additional SSH and TLS client implementations and server fixtures.
- A library API.
- More server implementations and deployment configurations in the fixture farm.

The current package split keeps record codecs, group handling, handshake state, target transport, decisions, and reporting separate. A new transport should supply its own connection and protocol evidence. New checks should retain stable IDs and an explicit undecidable result.
