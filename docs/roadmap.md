# Roadmap

Remaining work after the v0.2 code:

- TLS conformance coverage for a changed second ClientHello after HelloRetryRequest, and more independent TLS implementations.
- More SSH conformance checks beyond the changed KEXINIT transcript check.
- SSH exchanges for sntrup761x25519-sha512, mlkem768nistp256-sha256 and mlkem1024nistp384-sha384.
- Parser-stress probes for fragmentation and oversized certificate chains.
- A QUIC target adapter.
- A `serve` mode for testing client implementations.
- A library API.
- More server implementations and deployment configurations in the fixture farm.

The current package split keeps record codecs, group handling, handshake state, target transport, decisions, and reporting separate. A new transport should supply its own connection and protocol evidence. New checks should retain stable IDs and an explicit undecidable result.
