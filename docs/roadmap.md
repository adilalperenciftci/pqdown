# Roadmap

These items are outside version 0.2:

- ML-KEM input validation checks from FIPS 203, hybrid half-corruption, and key share reuse.
- Parser-stress probes for fragmentation, oversized certificate chains, and ML-DSA certificates.
- SSH exchanges for sntrup761x25519-sha512, mlkem768nistp256-sha256 and mlkem1024nistp384-sha384, and a tampered-KEXINIT check for SSH.
- A QUIC target adapter.
- A `serve` mode for testing client implementations.
- A library API, authentication-readiness report, and SARIF output.
- More server implementations and deployment configurations in the fixture farm.

The current package split keeps record codecs, group handling, handshake state, target transport, decisions, and reporting separate. A new transport should supply its own connection and protocol evidence. New checks should retain stable IDs and an explicit undecidable result.
