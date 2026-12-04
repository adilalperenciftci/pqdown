# Roadmap

These items are outside version 0.1:

- ML-KEM input validation checks from FIPS 203, hybrid half-corruption, and key share reuse.
- Parser-stress probes for fragmentation, oversized certificate chains, and ML-DSA certificates.
- SSH and QUIC target adapters.
- A `serve` mode for testing client implementations.
- A library API, authentication-readiness report, and SARIF output.
- More server implementations and deployment configurations in the fixture farm.

The current package split keeps record codecs, group handling, handshake state, target transport, decisions, and reporting separate. A new transport should supply its own connection and protocol evidence. New checks should retain stable IDs and an explicit undecidable result.
