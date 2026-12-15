# Roadmap

- Extend the weekly live matrix beyond Go and OpenSSL TLS A1 and the OpenSSH and Dropbear SSH server checks to the remaining recorded client and server builds. Keep each result tied to the tested version, UTC date and a container rerun command. The current saved rows stay on the site until each driver is repeatable in CI.
- Run the macOS arm64 and Windows arm64 release binaries on native systems. The release checks currently verify their SHA-256 values; Windows amd64, Linux amd64 and Linux arm64 have runtime checks.
- Fill the remaining s2n-tls cells and SSH R2 client cases after the fixture drivers produce decisive traces. Keep absent measurements marked as such.
- Add a farm-tested CNSA 2.0 SSH configuration recipe when an SSH fixture completes the required key exchange and authentication checks. The TLS report now cites the passing Go certificate-chain fixture.
