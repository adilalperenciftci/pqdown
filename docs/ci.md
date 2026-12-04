# Continuous integration

Run `go build ./...`, `go test ./... -race`, `go vet ./...`, `staticcheck ./...`, and `govulncheck ./...` after a change. The repository workflow builds and checks the Go packages without starting network targets. Parser fuzz tests can be run with `go test ./internal/wire -fuzz Fuzz -fuzztime 1m` in a dedicated job.

The container farm uses only servers started by the operator. Build images from the pinned Dockerfiles, start the fixture configurations, and run `farm/run.sh BINARY CERT_DIRECTORY OUTPUT_DIRECTORY`. Its `fixtures.tsv` file maps each local port to a certificate, selected tests, and policy mode. `farm/summarize.py` prints a per-test status table; exit codes for individual fixtures are in `exits.tsv`. Keep certificates and private keys outside the repository.

The release workflow builds static `CGO_ENABLED=0` binaries for Linux, macOS and Windows on amd64 and arm64, then writes SHA-256 checksums and an SPDX SBOM. It is a template for a future tagged release and has not been executed by this project. Review the tag, toolchain, dependencies and repository permissions before enabling it.

The JSON schema version is `1`. It includes `tool_version`, `spec_versions`, `target`, UTC `time`, `results`, and `grade`. Every result has `id`, `status`, `summary`, `rule`, `spec`, `reproduce`, and `attempts`. Each attempt records offered groups, sent shares, the selected group where verified, HRR and resumption flags, and wire events. Ticket and PSK bytes are redacted; their SHA-256 hashes permit matching without exposing them.
