# Continuous integration

## Audit action

The [root action](../action.yml) reads `pqdown.json` from the workspace when
it exists. Otherwise it scans `pqdown-targets.txt`, one authorized `host:port`
per line. Set `target` to audit one endpoint directly. The `policy` and
`ca-file` inputs apply to live TLS audits. `allow-cidr` adds an authorized
network beyond loopback for a file scan. The action uploads current findings
to GitHub code scanning, then returns the audit exit code. Review saved audit
contents before uploading them.
For code scanning, findings point to the target or audit file in the caller's
workspace. The endpoint and protocol remain in each finding's properties.

Give the job `contents: read`, `actions: read` and `security-events: write`.
After checkout and preparation of `pqdown-targets.txt` or `pqdown.json`, add
this step.

```yaml
- uses: adilalperenciftci/pqdown@v0
```

Pin a reviewed commit for repeatable runs. A failure or an inconclusive page
fails the job after upload. Invalid input stops the job before upload.
The [example workflow](../.github/workflows/report.yml) starts a TLS fixture
bound to 127.0.0.1 and scans its target file with a verified local root
certificate.

## Repository checks

Run `go build ./...`, `go test ./... -race`, `go vet ./...`, `staticcheck ./...`, and `govulncheck ./...` after a change. The repository workflow builds and checks the Go packages without starting network targets. Parser fuzz tests can be run with `go test ./internal/wire -fuzz Fuzz -fuzztime 1m` in a dedicated job.

The container farm uses only servers started by the operator. Build images from the pinned Dockerfiles, start the fixture configurations, and run `farm/run.sh BINARY CERT_DIRECTORY OUTPUT_DIRECTORY`. Its `fixtures.tsv` file maps each local port to a certificate, selected tests, and policy mode. `farm/summarize.py` prints a per-test status table; exit codes for individual fixtures are in `exits.tsv`. Keep certificates and private keys outside the repository.

The release workflow built v0.2.0 binaries for Linux, macOS and Windows on amd64 and arm64, then wrote SHA-256 checksums and an SPDX SBOM. The container workflow builds and checks the root Dockerfile before pushing a version tag to GHCR.

The JSON schema version is `1`. It includes `tool_version`, `spec_versions`, `target`, UTC `time`, `results`, and `grade`. Every result has `id`, `status`, `summary`, `rule`, `spec`, `reproduce`, and `attempts`; insecure runs also include `certificate_note`. Each attempt records offered groups, sent shares, the selected group where verified, HRR and resumption flags, and full wire events. Ticket and PSK bytes are redacted; their SHA-256 hashes permit matching without exposing them. The default human report contains the verdict table, grade, reasons and reproduction commands. `--verbose` adds handshake evidence and shows at most 64 bytes per hex field.
