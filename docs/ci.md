# Continuous integration

## Saved audit action

The [root action](../action.yml) reads `pqdown.json` from the workspace on a Linux runner.
Use trusted audit files. The action reads the grade in each page and uploads
current findings to GitHub code scanning. Review the contents before uploading.
Use `with.audit-file` for another path. The input can be a page or an array.

Give the job `contents: read`, `actions: read` and `security-events: write`.
After checkout and preparation of the JSON file, add this step.

```yaml
- uses: adilalperenciftci/pqdown@main
```

Pin a reviewed commit for repeatable runs. A failure or an inconclusive page
fails the job after upload. Invalid input stops the job before upload.
The [example workflow](../.github/workflows/report.yml) uses a synthetic passing
page and the local checkout. This action makes no connections to audit targets.

## Repository checks

Run `go build ./...`, `go test ./... -race`, `go vet ./...`, `staticcheck ./...`, and `govulncheck ./...` after a change. The repository workflow builds and checks the Go packages without starting network targets. Parser fuzz tests can be run with `go test ./internal/wire -fuzz Fuzz -fuzztime 1m` in a dedicated job.

The container farm uses only servers started by the operator. Build images from the pinned Dockerfiles, start the fixture configurations, and run `farm/run.sh BINARY CERT_DIRECTORY OUTPUT_DIRECTORY`. Its `fixtures.tsv` file maps each local port to a certificate, selected tests, and policy mode. `farm/summarize.py` prints a per-test status table; exit codes for individual fixtures are in `exits.tsv`. Keep certificates and private keys outside the repository.

The release workflow builds static `CGO_ENABLED=0` binaries for Linux, macOS and Windows on amd64 and arm64, then writes SHA-256 checksums and an SPDX SBOM. It is a template for a future tagged release and has not been executed by this project. Review the tag, toolchain, dependencies and repository permissions before enabling it.

The JSON schema version is `1`. It includes `tool_version`, `spec_versions`, `target`, UTC `time`, `results`, and `grade`. Every result has `id`, `status`, `summary`, `rule`, `spec`, `reproduce`, and `attempts`; insecure runs also include `certificate_note`. Each attempt records offered groups, sent shares, the selected group where verified, HRR and resumption flags, and full wire events. Ticket and PSK bytes are redacted; their SHA-256 hashes permit matching without exposing them. The default human report contains the verdict table, grade, reasons and reproduction commands. `--verbose` adds handshake evidence and shows at most 64 bytes per hex field.
