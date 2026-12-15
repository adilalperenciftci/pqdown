# Fleet scans

`pqdown scan --targets FILE` reads one `host:port` per line. Blank lines and lines
starting with `#` are ignored. The command resolves each host once, validates
the resolved addresses against the allowed ranges, then connects to those
addresses. Loopback is allowed by default. Add an owned container or private
network with `--allow-cidr`. A target outside the allowed ranges stops the run
before any handshake starts.

The command prints an authorization reminder to stderr. Use it only for systems
you own or are permitted to assess. It does not run conformance mutations.
`--concurrency` bounds simultaneous targets from 1 to 32. `--rate` bounds target
starts from 1 to 100 per second. `--interval` spaces connections within each
target. `--timeout` is the deadline for each connection.

The default policies are `baseline`, `nsa-2026-12`, and `cnsa-2.0`. Use
`--policies baseline` or a comma-separated subset. The scan probes each endpoint
once, then evaluates the inventory under each selected policy. No policy source
text or URL is changed. JSON contains the individual audit pages and policy
counts. SARIF contains current findings. HTML is a single file with inline CSS;
it needs no JavaScript or network access. Configuration examples come from the
checked-in farm recipes. When no example applies, the report says so.
For CNSA 2.0 TLS findings, the Go certificate-chain fixture is the tested
example: a TLS 1.3 server with SecP384r1MLKEM1024 and ML-DSA-87 leaf and
intermediate keys. The [fixture setup](../farm/auditcert/README.md) runs it on
loopback and verifies a passing audit with a local trust root. No tested CNSA
2.0 SSH configuration is recorded.

Write a JSON snapshot, then compare another scan with it:

```sh
pqdown scan --targets targets.txt --format json > previous.json
pqdown scan --targets targets.txt --format html --baseline previous.json > changes.html
```

The comparison labels each target and policy as improved, regressed, unchanged,
unresolved, added or removed. Inconclusive observations do not count as an
improvement. The baseline can be a prior scan JSON file or an audit page array.
SARIF does not include comparisons. Exit status is 0 when all pages pass or are
mixed, 1 when any page fails, and 2 for invalid input or an inconclusive page.
All selected policies are evaluated even if one fails.

## Local 500-target check

The fixture serves 500 separate TLS ports in one container. These commands run
from the repository root on a machine with Docker and a POSIX shell:

```sh
docker network create pqdown-scan-net
docker build -t pqdown-scan-server -f farm/scan500/Dockerfile .
docker run -d --name pqdown-scan-server --network pqdown-scan-net pqdown-scan-server
ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' pqdown-scan-server)
for port in $(seq 10000 10499); do printf '%s:%s\n' "$ip" "$port"; done > targets.txt
docker build -t pqdown-scan .
docker run --rm --name pqdown-scan-client --network pqdown-scan-net \
  -v "$PWD/targets.txt:/targets:ro" pqdown-scan scan --targets /targets \
  --allow-cidr "$ip/32" --insecure --concurrency 32 --rate 100 \
  --timeout 1s --interval 0 --format json > scan.json
```

The measured run used the main source before the v0.3.1 tag with Go 1.27.4
images on a local Docker bridge. It took 7.696 seconds wall time. A shell in
the scanner container sampled the scan process's `/proc/PID/status` `VmHWM`
every 50 ms; the largest value was 70,728 KiB (69.07 MiB). After the scan
process exited, the same container reported `memory.peak` of 71,413,760 bytes
(68.11 MiB). The result contained 1,500 pages: 1,000 pass, 500 fail, and no
inconclusive pages. Exit status 1 was expected for the CNSA 2.0 policy. The
wall time excludes image builds. `VmHWM` is the process RSS high-water mark;
the cgroup peak includes the shell and container memory accounting.
