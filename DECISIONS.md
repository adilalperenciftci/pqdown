# Decisions

## 2026-12-15

- Prefer IPv4 for the rustls example container's `localhost` lookup. On hosted runners its example client selected `::1` first and panicked on a refused connection while the responder was bound to `127.0.0.1`; keep certificate validation against `localhost`.
- Split weekly TLS client builds across five hosted runners after a combined runner hit its 20-minute timeout. Keep a 20-minute limit on each build group and merge their measured artifacts before committing the matrix.
- Check both arm64 release binaries on GitHub's native macOS and Windows runners. A local classical-only Go TLS listener supplies a verified X25519 handshake; the v0.3.0 dispatch passed on both runners before the v0.3.1 tag.
- Keep current TLS client rows under `results/live-clients` so saved client fixture rows retain their original dates. The weekly job builds current released rustls and wolfSSL, current BoringSSL source, and current signed Ubuntu packages; each client connects only to the local responder.
- Build the latest Dropbear release source for the weekly SSH row because the current Ubuntu package is 2025.89. Record C4 as not-supported when the P-384 hybrid is absent; the job still runs both variants and retains their observed status.

## 2026-12-14

- Commit valid failed A1 measurements before failing the weekly job. The matrix must show the current observed status instead of retaining an earlier pass when a tested version regresses.
- Show the existing Go ML-DSA-87 certificate-chain fixture for CNSA 2.0 TLS findings. A local rerun passed the policy with SecP384r1MLKEM1024; SSH keeps an explicit no-example message until a passing fixture exists.
- Add an Alpine OpenSSL A1 fixture to the weekly refresh. It records the installed OpenSSL version from a freshly built container and probes a loopback TLS listener with the same A1 test used for Go.
- Publish `v0` as a branch at the tested v0.3.0 action. Keep release tags immutable and move the branch only after a future action version passes its example workflow.
- Rewrite endpoint URIs to source-file locations only in the GitHub action. GitHub rejected `tls://` locations against a file checkout; the SARIF properties retain the endpoint and protocol.
- Dispatch the matrix workflow after the live job commits a changed row. A push made with `GITHUB_TOKEN` does not start another workflow by itself.
- Refresh one Go TLS A1 row from the current Go 1.27 container each week. Commit the tested version, UTC date and result; the Pages renderer reads only that committed row. Extend the live set after this job has passed end to end.
- Match full version tags in release workflows so the moving `v0` action ref does not create a second release or image.
- Keep the saved audit mode in the root action and add live target and target-file modes. Upload SARIF before returning the original audit status so policy failures remain visible in code scanning.
- Start fleet scans on loopback only unless the operator supplies an allowed CIDR. Resolve each name before probing and dial only checked addresses to keep DNS changes from expanding the scan scope.
- Reuse the existing audit probes and evaluate each inventory under the selected policies. The rate flag limits target starts; the per-target interval continues to limit connections within one audit.
- Publish the existing minimal Dockerfile to GHCR on version tags. Run `--version` from the built image before pushing it.
- Treat Windows TCP abort and reset errors as a client close in the TLS responder. Go exposes Winsock errors separately from its portable `syscall` constants; the R3 client tests now give the same result on Windows and Linux.
- The README quotes three local reports verbatim. Install from the tagged release now that v0.2.0 is published.
- The SSH transcript omits the public fixture fingerprint. Gitleaks excludes only the two historical README lines verified against the original commits. No file or rule is disabled.
- Keep saved audit reporting in a separate command. Reuse the audit page, exit codes and SARIF writer so a saved grade keeps its meaning.
- Match snapshots by exact target, protocol and dated policy. Keep missing or inconclusive observations out of the improvement count.
- Build the static matrix from the result tables. Link each cell to its committed source. Use the UTC commit date for rows without measurement times and label it on the page.
- Keep SSH expectation matches distinct from protocol judgments. Preserve observations and unsupported cases in the source tables.
- Publish only the generated index on the Pages branch. Run the same renderer twice in CI and compare bytes before retaining the weekly artifact.
- The root action consumes a saved audit. Preserve the exit status until SARIF upload finishes. Use a synthetic passing page in the example to avoid publishing test alerts.
- Keep the 0.1.0 TLS configurations in a separate archive on the matrix page. Read their recorded results directly from docs/matrix.md and skip cases the fixture did not select.
- Generate a link and an offline render command for each build. Reject ambiguous build IDs so links cannot combine results from different versions.
- Give only the publication job write access. It checks the served bytes even on unchanged runs so a failed deployment can recover without another commit.
- Wait two minutes before requesting a Pages build. The first publication triggered overlapping builds for d67cd9c and GitHub cancelled one.
