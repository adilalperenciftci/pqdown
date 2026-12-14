# Decisions

## 2026-12-14

- Treat Windows TCP abort and reset errors as a client close in the TLS responder. Go exposes Winsock errors separately from its portable `syscall` constants; the R3 client tests now give the same result on Windows and Linux.
- The README quotes three local reports verbatim. It uses the checkout as the install source while the repository has no release tag.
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
