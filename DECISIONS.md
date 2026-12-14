# Decisions

## 2026-12-14

- The README quotes three local reports verbatim. It uses the checkout as the install source while the repository has no release tag.
- The SSH transcript omits the public fixture fingerprint. Gitleaks excludes only the two historical README lines verified against the original commits. No file or rule is disabled.
- Keep saved audit reporting in a separate command. Reuse the audit page, exit codes and SARIF writer so a saved grade keeps its meaning.
- Match snapshots by exact target, protocol and dated policy. Keep missing or inconclusive observations out of the improvement count.
- Build the static matrix from the result tables. Link each cell to its committed source. Use the UTC commit date for rows without measurement times and label it on the page.
- Keep SSH expectation matches distinct from protocol judgments. Preserve observations and unsupported cases in the source tables.
- Publish only the generated index on the Pages branch. Run the same renderer twice in CI and compare bytes before retaining the weekly artifact.
- The root action consumes a saved audit. Preserve the exit status until SARIF upload finishes. Use a synthetic passing page in the example to avoid publishing test alerts.
