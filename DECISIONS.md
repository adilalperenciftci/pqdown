# Decisions

## 2026-12-14

- The README quotes three local reports verbatim. It uses the checkout as the install source while the repository has no release tag.
- The SSH transcript omits the public fixture fingerprint. Gitleaks excludes only the two historical README lines verified against the original commits. No file or rule is disabled.
- Keep saved audit reporting in a separate command. Reuse the audit page, exit codes and SARIF writer so a saved grade keeps its meaning.
- Match snapshots by exact target, protocol and dated policy. Keep missing or inconclusive observations out of the improvement count.
