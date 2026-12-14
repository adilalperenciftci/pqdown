# Decisions

## 2026-12-14

- Treat Windows TCP abort and reset errors as a client close in the TLS responder. Go exposes Winsock errors separately from its portable `syscall` constants; the R3 client tests now give the same result on Windows and Linux.
- The README quotes three local reports verbatim. It uses the checkout as the install source while the repository has no release tag.
- The SSH transcript omits the public fixture fingerprint. Gitleaks excludes only the two historical README lines verified against the original commits. No file or rule is disabled.
