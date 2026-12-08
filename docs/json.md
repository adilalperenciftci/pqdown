# JSON fields

TLS and SSH check reports retain `schema_version: "1"`. The common fields are `tool_version`, `target`, `time`, `results`, `grade`, and optional certificate or host key notes. Each result has an ID, status, rule, specification, reason, reproduction command, and attempts.

The attempt fields `shares`, `used_hrr`, `resumed`, and `ticket_captured` describe TLS only. They remain present with empty or false values in SSH JSON to preserve schema 1. For SSH, use `offered`, `selected`, `verified`, and the result reason. `verified` means the exchange hash signature checked against the presented host key; identity is pinned only when `--host-key` was supplied.

Audit JSON is a separate one-page document with `schema_version: "1"`, `inventory`, `findings`, and `remediation`. With `--targets`, the top level is an array of pages. SARIF 2.1.0 is available with `--sarif`.

Conformance JSON is a separate document with `schema_version: "1"` and a `results` array. Each row names its check, group, variant, status, source URL, reason, sent ClientHello hex, received ServerHello hex when present, and whether an encrypted flight was observed. These probes are opt-in.
