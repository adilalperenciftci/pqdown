# Saved audit reports

Build from the repository root with Go 1.27 or newer.

```sh
go install ./cmd/pqreport
pqreport current.json > report.html
pqreport --baseline previous.json current.json > changes.html
pqreport --format json current.json more.json > summary.json
pqreport --format sarif current.json > findings.sarif
```

Supply one [audit page or an array of pages](json.md) per file. Use distinct output paths.
The command reads local files. It never contacts the listed hosts. HTML works offline
with JavaScript disabled. Keep reports private. They can contain internal names.

The summary counts the grades recorded for each policy name and date. The details
preserve findings and any configuration examples in the input. Check the recorded
server version before adapting an example. A passing policy may permit classical fallback.

Comparisons match the exact target, protocol, policy name and policy date.
A changed policy date produces a missing record and a new record. Duplicate
keys in the same snapshot are errors. Grades run from fail through mixed to pass.
A change involving an inconclusive result stays unresolved. Missing records never
count as improvements.

JSON contains `policies`, `rows` and, when needed, `removed`. Use the original audit
files for subsequent comparisons. SARIF uses the existing audit writer and contains
current findings only. It rejects `--baseline`.

The exit code reflects the current files. Pass and mixed return 0. A failure
returns 1. An inconclusive page or an input or output error returns 2.
The highest code wins. A completed report can have a nonzero exit code.
