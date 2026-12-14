# Static compatibility matrix

Use Python 3.10 or later and a clean checkout with full Git history.
Run these commands at the repository root.

```sh
python -B tools/test_matrix.py
python tools/matrix.py > index.html
```

Open the HTML file locally. Expand a build to see the recorded cases. Each
date links to the source row at a fixed revision. The TLS server reports
supply UTC timestamps. Other rows show when the row entered Git. Rebuilding
the page leaves those dates unchanged.

The generator reads [TLS clients](../results/tls-client-matrix.tsv),
[SSH clients](../results/client-matrix/summary.tsv) and [SSH rekey](../results/client-rekey/summary.tsv).
SSH match compares the expected and observed fixture behavior. An unsupported
case stays separate. The page preserves observations where the client continued.

Server rows come from [TLS](../results/tls-server-extra/summary.tsv),
[SSH](../results/server-extra/summary.tsv) and the [version comparison](../results/dropbear-comparison/summary.tsv).
The TLS driver versions come from the [fixture notes](../farm/tls-servers/README.md).
The renderer checks the TLS summary against the corresponding JSON files.
The [older TLS fixture table](matrix.md) remains separate.

The weekly job rebuilds the page from committed data. It does not install new
client versions or refresh measurements. Review the expected coverage in
`tools/test_matrix.py` when adding cases.
