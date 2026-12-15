# Static compatibility matrix

Use Python 3.10 or later and a clean checkout with full Git history.
Run these commands at the repository root.

```sh
python -B tools/test_matrix.py
python tools/matrix.py > index.html
```

Open the HTML file locally. Expand a build to see the recorded cases. Each
date links to the source row at a fixed revision. The live TLS and SSH rows
supply UTC measurement dates. Saved rows without a test timestamp show when
the row entered Git. Rebuilding the page leaves those dates unchanged.

Each build includes a link and a command to render its saved rows in isolation.
For example, the alternating Go fixture has a single recorded case.

```sh
python tools/matrix.py --build archived-tls-fixtures-go-alternate-1-27-4 > build.html
```

The command reads the same checkout as the full page. It runs no network tests.

The generator reads [TLS clients](../results/tls-client-matrix.tsv),
[SSH clients](../results/client-matrix/summary.tsv) and [SSH rekey](../results/client-rekey/summary.tsv).
SSH match compares the expected and observed fixture behavior. An unsupported
case stays separate. The page preserves observations where the client continued.

Server rows come from [TLS](../results/tls-server-extra/summary.tsv),
[SSH](../results/server-extra/summary.tsv) and the [version comparison](../results/dropbear-comparison/summary.tsv).
The TLS driver versions come from the [fixture notes](../farm/tls-servers/README.md).
The renderer checks the TLS summary against the corresponding JSON files.
The archive reads fixture versions and results from the [older TLS table](matrix.md).
It skips unselected cells marked with a dash. Failures include policy decisions.

The [matrix workflow](../.github/workflows/matrix.yml) runs on relevant pushes
and on Mondays at 06:17 UTC. It renders the committed data twice and compares
the output. A separate job on main commits a changed index to `gh-pages`.
The job checks the served file against the artifact. It allows two minutes
for an automatic deployment before requesting a Pages build. A persistent
mismatch fails the job.

The [live TLS and SSH workflow](../.github/workflows/refresh.yml) pulls the current Go
1.27 and Alpine OpenSSL containers each Monday. It runs A1 against both TLS
servers on 127.0.0.1, then commits the measured versions, dates and statuses
when a row changes. The matrix workflow is dispatched after that commit.
Rows without a weekly label use saved results.
If A1 fails, the refresh commits the observed status, publishes the changed
page, then fails the job to flag the regression. Invalid or missing measurement
data stops the job before any result is committed.
Review the expected coverage in
`tools/test_matrix.py` when adding cases.

The same weekly job builds the current Ubuntu OpenSSH package and the latest
Dropbear release source in containers. It runs S1-S5 and C1-C4 against their
loopback servers. C4 is recorded as `not-supported` when a server lacks the
P-384 hybrid needed for that check. Each dated row retains the variant results
and a command to rerun the fixture.

Parallel 20-minute jobs build current released rustls and wolfSSL, current BoringSSL,
and signed Ubuntu packages for GnuTLS, Node.js, Python, curl, OpenSSL and
OpenJDK. A current Go client is built from the Go container. Each TLS client
runs eight cases against the local responder. The retained rows show the
tested build, date and outcome; a client can be inconclusive when the fixture
certificate fails its current validation rules. A final job merges the five
client artifacts and the three server tables before publishing. These 80 client
rows and the 20 live server rows are the weekly set.
