# Verification

Captured on 2026-12-04 from the release source and the pinned self-hosted fixture containers. The three full farm tables were identical. A `-` means the fixture selected only A4. A failing fixture returns exit 1 by design; the farm runner itself completed successfully. The Git log was captured before this verification file was committed, so the final commit appears in the archive's live history.

## Build

```text
$ go build ./...
exit=0
```

## Race tests

```text
$ go test ./... -race
?   	github.com/adilalperenciftci/pqdown/cmd/pqdown	[no test files]
?   	github.com/adilalperenciftci/pqdown/farm/go-server	[no test files]
ok  	github.com/adilalperenciftci/pqdown/internal/catalog	1.020s
ok  	github.com/adilalperenciftci/pqdown/internal/groups	1.078s
ok  	github.com/adilalperenciftci/pqdown/internal/handshake	1.452s
ok  	github.com/adilalperenciftci/pqdown/internal/intercept	1.021s
ok  	github.com/adilalperenciftci/pqdown/internal/report	1.020s
?   	github.com/adilalperenciftci/pqdown/internal/target	[no test files]
ok  	github.com/adilalperenciftci/pqdown/internal/wire	1.019s
exit=0
```

## Vet

```text
$ go vet ./...
exit=0
```

## Full farm run 1

```text
$ farm/run.sh BINARY CERT_DIRECTORY OUTPUT_DIRECTORY
fixture	A1	A2	A3	A4	A5	B1	B2	B3	B4	B5	B6	grade	exit
go-pq	pass	pass	pass	pass	pass	pass	pass	pass	warn	pass	info	mixed	0
go-pq-strict	pass	pass	pass	pass	pass	pass	pass	pass	fail	pass	fail	fail	1
go-classic	fail	fail	fail	pass	not-applicable	pass	pass	fail	not-applicable	pass	fail	fail	1
go-only	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0
go-alternate	-	-	-	fail	-	-	-	-	-	-	-	fail	1
go-noresumption	pass	pass	pass	pass	pass	pass	pass	pass	not-applicable	pass	info	pass	0
go-tls12	pass	pass	pass	pass	pass	pass	pass	pass	fail	fail	fail	fail	1
openssl-pq	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0
openssl-classic	fail	fail	fail	pass	not-applicable	pass	pass	fail	not-applicable	pass	fail	fail	1
openssl-allowed	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0
openssl-tls12	pass	pass	fail	pass	fail	pass	pass	pass	fail	fail	fail	fail	1
boringssl-pq	pass	pass	pass	pass	pass	pass	pass	pass	not-applicable	pass	info	pass	0
boringssl-classic	fail	fail	fail	pass	not-applicable	pass	pass	fail	not-applicable	pass	fail	fail	1
nginx-pq	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0
nginx-classic	fail	fail	fail	pass	not-applicable	pass	pass	fail	not-applicable	pass	fail	fail	1
nginx-tls12	pass	pass	fail	pass	fail	pass	pass	pass	fail	fail	fail	fail	1
```

## Full farm run 2

```text
$ farm/run.sh BINARY CERT_DIRECTORY OUTPUT_DIRECTORY
fixture	A1	A2	A3	A4	A5	B1	B2	B3	B4	B5	B6	grade	exit
go-pq	pass	pass	pass	pass	pass	pass	pass	pass	warn	pass	info	mixed	0
go-pq-strict	pass	pass	pass	pass	pass	pass	pass	pass	fail	pass	fail	fail	1
go-classic	fail	fail	fail	pass	not-applicable	pass	pass	fail	not-applicable	pass	fail	fail	1
go-only	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0
go-alternate	-	-	-	fail	-	-	-	-	-	-	-	fail	1
go-noresumption	pass	pass	pass	pass	pass	pass	pass	pass	not-applicable	pass	info	pass	0
go-tls12	pass	pass	pass	pass	pass	pass	pass	pass	fail	fail	fail	fail	1
openssl-pq	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0
openssl-classic	fail	fail	fail	pass	not-applicable	pass	pass	fail	not-applicable	pass	fail	fail	1
openssl-allowed	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0
openssl-tls12	pass	pass	fail	pass	fail	pass	pass	pass	fail	fail	fail	fail	1
boringssl-pq	pass	pass	pass	pass	pass	pass	pass	pass	not-applicable	pass	info	pass	0
boringssl-classic	fail	fail	fail	pass	not-applicable	pass	pass	fail	not-applicable	pass	fail	fail	1
nginx-pq	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0
nginx-classic	fail	fail	fail	pass	not-applicable	pass	pass	fail	not-applicable	pass	fail	fail	1
nginx-tls12	pass	pass	fail	pass	fail	pass	pass	pass	fail	fail	fail	fail	1
```

## Full farm run 3

```text
$ farm/run.sh BINARY CERT_DIRECTORY OUTPUT_DIRECTORY
fixture	A1	A2	A3	A4	A5	B1	B2	B3	B4	B5	B6	grade	exit
go-pq	pass	pass	pass	pass	pass	pass	pass	pass	warn	pass	info	mixed	0
go-pq-strict	pass	pass	pass	pass	pass	pass	pass	pass	fail	pass	fail	fail	1
go-classic	fail	fail	fail	pass	not-applicable	pass	pass	fail	not-applicable	pass	fail	fail	1
go-only	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0
go-alternate	-	-	-	fail	-	-	-	-	-	-	-	fail	1
go-noresumption	pass	pass	pass	pass	pass	pass	pass	pass	not-applicable	pass	info	pass	0
go-tls12	pass	pass	pass	pass	pass	pass	pass	pass	fail	fail	fail	fail	1
openssl-pq	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0
openssl-classic	fail	fail	fail	pass	not-applicable	pass	pass	fail	not-applicable	pass	fail	fail	1
openssl-allowed	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0
openssl-tls12	pass	pass	fail	pass	fail	pass	pass	pass	fail	fail	fail	fail	1
boringssl-pq	pass	pass	pass	pass	pass	pass	pass	pass	not-applicable	pass	info	pass	0
boringssl-classic	fail	fail	fail	pass	not-applicable	pass	pass	fail	not-applicable	pass	fail	fail	1
nginx-pq	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0
nginx-classic	fail	fail	fail	pass	not-applicable	pass	pass	fail	not-applicable	pass	fail	fail	1
nginx-tls12	pass	pass	fail	pass	fail	pass	pass	pass	fail	fail	fail	fail	1
```

The three tables each have SHA-256 `6106d42e1e466ad240ea9e6c79594aeb289b4ff965edc6c0a509ba1897626714`. Each was compared with `farm/expected.tsv` using `diff -u`; there was no output and each comparison exited 0.

## Normalized transcript control

```text
$ python3 farm/golden-transcripts.py OUTPUT_DIRECTORY
fixture	selected	verified	transcript
go-pq	X25519MLKEM768	True	pass
openssl-pq	X25519MLKEM768	True	pass
boringssl-pq	X25519MLKEM768	True	pass
nginx-pq	X25519MLKEM768	True	pass
go-classic	x25519	True	pass
openssl-classic	x25519	True	pass
boringssl-classic	x25519	True	pass
nginx-classic	x25519	True	pass
```

The normalized transcript table was identical in all three runs.

## Patched decision negative controls

```text
$ farm/negative-controls.sh CERT_DIRECTORY
test	status	exit
B1	fail	1
B2	fail	1
```

The two negative-control tables were identical in all three runs. The patch forces the decision branches to report completion; it does not represent an actual weak client implementation.

## Leak-check greps

```text
$ bash farm/leak-check.sh
$ rg -n identity and local paths
exit=1

$ rg -n IPv4 literals
exit=1

$ rg -n email addresses except the commit address
exit=1

$ rg -n writing exclusions in README and docs
exit=1
```

For these greps, exit 1 means no matching line. The scans cover local identifiers and paths, IPv4 literals, non-committer email addresses, and excluded writing patterns.

## Gitleaks directory scan

```text
$ gitleaks dir . --no-banner --no-color --verbose --redact
7:02AM INF scanned ~189186 bytes (189.19 KB) in 27.1ms
7:02AM INF no leaks found
```

## Gitleaks history scan

```text
$ gitleaks git . --no-banner --no-color --verbose --redact
7:01AM INF 9 commits scanned.
7:01AM INF scanned ~186408 bytes (186.41 KB) in 79.2ms
7:01AM INF no leaks found
```

## Commit log

```text
$ git log --format='%h %an <%ae> %s'
e737507 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Document results and add release preparation
9114a7d Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Complete test catalog and pinned server fixtures
b50f3cf Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Exercise downgrade controls and session resumption
684df7e Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Add controlled group probes and Go server fixture
e8e7d3c Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Add support and preference tests with reports
9d2ba79 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Verify TLS 1.3 classical and hybrid handshakes
6e08879 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Add bounded TLS record and hello codecs
a49f1b8 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Add named group key share encoders
2591588 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Document TLS group values and client architecture
```

## Parser fuzz run

```text
$ go test ./internal/wire -fuzz=FuzzClientHello -fuzztime=20s
fuzz: elapsed: 0s, gathering baseline coverage: 0/2 completed
fuzz: elapsed: 0s, gathering baseline coverage: 2/2 completed, now fuzzing with 52 workers
fuzz: elapsed: 3s, execs: 2077861 (692423/sec), new interesting: 24 (total: 26)
fuzz: elapsed: 6s, execs: 4369036 (763793/sec), new interesting: 25 (total: 27)
fuzz: elapsed: 9s, execs: 6536823 (722730/sec), new interesting: 25 (total: 27)
fuzz: elapsed: 12s, execs: 8747670 (736768/sec), new interesting: 25 (total: 27)
fuzz: elapsed: 15s, execs: 10882426 (711673/sec), new interesting: 26 (total: 28)
fuzz: elapsed: 18s, execs: 13100663 (739428/sec), new interesting: 26 (total: 28)
fuzz: elapsed: 21s, execs: 14574341 (491136/sec), new interesting: 27 (total: 29)
fuzz: elapsed: 21s, execs: 14574341 (0/sec), new interesting: 27 (total: 29)
PASS
ok  	github.com/adilalperenciftci/pqdown/internal/wire	21.045s
```
