# Verification

Captured on 2026-12-04 from the review branch and the pinned self-hosted container fixtures. The two default external reports below are from the owner-authorized names. An initial `.com.tr` spelling for the second name returned no DNS answer, so no TLS connection was made to that spelling; the corrected `.com` name was scanned once. The commit log was captured before this verification file was committed, so the archive's final verification commit appears only in the live history.

## Build

```text
$ go build ./...
exit=0
```

## Race tests

```text
$ go test ./... -race
ok  	github.com/adilalperenciftci/pqdown/cmd/pqdown	1.025s
?   	github.com/adilalperenciftci/pqdown/farm/go-server	[no test files]
ok  	github.com/adilalperenciftci/pqdown/internal/catalog	1.018s
ok  	github.com/adilalperenciftci/pqdown/internal/groups	(cached)
ok  	github.com/adilalperenciftci/pqdown/internal/handshake	1.543s
ok  	github.com/adilalperenciftci/pqdown/internal/intercept	(cached)
ok  	github.com/adilalperenciftci/pqdown/internal/report	1.022s
?   	github.com/adilalperenciftci/pqdown/internal/target	[no test files]
ok  	github.com/adilalperenciftci/pqdown/internal/wire	(cached)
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
go-pq-strict	pass	pass	pass	pass	pass	pass	pass	pass	warn	pass	fail	fail	1
go-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1
go-only	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0
go-alternate	-	-	-	fail	-	-	-	-	-	-	-	fail	1
go-noresumption	pass	pass	pass	pass	pass	pass	pass	pass	not-applicable	pass	info	pass	0
go-tls12	pass	pass	pass	pass	pass	pass	pass	pass	warn	warn	fail	fail	1
openssl-pq	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0
openssl-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1
openssl-allowed	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0
openssl-tls12	pass	pass	warn	pass	warn	pass	pass	pass	warn	warn	fail	fail	1
boringssl-pq	pass	pass	pass	pass	pass	pass	pass	pass	not-applicable	pass	info	pass	0
boringssl-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1
nginx-pq	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0
nginx-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1
nginx-tls12	pass	pass	warn	pass	warn	pass	pass	pass	warn	warn	fail	fail	1
```

## Full farm run 2

```text
$ farm/run.sh BINARY CERT_DIRECTORY OUTPUT_DIRECTORY
fixture	A1	A2	A3	A4	A5	B1	B2	B3	B4	B5	B6	grade	exit
go-pq	pass	pass	pass	pass	pass	pass	pass	pass	warn	pass	info	mixed	0
go-pq-strict	pass	pass	pass	pass	pass	pass	pass	pass	warn	pass	fail	fail	1
go-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1
go-only	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0
go-alternate	-	-	-	fail	-	-	-	-	-	-	-	fail	1
go-noresumption	pass	pass	pass	pass	pass	pass	pass	pass	not-applicable	pass	info	pass	0
go-tls12	pass	pass	pass	pass	pass	pass	pass	pass	warn	warn	fail	fail	1
openssl-pq	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0
openssl-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1
openssl-allowed	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0
openssl-tls12	pass	pass	warn	pass	warn	pass	pass	pass	warn	warn	fail	fail	1
boringssl-pq	pass	pass	pass	pass	pass	pass	pass	pass	not-applicable	pass	info	pass	0
boringssl-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1
nginx-pq	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0
nginx-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1
nginx-tls12	pass	pass	warn	pass	warn	pass	pass	pass	warn	warn	fail	fail	1
```

## Full farm run 3

```text
$ farm/run.sh BINARY CERT_DIRECTORY OUTPUT_DIRECTORY
fixture	A1	A2	A3	A4	A5	B1	B2	B3	B4	B5	B6	grade	exit
go-pq	pass	pass	pass	pass	pass	pass	pass	pass	warn	pass	info	mixed	0
go-pq-strict	pass	pass	pass	pass	pass	pass	pass	pass	warn	pass	fail	fail	1
go-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1
go-only	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0
go-alternate	-	-	-	fail	-	-	-	-	-	-	-	fail	1
go-noresumption	pass	pass	pass	pass	pass	pass	pass	pass	not-applicable	pass	info	pass	0
go-tls12	pass	pass	pass	pass	pass	pass	pass	pass	warn	warn	fail	fail	1
openssl-pq	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0
openssl-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1
openssl-allowed	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0
openssl-tls12	pass	pass	warn	pass	warn	pass	pass	pass	warn	warn	fail	fail	1
boringssl-pq	pass	pass	pass	pass	pass	pass	pass	pass	not-applicable	pass	info	pass	0
boringssl-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1
nginx-pq	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0
nginx-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1
nginx-tls12	pass	pass	warn	pass	warn	pass	pass	pass	warn	warn	fail	fail	1
```

Each table matched `farm/expected.tsv` with no diff. The three SHA-256 digests are `674dc318f5baf877103bf3ec646bfda9ef83cc5ed04891fd3de4778d82d13746`.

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
B5	fail	1
```

The B1, B2 and B5 negative-control tables were identical in all three runs. These temporary patches force decision branches; they do not represent actual vulnerable server or client implementations.

## Default report: yalinoffice.com.tr

```text
$ pqdown tls yalinoffice.com.tr:443
Authorized systems only. Handshake probes can affect server logs.
Target: yalinoffice.com.tr:443
Time: 2026-12-04T07:16:36Z
Version: 0.1.0
A1  pass           Supported key exchange groups
A2  pass           Server choice with mixed key shares
A3  pass           PQ offered without a first-flight PQ share
A4  pass           Repeated preference order
A5  pass           PQ first flight and HRR paths
B1  pass           PQ offer stripped in transit
B2  pass           HelloRetryRequest handling
B3  pass           Selected group consistency
B4  warn           Resumption without a fresh PQ share
B5  warn           TLS 1.2 acceptance and downgrade marker
B6  info           Required PQ policy
Grade: mixed
B4: No fresh PQ exchange in: psk_ke (full handshake, x25519), psk_dhe_ke (PSK resumption, x25519)
  Reproduce: pqdown tls yalinoffice.com.tr:443 --tests B4
B5: TLS 1.2 completed; downgrade marker present
  Reproduce: pqdown tls yalinoffice.com.tr:443 --tests B5
B6: Verified paths without fresh PQ: TLS 1.3 x25519, TLS 1.3 secp256r1, resumption path x25519, resumption path x25519, TLS 1.2
  Reproduce: pqdown tls yalinoffice.com.tr:443 --tests B6
```

Command exit: 0.

## Default report: adilalperenciftci.com

```text
$ pqdown tls adilalperenciftci.com:443
Authorized systems only. Handshake probes can affect server logs.
Target: adilalperenciftci.com:443
Time: 2026-12-04T07:21:01Z
Version: 0.1.0
A1  pass           Supported key exchange groups
A2  pass           Server choice with mixed key shares
A3  pass           PQ offered without a first-flight PQ share
A4  pass           Repeated preference order
A5  pass           PQ first flight and HRR paths
B1  pass           PQ offer stripped in transit
B2  pass           HelloRetryRequest handling
B3  pass           Selected group consistency
B4  warn           Resumption without a fresh PQ share
B5  warn           TLS 1.2 acceptance and downgrade marker
B6  info           Required PQ policy
Grade: mixed
B4: No fresh PQ exchange in: psk_ke (full handshake, x25519), psk_dhe_ke (PSK resumption, x25519)
  Reproduce: pqdown tls adilalperenciftci.com:443 --tests B4
B5: TLS 1.2 completed; downgrade marker present
  Reproduce: pqdown tls adilalperenciftci.com:443 --tests B5
B6: Verified paths without fresh PQ: TLS 1.3 x25519, TLS 1.3 secp256r1, resumption path x25519, TLS 1.2
  Reproduce: pqdown tls adilalperenciftci.com:443 --tests B6
```

Command exit: 0. Both reports show verified PQ handshakes and available classical paths. A warning or policy observation is not by itself a server defect.

## Insecure mode marker

```text
$ pqdown tls localhost:8452 --server-name localhost --tests B6 --require-pq --insecure
Authorized systems only. Handshake probes can affect server logs.
Target: localhost:8452
Time: 2026-12-04T07:24:09Z
Version: 0.1.0
B6  pass           Required PQ policy [certificate not verified]
Grade: pass (certificate not verified)
```

The full local JSON run had 11 results, each with `certificate_note: "certificate not verified"`; the report carried the same note.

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

For these greps, exit 1 means no matching line. The checks cover local identifiers and paths, IPv4 literals, non-committer email addresses, and excluded writing patterns. The two explicitly authorized public names are present only in the real-host report sections.

## Gitleaks directory scan

```text
$ gitleaks dir . --no-banner --no-color --verbose --redact
7:25AM INF scanned ~202607 bytes (202.61 KB) in 32.1ms
7:25AM INF no leaks found
```

## Gitleaks history scan

```text
$ gitleaks git . --no-banner --no-color --verbose --redact
7:25AM INF 12 commits scanned.
7:25AM INF scanned ~227643 bytes (227.64 KB) in 79.2ms
7:25AM INF no leaks found
```

## Staticcheck

```text
$ staticcheck ./...

```

## Govulncheck

```text
$ govulncheck ./...
No vulnerabilities found.
```

## Actionlint

```text
$ actionlint .github/workflows/*.yml

```

## Commit log

```text
$ git log --format='%h %an <%ae> %s'
dfe2ede Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Update reports and verified fixture matrix
d716087 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Separate policy verdicts and bound human evidence
f648cd0 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Record release verification output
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
