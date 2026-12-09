# Verification

Captured on 2026-12-08 from the local lab. Every probe target was loopback or a lab container. The commit log was captured before this file was committed.

## Toolchain

```text
$ go version
go version go1.27.0 linux/amd64
```

## Build

```text
$ go build ./...
(no output)
exit=0
```

## Race tests

```text
$ go test ./... -race
ok  	github.com/adilalperenciftci/pqdown/cmd/pqdown	1.040s
ok  	github.com/adilalperenciftci/pqdown/farm/auditcert	(cached)
?   	github.com/adilalperenciftci/pqdown/farm/go-server	[no test files]
ok  	github.com/adilalperenciftci/pqdown/internal/audit	1.384s
ok  	github.com/adilalperenciftci/pqdown/internal/catalog	(cached)
ok  	github.com/adilalperenciftci/pqdown/internal/conformance	(cached)
ok  	github.com/adilalperenciftci/pqdown/internal/groups	(cached)
ok  	github.com/adilalperenciftci/pqdown/internal/handshake	(cached)
ok  	github.com/adilalperenciftci/pqdown/internal/intercept	(cached)
ok  	github.com/adilalperenciftci/pqdown/internal/report	(cached)
ok  	github.com/adilalperenciftci/pqdown/internal/sshprobe	(cached)
?   	github.com/adilalperenciftci/pqdown/internal/target	[no test files]
ok  	github.com/adilalperenciftci/pqdown/internal/wire	(cached)
exit=0
```

## Vet

```text
$ go vet ./...
(no output)
exit=0
```

## TLS farm run 1

```text
$ farm/run.sh BINARY CERT_DIRECTORY OUTPUT_DIRECTORY
fixture	A1	A2	A3	A4	A5	B1	B2	B3	B4	B5	B6	grade	exit	match
go-pq	pass	pass	pass	pass	pass	pass	pass	pass	warn	pass	info	mixed	0	yes
go-pq-strict	pass	pass	pass	pass	pass	pass	pass	pass	warn	pass	fail	fail	1	yes
go-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1	yes
go-only	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
go-alternate	-	-	-	fail	-	-	-	-	-	-	-	fail	1	yes
go-noresumption	pass	pass	pass	pass	pass	pass	pass	pass	not-applicable	pass	info	pass	0	yes
go-tls12	pass	pass	pass	pass	pass	pass	pass	pass	warn	warn	fail	fail	1	yes
openssl-pq	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0	yes
openssl-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1	yes
openssl-allowed	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0	yes
openssl-tls12	pass	pass	warn	pass	warn	pass	pass	pass	warn	warn	fail	fail	1	yes
openssl-config	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
caddy-pq	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
haproxy-pq	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
apache-pq	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
envoy-pq	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	not-applicable	pass	pass	pass	0	yes
boringssl-pq	pass	pass	pass	pass	pass	pass	pass	pass	not-applicable	pass	info	pass	0	yes
boringssl-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1	yes
nginx-pq	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0	yes
nginx-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1	yes
nginx-tls12	pass	pass	warn	pass	warn	pass	pass	pass	warn	warn	fail	fail	1	yes
nginx-only	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
```

## TLS farm run 2

```text
$ farm/run.sh BINARY CERT_DIRECTORY OUTPUT_DIRECTORY
fixture	A1	A2	A3	A4	A5	B1	B2	B3	B4	B5	B6	grade	exit	match
go-pq	pass	pass	pass	pass	pass	pass	pass	pass	warn	pass	info	mixed	0	yes
go-pq-strict	pass	pass	pass	pass	pass	pass	pass	pass	warn	pass	fail	fail	1	yes
go-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1	yes
go-only	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
go-alternate	-	-	-	fail	-	-	-	-	-	-	-	fail	1	yes
go-noresumption	pass	pass	pass	pass	pass	pass	pass	pass	not-applicable	pass	info	pass	0	yes
go-tls12	pass	pass	pass	pass	pass	pass	pass	pass	warn	warn	fail	fail	1	yes
openssl-pq	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0	yes
openssl-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1	yes
openssl-allowed	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0	yes
openssl-tls12	pass	pass	warn	pass	warn	pass	pass	pass	warn	warn	fail	fail	1	yes
openssl-config	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
caddy-pq	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
haproxy-pq	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
apache-pq	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
envoy-pq	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	not-applicable	pass	pass	pass	0	yes
boringssl-pq	pass	pass	pass	pass	pass	pass	pass	pass	not-applicable	pass	info	pass	0	yes
boringssl-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1	yes
nginx-pq	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0	yes
nginx-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1	yes
nginx-tls12	pass	pass	warn	pass	warn	pass	pass	pass	warn	warn	fail	fail	1	yes
nginx-only	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
```

## TLS farm run 3

```text
$ farm/run.sh BINARY CERT_DIRECTORY OUTPUT_DIRECTORY
fixture	A1	A2	A3	A4	A5	B1	B2	B3	B4	B5	B6	grade	exit	match
go-pq	pass	pass	pass	pass	pass	pass	pass	pass	warn	pass	info	mixed	0	yes
go-pq-strict	pass	pass	pass	pass	pass	pass	pass	pass	warn	pass	fail	fail	1	yes
go-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1	yes
go-only	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
go-alternate	-	-	-	fail	-	-	-	-	-	-	-	fail	1	yes
go-noresumption	pass	pass	pass	pass	pass	pass	pass	pass	not-applicable	pass	info	pass	0	yes
go-tls12	pass	pass	pass	pass	pass	pass	pass	pass	warn	warn	fail	fail	1	yes
openssl-pq	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0	yes
openssl-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1	yes
openssl-allowed	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0	yes
openssl-tls12	pass	pass	warn	pass	warn	pass	pass	pass	warn	warn	fail	fail	1	yes
openssl-config	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
caddy-pq	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
haproxy-pq	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
apache-pq	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
envoy-pq	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	not-applicable	pass	pass	pass	0	yes
boringssl-pq	pass	pass	pass	pass	pass	pass	pass	pass	not-applicable	pass	info	pass	0	yes
boringssl-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1	yes
nginx-pq	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0	yes
nginx-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1	yes
nginx-tls12	pass	pass	warn	pass	warn	pass	pass	pass	warn	warn	fail	fail	1	yes
nginx-only	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
```

## SSH farm

```text
$ farm/ssh/run.sh BINARY OUTPUT_DIRECTORY
fixture	S1	S2	S3	S4	S5	match
current	pass	pass	warn	pass	pass	yes
hybrid	pass	pass	pass	pass	not-applicable	yes
classic	warn	not-applicable	warn	pass	not-applicable	yes
old	pass	not-applicable	warn	pass	not-applicable	yes
v96	pass	not-applicable	warn	pass	not-applicable	yes
dropbear	pass	pass	warn	pass	pass	yes
asyncssh	warn	not-applicable	warn	pass	not-applicable	yes
upstream91	pass	not-applicable	warn	warn	not-applicable	yes
current-strict	pass	pass	fail	pass	pass	yes
classic-strict	fail	not-applicable	fail	pass	not-applicable	yes
```

The expected cells come from `farm/ssh/expected.tsv`; the observed cells are the raw run above.

| Fixture | Server version | Expected S1/S2/S3/S4/S5 | Observed S1/S2/S3/S4/S5 |
| --- | --- | --- | --- |
| current | OpenSSH 10.2p1 Ubuntu-2ubuntu3.8 | pass / pass / warn / pass / pass | pass / pass / warn / pass / pass |
| hybrid | OpenSSH 10.2p1 Ubuntu-2ubuntu3.8 | pass / pass / pass / pass / not-applicable | pass / pass / pass / pass / not-applicable |
| classic | OpenSSH 10.2p1 Ubuntu-2ubuntu3.8 | warn / not-applicable / warn / pass / not-applicable | warn / not-applicable / warn / pass / not-applicable |
| old | OpenSSH 8.9p1 Ubuntu-3ubuntu0.18 | pass / not-applicable / warn / pass / not-applicable | pass / not-applicable / warn / pass / not-applicable |
| v96 | OpenSSH 9.6p1 Ubuntu-3ubuntu13.20 | pass / not-applicable / warn / pass / not-applicable | pass / not-applicable / warn / pass / not-applicable |
| dropbear | Dropbear 2025.89 | pass / pass / warn / pass / pass | pass / pass / warn / pass / pass |
| asyncssh | AsyncSSH 2.24.2 | warn / not-applicable / warn / pass / not-applicable | warn / not-applicable / warn / pass / not-applicable |
| upstream91 | OpenSSH 9.1p1 upstream | pass / not-applicable / warn / warn / not-applicable | pass / not-applicable / warn / warn / not-applicable |
| current-strict | OpenSSH 10.2p1 Ubuntu-2ubuntu3.8 | pass / pass / fail / pass / pass | pass / pass / fail / pass / pass |
| classic-strict | OpenSSH 10.2p1 Ubuntu-2ubuntu3.8 | fail / not-applicable / fail / pass / not-applicable | fail / not-applicable / fail / pass / not-applicable |

## TLS conformance farm

```text
$ farm/conformance/run.sh BINARY CERT_DIRECTORY OUTPUT_DIRECTORY
implementation	C1	C2	C3	C4	C5	C6	C7	C8
go-x25519	pass	pass	pass	not-supported	unspecified	unspecified	unspecified	pass
go-p384	pass	pass	not-supported	pass	unspecified	unspecified	unspecified	not-applicable
go-pure	pass	pass	not-supported	not-supported	unspecified	unspecified	unspecified	not-applicable
openssl	pass	pass	pass	not-supported	unspecified	unspecified	not-supported	pass
boringssl	pass	pass	pass	not-supported	unspecified	unspecified	unspecified	pass
aws-lc	pass	pass	pass	not-supported	unspecified	unspecified	unspecified	pass
nginx	pass	pass	pass	not-supported	unspecified	unspecified	not-supported	pass
caddy	pass	pass	pass	not-supported	unspecified	unspecified	unspecified	not-applicable
haproxy	pass	pass	pass	not-supported	unspecified	unspecified	unspecified	not-applicable
apache	pass	pass	pass	not-supported	unspecified	unspecified	unspecified	not-applicable
envoy	pass	pass	pass	not-supported	unspecified	unspecified	unspecified	not-applicable
```

## Audit farm

```text
$ farm/audit-run.sh BINARY OUTPUT_DIRECTORY CERT_DIRECTORY
protocol	fixture	policy	grade	error
tls	go-pq	baseline	pass
tls	go-pq-strict	baseline	pass
tls	go-classic	baseline	mixed
tls	go-only	baseline	pass
tls	go-alternate	baseline	pass
tls	go-noresumption	baseline	pass
tls	go-tls12	baseline	pass
tls	openssl-pq	baseline	pass
tls	openssl-classic	baseline	mixed
tls	openssl-allowed	baseline	pass
tls	openssl-tls12	baseline	pass
tls	openssl-config	baseline	pass
tls	caddy-pq	baseline	pass
tls	haproxy-pq	baseline	pass
tls	apache-pq	baseline	pass
tls	envoy-pq	baseline	pass
tls	boringssl-pq	baseline	pass
tls	boringssl-classic	baseline	mixed
tls	nginx-pq	baseline	pass
tls	nginx-classic	baseline	mixed
tls	nginx-tls12	baseline	pass
tls	nginx-only	baseline	pass
tls	rsa-leaf-p256-ca	baseline	pass
tls	p256-leaf-rsa-ca	baseline	pass
tls	p384-leaf-ed25519-ca	baseline	pass
tls	ed25519-leaf-p384-ca	baseline	pass
tls	mldsa87-leaf-mldsa87-ca	baseline	pass
ssh	current	baseline	pass
ssh	hybrid	baseline	pass
ssh	classic	baseline	mixed
ssh	old	baseline	mixed
ssh	v96	baseline	mixed
ssh	dropbear	baseline	pass
ssh	asyncssh	baseline	mixed
ssh	upstream91	baseline	mixed
ssh	current-strict	baseline	pass
ssh	classic-strict	baseline	mixed
tls	go-pq	nsa-2026-12	pass
tls	go-pq-strict	nsa-2026-12	pass
tls	go-classic	nsa-2026-12	mixed
tls	go-only	nsa-2026-12	pass
tls	go-alternate	nsa-2026-12	mixed
tls	go-noresumption	nsa-2026-12	pass
tls	go-tls12	nsa-2026-12	mixed
tls	openssl-pq	nsa-2026-12	pass
tls	openssl-classic	nsa-2026-12	mixed
tls	openssl-allowed	nsa-2026-12	pass
tls	openssl-tls12	nsa-2026-12	mixed
tls	openssl-config	nsa-2026-12	pass
tls	caddy-pq	nsa-2026-12	pass
tls	haproxy-pq	nsa-2026-12	pass
tls	apache-pq	nsa-2026-12	pass
tls	envoy-pq	nsa-2026-12	pass
tls	boringssl-pq	nsa-2026-12	pass
tls	boringssl-classic	nsa-2026-12	mixed
tls	nginx-pq	nsa-2026-12	pass
tls	nginx-classic	nsa-2026-12	mixed
tls	nginx-tls12	nsa-2026-12	mixed
tls	nginx-only	nsa-2026-12	pass
tls	rsa-leaf-p256-ca	nsa-2026-12	pass
tls	p256-leaf-rsa-ca	nsa-2026-12	pass
tls	p384-leaf-ed25519-ca	nsa-2026-12	pass
tls	ed25519-leaf-p384-ca	nsa-2026-12	pass
tls	mldsa87-leaf-mldsa87-ca	nsa-2026-12	pass
ssh	current	nsa-2026-12	pass
ssh	hybrid	nsa-2026-12	pass
ssh	classic	nsa-2026-12	mixed
ssh	old	nsa-2026-12	mixed
ssh	v96	nsa-2026-12	mixed
ssh	dropbear	nsa-2026-12	pass
ssh	asyncssh	nsa-2026-12	mixed
ssh	upstream91	nsa-2026-12	mixed
ssh	current-strict	nsa-2026-12	pass
ssh	classic-strict	nsa-2026-12	mixed
tls	go-pq	cnsa-2.0	fail
tls	go-pq-strict	cnsa-2.0	fail
tls	go-classic	cnsa-2.0	fail
tls	go-only	cnsa-2.0	fail
tls	go-alternate	cnsa-2.0	fail
tls	go-noresumption	cnsa-2.0	fail
tls	go-tls12	cnsa-2.0	fail
tls	openssl-pq	cnsa-2.0	fail
tls	openssl-classic	cnsa-2.0	fail
tls	openssl-allowed	cnsa-2.0	fail
tls	openssl-tls12	cnsa-2.0	fail
tls	openssl-config	cnsa-2.0	fail
tls	caddy-pq	cnsa-2.0	fail
tls	haproxy-pq	cnsa-2.0	fail
tls	apache-pq	cnsa-2.0	fail
tls	envoy-pq	cnsa-2.0	fail
tls	boringssl-pq	cnsa-2.0	fail
tls	boringssl-classic	cnsa-2.0	fail
tls	nginx-pq	cnsa-2.0	fail
tls	nginx-classic	cnsa-2.0	fail
tls	nginx-tls12	cnsa-2.0	fail
tls	nginx-only	cnsa-2.0	fail
tls	rsa-leaf-p256-ca	cnsa-2.0	fail
tls	p256-leaf-rsa-ca	cnsa-2.0	fail
tls	p384-leaf-ed25519-ca	cnsa-2.0	fail
tls	ed25519-leaf-p384-ca	cnsa-2.0	fail
tls	mldsa87-leaf-mldsa87-ca	cnsa-2.0	pass
ssh	current	cnsa-2.0	fail
ssh	hybrid	cnsa-2.0	fail
ssh	classic	cnsa-2.0	fail
ssh	old	cnsa-2.0	fail
ssh	v96	cnsa-2.0	fail
ssh	dropbear	cnsa-2.0	fail
ssh	asyncssh	cnsa-2.0	fail
ssh	upstream91	cnsa-2.0	fail
ssh	current-strict	cnsa-2.0	fail
ssh	classic-strict	cnsa-2.0	fail
```

## Fuzz FuzzParseKexInit

```text
$ go test ./internal/sshprobe -run '^$' -fuzz '^FuzzParseKexInit$' -fuzztime=10m -parallel=8
fuzz: elapsed: 9m57s, execs: 51842495 (87371/sec), new interesting: 17 (total: 19)
fuzz: elapsed: 10m0s, execs: 52096073 (84523/sec), new interesting: 17 (total: 19)
fuzz: elapsed: 10m0s, execs: 52096073 (0/sec), new interesting: 17 (total: 19)
PASS
ok  	github.com/adilalperenciftci/pqdown/internal/sshprobe	600.114s
exit=0
```

## Fuzz FuzzReadPacket

```text
$ go test ./internal/sshprobe -run '^$' -fuzz '^FuzzReadPacket$' -fuzztime=10m -parallel=8
fuzz: elapsed: 9m57s, execs: 46863128 (77177/sec), new interesting: 24 (total: 26)
fuzz: elapsed: 10m0s, execs: 47105358 (80746/sec), new interesting: 24 (total: 26)
fuzz: elapsed: 10m0s, execs: 47105358 (0/sec), new interesting: 24 (total: 26)
PASS
ok  	github.com/adilalperenciftci/pqdown/internal/sshprobe	600.137s
exit=0
```

## Fuzz FuzzKexReplyParser

```text
$ go test ./internal/sshprobe -run '^$' -fuzz '^FuzzKexReplyParser$' -fuzztime=10m -parallel=8
fuzz: elapsed: 9m57s, execs: 52278887 (88461/sec), new interesting: 4 (total: 6)
fuzz: elapsed: 10m0s, execs: 52544998 (88723/sec), new interesting: 4 (total: 6)
fuzz: elapsed: 10m0s, execs: 52544998 (0/sec), new interesting: 4 (total: 6)
PASS
ok  	github.com/adilalperenciftci/pqdown/internal/sshprobe	600.167s
exit=0
```

## Fuzz FuzzHostKeySignatureBlobs

```text
$ go test ./internal/sshprobe -run '^$' -fuzz '^FuzzHostKeySignatureBlobs$' -fuzztime=10m -parallel=8
fuzz: elapsed: 9m57s, execs: 48074676 (80293/sec), new interesting: 180 (total: 182)
fuzz: elapsed: 10m0s, execs: 48318773 (81365/sec), new interesting: 180 (total: 182)
fuzz: elapsed: 10m0s, execs: 48318773 (0/sec), new interesting: 180 (total: 182)
PASS
ok  	github.com/adilalperenciftci/pqdown/internal/sshprobe	600.139s
exit=0
```

## Cross builds

```text
$ stat -c "%n %s" dist/pqdown_*; cat dist/SHA256SUMS
/srv/pqdown/v02/dist/pqdown_darwin_amd64 6265392
/srv/pqdown/v02/dist/pqdown_darwin_arm64 5719586
/srv/pqdown/v02/dist/pqdown_linux_amd64 6131872
/srv/pqdown/v02/dist/pqdown_linux_arm64 5636256
/srv/pqdown/v02/dist/pqdown_windows_amd64.exe 6321664
/srv/pqdown/v02/dist/pqdown_windows_arm64.exe 5653504
a27550f2f87e73511ea3c824e24086fe1ef75b9313a9aeb419041a5597c160d6  pqdown_darwin_amd64
9ff13188294c3c1be69e6880983971894424d98cbad1b209c1d13f15be438e87  pqdown_darwin_arm64
96e726d9839b6f4eff0e0525f35cae02e2d517d123efcfd374477d702fbe34fc  pqdown_linux_amd64
3bce875839064377c45441bf8d978283193b4cb870679db5fa953e03359f795f  pqdown_linux_arm64
f4555220c7855a53b137328c2f35f091dbb5947cd87099585b409491ea0a6ae7  pqdown_windows_amd64.exe
c5ab19e777751223357ab71bc6b5ecdb3e1d7a1b30f919c0f79dc9faabaaaa51  pqdown_windows_arm64.exe
```

## Windows x86-64 local fixture

```text
$ pqdown_windows_amd64.exe --version; pqdown_windows_amd64.exe tls 127.0.0.1:18450 --tests A1,A2,A3
0.2.0
Authorized systems only. Handshake probes can affect server logs.
Target: 127.0.0.1:18450
Time: 2026-12-08T22:11:18Z
Version: 0.2.0
A1  pass           Supported key exchange groups
A2  pass           Server choice with mixed key shares
A3  pass           PQ offered without a first-flight PQ share
Grade: pass
SHA256: F4555220C7855A53B137328C2F35F091DBB5947CD87099585B409491EA0A6AE7
```

## Leak-check greps

```text
$ bash leak-check.sh
$ rg -n lab identifiers and private-key headers (source and docs)
exit=1
$ rg -n credential-like strings (source and docs)
exit=1
$ rg -n non-committer email addresses (source and docs)
exit=1
$ rg -n assistant attribution in commit-facing text
exit=1
```

## Gitleaks clean tree

```text
$ gitleaks dir . --no-banner --no-color --redact --verbose
Finding:     key SHA256:REDACTED
Secret:      REDACTED
RuleID:      generic-api-key
Entropy:     4.693479
File:        README.md
Line:        97
Fingerprint: README.md:generic-api-key:97

10:13PM INF scanned ~371107 bytes (371.11 KB) in 35.9ms
10:13PM WRN leaks found: 1
```

## Gitleaks history

```text
$ gitleaks git . --no-banner --no-color --redact --verbose
Finding:     key SHA256:REDACTED
Secret:      REDACTED
RuleID:      generic-api-key
Entropy:     4.693479
File:        README.md
Line:        96
Commit:      dd46b392390f8dbaa20ed1a79b74e582a60eba98
Author:      Adil Alperen Ciftci
Email:       134228585+adilalperenciftci@users.noreply.github.com
Date:        2026-12-08T21:42:05Z
Fingerprint: dd46b392390f8dbaa20ed1a79b74e582a60eba98:README.md:generic-api-key:96
Link:        https://github.com/adilalperenciftci/pqdown/blob/dd46b392390f8dbaa20ed1a79b74e582a60eba98/README.md?plain=1#L96

Finding:     key SHA256:REDACTED
Secret:      REDACTED
RuleID:      generic-api-key
Entropy:     4.879526
File:        README.md
Line:        96
Commit:      fa0ce3ca46e385fff9cdf3782bad2b895b764f86
Author:      Adil Alperen Ciftci
Email:       134228585+adilalperenciftci@users.noreply.github.com
Date:        2026-12-06T10:12:49Z
Fingerprint: fa0ce3ca46e385fff9cdf3782bad2b895b764f86:README.md:generic-api-key:96
Link:        https://github.com/adilalperenciftci/pqdown/blob/fa0ce3ca46e385fff9cdf3782bad2b895b764f86/README.md?plain=1#L96

10:12PM INF 45 commits scanned.
10:12PM INF scanned ~417381 bytes (417.38 KB) in 104ms
10:12PM WRN leaks found: 2
```
The Gitleaks directory match is a public SSH host-key SHA-256 fingerprint in README.md. The two history matches are public fixture fingerprints in README.md at separate commits. Generated private keys in the lab working tree are ignored and absent from the clean tree. No credential value was found in the packaged tree.

## Commit log

```text
$ git log --format='%h %an <%ae> %s'
90071cf Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Add AWS-LC release to conformance farm
059db52 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Distinguish local TLS version errors from peer rejection
86acd3d Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Read SSH audit fixture table with fifth check
8474999 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Exercise changed retry hello and transcript checks
9033417 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Verify changed SSH KEXINIT through local relay
dd46b39 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Document audit and TLS conformance results
a21fba6 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Cover SSH input parsers with fuzz targets
cf7c861 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Stop audit probing after reset signals
7311751 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Add explicit TLS key share conformance checks
8fed898 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Compare audit pages against expected policy grades
a860474 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Record receipt of encrypted TLS handshake flight
874e443 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Show farm-tested remediation examples
5fc4e9f Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Verify hybrid-only server configuration recipes
81129fe Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Package audit as a container and composite action
c6f4260 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Exercise SSH checks against AsyncSSH
f31cb2f Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Report verified legacy TLS key exchange
c4d46c4 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Detect SSH after pre-identification lines
725b115 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Evaluate inventory observations from policy data
d7d89e8 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Inventory accepted TLS signature schemes
8cb02b3 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Verify ML-DSA TLS handshake signatures
e94a170 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Add certificate-chain audit fixtures
4fc44a4 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Recognize ML-DSA certificates and verified TLS groups
f141660 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Add endpoint audit command and farm runner
e78bb1d Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Correct curve inventory and policy citations
b583f46 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Render observed endpoint inventory against named policies
fa7eea8 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Add sourced audit policy profiles
23eedfd Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Probe advertised SSH host key algorithms separately
aa8fb86 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Cover upstream OpenSSH without strict key exchange
61d9a14 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Add loopback SSH server fixture farm
5acc485 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Ignore Dropbear KEX guess marker in inventory
fa0ce3c Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Add SSH key exchange checks
63cdc5b Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Update install instructions
770f1ab Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Record review verification and authorized host reports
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

# Final round-2 verification

Captured on 2026-12-09 in the local Linux lab. Every network probe in these checks targeted loopback or a lab container. The commit log below was captured before this VERIFY.md update was committed.

## Go build

```text
$ go build ./...
(no output)
exit=0
```

## Go race tests

```text
$ go test ./... -race
ok  	github.com/adilalperenciftci/pqdown/cmd/pqdown	1.041s
ok  	github.com/adilalperenciftci/pqdown/farm/auditcert	(cached)
?   	github.com/adilalperenciftci/pqdown/farm/go-server	[no test files]
?   	github.com/adilalperenciftci/pqdown/farm/tls-clients/fixtures	[no test files]
ok  	github.com/adilalperenciftci/pqdown/internal/audit	1.391s
ok  	github.com/adilalperenciftci/pqdown/internal/catalog	1.018s
ok  	github.com/adilalperenciftci/pqdown/internal/conformance	1.020s
ok  	github.com/adilalperenciftci/pqdown/internal/groups	(cached)
ok  	github.com/adilalperenciftci/pqdown/internal/handshake	1.688s
ok  	github.com/adilalperenciftci/pqdown/internal/intercept	(cached)
ok  	github.com/adilalperenciftci/pqdown/internal/report	1.019s
ok  	github.com/adilalperenciftci/pqdown/internal/sshprobe	3.538s
?   	github.com/adilalperenciftci/pqdown/internal/target	[no test files]
ok  	github.com/adilalperenciftci/pqdown/internal/wire	(cached)
exit=0
```

## Go vet

```text
$ go vet ./...
(no output)
exit=0
```

## TLS farm run 1

```text
$ farm/run.sh BINARY CERT_DIRECTORY OUTPUT_DIRECTORY
fixture	A1	A2	A3	A4	A5	B1	B2	B3	B4	B5	B6	grade	exit	match
go-pq	pass	pass	pass	pass	pass	pass	pass	pass	warn	pass	info	mixed	0	yes
go-pq-strict	pass	pass	pass	pass	pass	pass	pass	pass	warn	pass	fail	fail	1	yes
go-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1	yes
go-only	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
go-alternate	-	-	-	fail	-	-	-	-	-	-	-	fail	1	yes
go-noresumption	pass	pass	pass	pass	pass	pass	pass	pass	not-applicable	pass	info	pass	0	yes
go-tls12	pass	pass	pass	pass	pass	pass	pass	pass	warn	warn	fail	fail	1	yes
openssl-pq	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0	yes
openssl-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1	yes
openssl-allowed	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0	yes
openssl-tls12	pass	pass	warn	pass	warn	pass	pass	pass	warn	warn	fail	fail	1	yes
openssl-config	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
caddy-pq	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
haproxy-pq	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
apache-pq	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
envoy-pq	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	not-applicable	pass	pass	pass	0	yes
boringssl-pq	pass	pass	pass	pass	pass	pass	pass	pass	not-applicable	pass	info	pass	0	yes
boringssl-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1	yes
nginx-pq	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0	yes
nginx-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1	yes
nginx-tls12	pass	pass	warn	pass	warn	pass	pass	pass	warn	warn	fail	fail	1	yes
nginx-only	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
exit=0
```

## TLS farm run 2

```text
$ farm/run.sh BINARY CERT_DIRECTORY OUTPUT_DIRECTORY
fixture	A1	A2	A3	A4	A5	B1	B2	B3	B4	B5	B6	grade	exit	match
go-pq	pass	pass	pass	pass	pass	pass	pass	pass	warn	pass	info	mixed	0	yes
go-pq-strict	pass	pass	pass	pass	pass	pass	pass	pass	warn	pass	fail	fail	1	yes
go-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1	yes
go-only	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
go-alternate	-	-	-	fail	-	-	-	-	-	-	-	fail	1	yes
go-noresumption	pass	pass	pass	pass	pass	pass	pass	pass	not-applicable	pass	info	pass	0	yes
go-tls12	pass	pass	pass	pass	pass	pass	pass	pass	warn	warn	fail	fail	1	yes
openssl-pq	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0	yes
openssl-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1	yes
openssl-allowed	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0	yes
openssl-tls12	pass	pass	warn	pass	warn	pass	pass	pass	warn	warn	fail	fail	1	yes
openssl-config	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
caddy-pq	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
haproxy-pq	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
apache-pq	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
envoy-pq	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	not-applicable	pass	pass	pass	0	yes
boringssl-pq	pass	pass	pass	pass	pass	pass	pass	pass	not-applicable	pass	info	pass	0	yes
boringssl-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1	yes
nginx-pq	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0	yes
nginx-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1	yes
nginx-tls12	pass	pass	warn	pass	warn	pass	pass	pass	warn	warn	fail	fail	1	yes
nginx-only	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
exit=0
```

## TLS farm run 3

```text
$ farm/run.sh BINARY CERT_DIRECTORY OUTPUT_DIRECTORY
fixture	A1	A2	A3	A4	A5	B1	B2	B3	B4	B5	B6	grade	exit	match
go-pq	pass	pass	pass	pass	pass	pass	pass	pass	warn	pass	info	mixed	0	yes
go-pq-strict	pass	pass	pass	pass	pass	pass	pass	pass	warn	pass	fail	fail	1	yes
go-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1	yes
go-only	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
go-alternate	-	-	-	fail	-	-	-	-	-	-	-	fail	1	yes
go-noresumption	pass	pass	pass	pass	pass	pass	pass	pass	not-applicable	pass	info	pass	0	yes
go-tls12	pass	pass	pass	pass	pass	pass	pass	pass	warn	warn	fail	fail	1	yes
openssl-pq	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0	yes
openssl-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1	yes
openssl-allowed	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0	yes
openssl-tls12	pass	pass	warn	pass	warn	pass	pass	pass	warn	warn	fail	fail	1	yes
openssl-config	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
caddy-pq	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
haproxy-pq	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
apache-pq	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
envoy-pq	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	not-applicable	pass	pass	pass	0	yes
boringssl-pq	pass	pass	pass	pass	pass	pass	pass	pass	not-applicable	pass	info	pass	0	yes
boringssl-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1	yes
nginx-pq	pass	pass	warn	pass	warn	pass	pass	pass	warn	pass	info	mixed	0	yes
nginx-classic	fail	warn	warn	pass	not-applicable	pass	pass	pass	not-applicable	pass	fail	fail	1	yes
nginx-tls12	pass	pass	warn	pass	warn	pass	pass	pass	warn	warn	fail	fail	1	yes
nginx-only	pass	pass	pass	pass	pass	not-applicable	not-applicable	pass	pass	pass	pass	pass	0	yes
exit=0
```

## SSH server farm

```text
$ farm/ssh/run.sh BINARY OUTPUT_DIRECTORY
fixture	S1	S2	S3	S4	S5	match
current	pass	pass	warn	pass	pass	yes
hybrid	pass	pass	pass	pass	not-applicable	yes
classic	warn	not-applicable	warn	pass	not-applicable	yes
old	pass	not-applicable	warn	pass	not-applicable	yes
v96	pass	not-applicable	warn	pass	not-applicable	yes
dropbear	pass	pass	warn	pass	pass	yes
asyncssh	warn	not-applicable	warn	pass	not-applicable	yes
upstream91	pass	not-applicable	warn	warn	not-applicable	yes
current-strict	pass	pass	fail	pass	pass	yes
classic-strict	fail	not-applicable	fail	pass	not-applicable	yes
exit=0
```

## Audit farm

```text
$ farm/audit-run.sh BINARY OUTPUT_DIRECTORY CERT_DIRECTORY
protocol	fixture	policy	grade	error
tls	go-pq	baseline	pass
tls	go-pq-strict	baseline	pass
tls	go-classic	baseline	mixed
tls	go-only	baseline	pass
tls	go-alternate	baseline	pass
tls	go-noresumption	baseline	pass
tls	go-tls12	baseline	pass
tls	openssl-pq	baseline	pass
tls	openssl-classic	baseline	mixed
tls	openssl-allowed	baseline	pass
tls	openssl-tls12	baseline	pass
tls	openssl-config	baseline	pass
tls	caddy-pq	baseline	pass
tls	haproxy-pq	baseline	pass
tls	apache-pq	baseline	pass
tls	envoy-pq	baseline	pass
tls	boringssl-pq	baseline	pass
tls	boringssl-classic	baseline	mixed
tls	nginx-pq	baseline	pass
tls	nginx-classic	baseline	mixed
tls	nginx-tls12	baseline	pass
tls	nginx-only	baseline	pass
tls	rsa-leaf-p256-ca	baseline	pass
tls	p256-leaf-rsa-ca	baseline	pass
tls	p384-leaf-ed25519-ca	baseline	pass
tls	ed25519-leaf-p384-ca	baseline	pass
tls	mldsa87-leaf-mldsa87-ca	baseline	pass
ssh	current	baseline	pass
ssh	hybrid	baseline	pass
ssh	classic	baseline	mixed
ssh	old	baseline	mixed
ssh	v96	baseline	mixed
ssh	dropbear	baseline	pass
ssh	asyncssh	baseline	mixed
ssh	upstream91	baseline	mixed
ssh	current-strict	baseline	pass
ssh	classic-strict	baseline	mixed
tls	go-pq	nsa-2026-12	pass
tls	go-pq-strict	nsa-2026-12	pass
tls	go-classic	nsa-2026-12	mixed
tls	go-only	nsa-2026-12	pass
tls	go-alternate	nsa-2026-12	mixed
tls	go-noresumption	nsa-2026-12	pass
tls	go-tls12	nsa-2026-12	mixed
tls	openssl-pq	nsa-2026-12	pass
tls	openssl-classic	nsa-2026-12	mixed
tls	openssl-allowed	nsa-2026-12	pass
tls	openssl-tls12	nsa-2026-12	mixed
tls	openssl-config	nsa-2026-12	pass
tls	caddy-pq	nsa-2026-12	pass
tls	haproxy-pq	nsa-2026-12	pass
tls	apache-pq	nsa-2026-12	pass
tls	envoy-pq	nsa-2026-12	pass
tls	boringssl-pq	nsa-2026-12	pass
tls	boringssl-classic	nsa-2026-12	mixed
tls	nginx-pq	nsa-2026-12	pass
tls	nginx-classic	nsa-2026-12	mixed
tls	nginx-tls12	nsa-2026-12	mixed
tls	nginx-only	nsa-2026-12	pass
tls	rsa-leaf-p256-ca	nsa-2026-12	pass
tls	p256-leaf-rsa-ca	nsa-2026-12	pass
tls	p384-leaf-ed25519-ca	nsa-2026-12	pass
tls	ed25519-leaf-p384-ca	nsa-2026-12	pass
tls	mldsa87-leaf-mldsa87-ca	nsa-2026-12	pass
ssh	current	nsa-2026-12	pass
ssh	hybrid	nsa-2026-12	pass
ssh	classic	nsa-2026-12	mixed
ssh	old	nsa-2026-12	mixed
ssh	v96	nsa-2026-12	mixed
ssh	dropbear	nsa-2026-12	pass
ssh	asyncssh	nsa-2026-12	mixed
ssh	upstream91	nsa-2026-12	mixed
ssh	current-strict	nsa-2026-12	pass
ssh	classic-strict	nsa-2026-12	mixed
tls	go-pq	cnsa-2.0	fail
tls	go-pq-strict	cnsa-2.0	fail
tls	go-classic	cnsa-2.0	fail
tls	go-only	cnsa-2.0	fail
tls	go-alternate	cnsa-2.0	fail
tls	go-noresumption	cnsa-2.0	fail
tls	go-tls12	cnsa-2.0	fail
tls	openssl-pq	cnsa-2.0	fail
tls	openssl-classic	cnsa-2.0	fail
tls	openssl-allowed	cnsa-2.0	fail
tls	openssl-tls12	cnsa-2.0	fail
tls	openssl-config	cnsa-2.0	fail
tls	caddy-pq	cnsa-2.0	fail
tls	haproxy-pq	cnsa-2.0	fail
tls	apache-pq	cnsa-2.0	fail
tls	envoy-pq	cnsa-2.0	fail
tls	boringssl-pq	cnsa-2.0	fail
tls	boringssl-classic	cnsa-2.0	fail
tls	nginx-pq	cnsa-2.0	fail
tls	nginx-classic	cnsa-2.0	fail
tls	nginx-tls12	cnsa-2.0	fail
tls	nginx-only	cnsa-2.0	fail
tls	rsa-leaf-p256-ca	cnsa-2.0	fail
tls	p256-leaf-rsa-ca	cnsa-2.0	fail
tls	p384-leaf-ed25519-ca	cnsa-2.0	fail
tls	ed25519-leaf-p384-ca	cnsa-2.0	fail
tls	mldsa87-leaf-mldsa87-ca	cnsa-2.0	pass
ssh	current	cnsa-2.0	fail
ssh	hybrid	cnsa-2.0	fail
ssh	classic	cnsa-2.0	fail
ssh	old	cnsa-2.0	fail
ssh	v96	cnsa-2.0	fail
ssh	dropbear	cnsa-2.0	fail
ssh	asyncssh	cnsa-2.0	fail
ssh	upstream91	cnsa-2.0	fail
ssh	current-strict	cnsa-2.0	fail
ssh	classic-strict	cnsa-2.0	fail
exit=0
```

## Additional TLS servers

```text
$ farm/tls-servers/run.sh BINARY OUTPUT_DIRECTORY
fixture	A1	A2	A3	A4	A5	B1	B2	B3	B4	B5	B6	grade	match
node	warn	warn	warn	pass	not-applicable	pass	error	pass	not-applicable	info	info	inconclusive	yes
jsse	pass	pass	warn	pass	warn	pass	error	pass	warn	warn	info	inconclusive	yes
bouncycastle	pass	pass	pass	pass	pass	pass	error	pass	not-applicable	warn	info	inconclusive	yes
dotnet	warn	warn	warn	pass	not-applicable	pass	error	pass	not-applicable	warn	info	inconclusive	yes
erlang	pass	warn	warn	pass	warn	pass	pass	pass	not-applicable	warn	info	mixed	yes
exit=0
```

## SSH client matrix

```text
$ farm/ssh/client-matrix.py BINARY OUTPUT_DIRECTORY
rows=108 matched=107 withheld=1
plink	0.83	R6-other-length	W	withheld	withheld	details withheld pending maintainer contact
exit=0
```

## TLS client matrix

```text
$ farm/tls-clients/collect.py TRACE_DIRECTORY OUTPUT_TSV
clients=21 cells=315 missing_traces=0
exit=0
```

## FuzzReadTLSClientHello

```text
$ go test ./internal/handshake -run ^$ -fuzz ^FuzzReadTLSClientHello$ -fuzztime=10m -parallel=4
fuzz: elapsed: 10m0s, execs: 19724105 (34738/sec), new interesting: 37 (total: 39)
fuzz: elapsed: 10m0s, execs: 19724105 (0/sec), new interesting: 37 (total: 39)
PASS
ok  	github.com/adilalperenciftci/pqdown/internal/handshake	600.168s
exit=0
```

## FuzzTLSHelloGroups

```text
$ go test ./internal/handshake -run ^$ -fuzz ^FuzzTLSHelloGroups$ -fuzztime=10m -parallel=4
fuzz: elapsed: 10m0s, execs: 20815478 (34615/sec), new interesting: 17 (total: 19)
fuzz: elapsed: 10m0s, execs: 20815478 (0/sec), new interesting: 17 (total: 19)
PASS
ok  	github.com/adilalperenciftci/pqdown/internal/handshake	600.045s
exit=0
```

## FuzzTLSRecordInspection

```text
$ go test ./internal/handshake -run ^$ -fuzz ^FuzzTLSRecordInspection$ -fuzztime=10m -parallel=4
fuzz: elapsed: 10m0s, execs: 30791552 (75904/sec), new interesting: 37 (total: 39)
fuzz: elapsed: 10m1s, execs: 30791552 (0/sec), new interesting: 37 (total: 39)
PASS
ok  	github.com/adilalperenciftci/pqdown/internal/handshake	601.037s
exit=0
```

## Six cross builds

```text
$ sha256sum binaries/*
0f7b06693173057d67a4bab7e46492cc9aecbece6bd0b5a4a21b268b781d5542  /srv/pqdown/matrix/verify-round2/binaries/pqdown-darwin-amd64
5f0ae8b736d2340edc901b4789ed0203a6f45f7847c4a8ab67a93d46a1b5ff48  /srv/pqdown/matrix/verify-round2/binaries/pqdown-darwin-arm64
a657d4e32b2b21ab2fd3f2943613c379951e668b5aa14744ac918806ba7b893a  /srv/pqdown/matrix/verify-round2/binaries/pqdown-linux-amd64
4e998b762c5a04be311bc95d8392f6399b0f37bcab19506e8d339fcac3b3f03c  /srv/pqdown/matrix/verify-round2/binaries/pqdown-linux-arm64
d28f3603a39368447c0a6002a60dcb98a10d4636eb365c66ac160d3c9ee91214  /srv/pqdown/matrix/verify-round2/binaries/pqdown-windows-amd64.exe
cea5ffc8413ad6b8dcfdd951d5567a6bb97109e0ca2c9b95952f5f856e533819  /srv/pqdown/matrix/verify-round2/binaries/pqdown-windows-arm64.exe
exit=0
```

## Private key headers

```text
$ rg -l 'BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY' .
(no output)
exit=1
```

## Private lab names and addresses

```text
$ rg -l -i -f /srv/pqdown/matrix/verify-round2/private-identifiers.txt .
(no output)
exit=1
```

## Token shapes

```text
$ rg -l 'sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}' .
(no output)
exit=1
```

## Gitleaks dir

```text
$ gitleaks dir --no-banner --redact=100 .
9:51PM INF scanned ~3036055 bytes (3.04 MB) in 618ms
9:51PM WRN leaks found: 1
exit=1
```

## Gitleaks git

```text
$ gitleaks git --no-banner --redact=100 .
9:51PM INF 64 commits scanned.
9:51PM INF scanned ~3231910 bytes (3.23 MB) in 906ms
9:51PM WRN leaks found: 2
exit=1
```

The directory scan found one false positive: the public SSH host-key SHA-256 fingerprint in README.md. The Git history scan found two historical occurrences of that same fingerprint. The initial directory scan also saw two temporary lab private keys under ignored `.audit-certs/`; that generated directory was removed before the final scan. No key was tracked or included in the package.

## Commit log

```text
$ git log --format='%h %an <%ae> %s'
4fd0f37 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Add five TLS server fixtures
7e8fd26 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Align release notes with client matrix
ebcb93c Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Reset alternate fixture before audit table
bc5160a Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Extend SSH client and server fixture coverage
f5335be Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Record loopback TLS client matrix
a57c6e6 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Add authenticated loopback TLS client responder
d6127bd Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Record verified SSH client response matrix
f6ed5d0 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Add SSH client response checks and Dropbear fixtures
4d916b7 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Document Dropbear ML-KEM validation before and after fix
1de2749 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Include cited rules in SSH conformance JSON
be3f1bb Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Cite SSH conformance requirements
fb49920 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Record older SSH fixture applicability
73e92a0 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Record transcript check on P-384 fixture
3875d11 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Exercise P-384 SSH hybrid validation
6e74273 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Clarify SSH matrix applicability
3b40645 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Document SSH conformance JSON fields
997cca3 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Add SSH hybrid conformance checks
0bb6564 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Record SSH farm expectations beside observations
7436e98 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Record final v0.2 verification
90071cf Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Add AWS-LC release to conformance farm
059db52 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Distinguish local TLS version errors from peer rejection
86acd3d Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Read SSH audit fixture table with fifth check
8474999 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Exercise changed retry hello and transcript checks
9033417 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Verify changed SSH KEXINIT through local relay
dd46b39 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Document audit and TLS conformance results
a21fba6 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Cover SSH input parsers with fuzz targets
cf7c861 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Stop audit probing after reset signals
7311751 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Add explicit TLS key share conformance checks
8fed898 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Compare audit pages against expected policy grades
a860474 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Record receipt of encrypted TLS handshake flight
874e443 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Show farm-tested remediation examples
5fc4e9f Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Verify hybrid-only server configuration recipes
81129fe Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Package audit as a container and composite action
c6f4260 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Exercise SSH checks against AsyncSSH
f31cb2f Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Report verified legacy TLS key exchange
c4d46c4 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Detect SSH after pre-identification lines
725b115 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Evaluate inventory observations from policy data
d7d89e8 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Inventory accepted TLS signature schemes
8cb02b3 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Verify ML-DSA TLS handshake signatures
e94a170 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Add certificate-chain audit fixtures
4fc44a4 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Recognize ML-DSA certificates and verified TLS groups
f141660 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Add endpoint audit command and farm runner
e78bb1d Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Correct curve inventory and policy citations
b583f46 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Render observed endpoint inventory against named policies
fa7eea8 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Add sourced audit policy profiles
23eedfd Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Probe advertised SSH host key algorithms separately
aa8fb86 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Cover upstream OpenSSH without strict key exchange
61d9a14 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Add loopback SSH server fixture farm
5acc485 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Ignore Dropbear KEX guess marker in inventory
fa0ce3c Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Add SSH key exchange checks
63cdc5b Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Update install instructions
770f1ab Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Record review verification and authorized host reports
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
exit=0
```
