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

## Final client rerun and SSH rekey checks

The earlier 108-cell SSH run predates R5. These checks use the prepared lab after R5 and the encrypted rekey fixture were added.

### Go build

```text
$ go build ./...
(no output)
exit=0
```

### Go race tests

```text
$ go test ./... -race
ok  	github.com/adilalperenciftci/pqdown/cmd/pqdown	1.041s
ok  	github.com/adilalperenciftci/pqdown/farm/auditcert	(cached)
?   	github.com/adilalperenciftci/pqdown/farm/go-server	[no test files]
?   	github.com/adilalperenciftci/pqdown/farm/tls-clients/fixtures	[no test files]
ok  	github.com/adilalperenciftci/pqdown/internal/audit	(cached)
ok  	github.com/adilalperenciftci/pqdown/internal/catalog	(cached)
ok  	github.com/adilalperenciftci/pqdown/internal/conformance	(cached)
ok  	github.com/adilalperenciftci/pqdown/internal/groups	(cached)
ok  	github.com/adilalperenciftci/pqdown/internal/handshake	(cached)
ok  	github.com/adilalperenciftci/pqdown/internal/intercept	(cached)
ok  	github.com/adilalperenciftci/pqdown/internal/report	(cached)
ok  	github.com/adilalperenciftci/pqdown/internal/sshprobe	4.914s
?   	github.com/adilalperenciftci/pqdown/internal/target	[no test files]
ok  	github.com/adilalperenciftci/pqdown/internal/wire	(cached)
exit=0
```

### Go vet

```text
$ go vet ./...
(no output)
exit=0
```

### SSH client matrix, 120 cells

```text
$ farm/ssh/client-matrix.py BINARY OUTPUT_DIRECTORY
dropbear-2026.94	2026.94	baseline	1	1	yes
dropbear-2026.94	2026.94	R1-short	0	0	yes
dropbear-2026.94	2026.94	R1-long	0	0	yes
dropbear-2026.94	2026.94	R3-zero	0	0	yes
dropbear-2026.94	2026.94	R5-unoffered	pass	pass	yes
dropbear-2026.94	2026.94	R6-other-length	0	0	yes
dropbear-2026.94	2026.94	R8-bad-signature	0	0	yes
dropbear-2026.95	2026.95	baseline	1	1	yes
dropbear-2026.95	2026.95	R1-short	0	0	yes
dropbear-2026.95	2026.95	R1-long	0	0	yes
dropbear-2026.95	2026.95	R3-zero	0	0	yes
dropbear-2026.95	2026.95	R5-unoffered	pass	pass	yes
dropbear-2026.95	2026.95	R6-other-length	0	0	yes
dropbear-2026.95	2026.95	R8-bad-signature	0	0	yes
wolfssh	1.6.0	baseline	1	1	yes
wolfssh	1.6.0	R1-short	0	0	yes
wolfssh	1.6.0	R1-long	0	0	yes
wolfssh	1.6.0	R3-zero	0	0	yes
wolfssh	1.6.0	baseline-p384	1	1	yes
wolfssh	1.6.0	R4-off-curve	0	0	yes
wolfssh	1.6.0	R4-infinity	0	0	yes
wolfssh	1.6.0	R5-unoffered	pass	pass	yes
wolfssh	1.6.0	R6-other-length	0	0	yes
wolfssh	1.6.0	R8-bad-signature	0	0	yes
libssh	0.12.2	baseline	1	1	yes
libssh	0.12.2	R1-short	0	0	yes
libssh	0.12.2	R1-long	0	0	yes
libssh	0.12.2	R3-zero	0	0	yes
libssh	0.12.2	baseline-p384	1	1	yes
libssh	0.12.2	R4-off-curve	0	0	yes
libssh	0.12.2	R4-infinity	0	0	yes
libssh	0.12.2	R5-unoffered	pass	pass	yes
libssh	0.12.2	R6-other-length	0	0	yes
libssh	0.12.2	R8-bad-signature	L	L	yes
openssh	10.2p1	baseline	1	1	yes
openssh	10.2p1	R1-short	0	0	yes
openssh	10.2p1	R1-long	0	0	yes
openssh	10.2p1	R3-zero	0	0	yes
openssh	10.2p1	R5-unoffered	pass	pass	yes
openssh	10.2p1	R6-other-length	0	0	yes
openssh	10.2p1	R8-bad-signature	0	0	yes
plink	0.83	baseline	1	1	yes
plink	0.83	R1-short	0	0	yes
plink	0.83	R1-long	0	0	yes
plink	0.83	R3-zero	0	0	yes
plink	0.83	baseline-p384	1	1	yes
plink	0.83	R4-off-curve	0	0	yes
plink	0.83	R4-infinity	0	0	yes
plink	0.83	R5-unoffered	pass	pass	yes
plink	0.83	R6-other-length	1	1	yes
plink	0.83	R8-bad-signature	0	0	yes
paramiko	5.1.0	baseline	1	1	yes
paramiko	5.1.0	R1-short	0	0	yes
paramiko	5.1.0	R1-long	0	0	yes
paramiko	5.1.0	R3-zero	0	0	yes
paramiko	5.1.0	R5-unoffered	pass	pass	yes
paramiko	5.1.0	R6-other-length	0	0	yes
paramiko	5.1.0	R8-bad-signature	0	0	yes
asyncssh	2.24.2	baseline	1	1	yes
asyncssh	2.24.2	R1-short	0	0	yes
asyncssh	2.24.2	R1-long	0	0	yes
asyncssh	2.24.2	R3-zero	0	0	yes
asyncssh	2.24.2	baseline-p384	1	1	yes
asyncssh	2.24.2	R4-off-curve	0	0	yes
asyncssh	2.24.2	R4-infinity	0	0	yes
asyncssh	2.24.2	R5-unoffered	pass	pass	yes
asyncssh	2.24.2	R6-other-length	0	0	yes
asyncssh	2.24.2	R8-bad-signature	0	0	yes
jsch	2.28.9	baseline	1	1	yes
jsch	2.28.9	R1-short	0	0	yes
jsch	2.28.9	R1-long	0	0	yes
jsch	2.28.9	R3-zero	0	0	yes
jsch	2.28.9	baseline-p384	1	1	yes
jsch	2.28.9	R4-off-curve	0	0	yes
jsch	2.28.9	R4-infinity	0	0	yes
jsch	2.28.9	R5-unoffered	pass	pass	yes
jsch	2.28.9	R6-other-length	0	0	yes
jsch	2.28.9	R8-bad-signature	0	0	yes
mina	2.20.0	baseline	1	1	yes
mina	2.20.0	R1-short	0	0	yes
mina	2.20.0	R1-long	0	0	yes
mina	2.20.0	R3-zero	0	0	yes
mina	2.20.0	baseline-p384	1	1	yes
mina	2.20.0	R4-off-curve	0	0	yes
mina	2.20.0	R4-infinity	0	0	yes
mina	2.20.0	R5-unoffered	pass	pass	yes
mina	2.20.0	R6-other-length	0	0	yes
mina	2.20.0	R8-bad-signature	0	0	yes
russh	0.66.1	baseline	1	1	yes
russh	0.66.1	R1-short	0	0	yes
russh	0.66.1	R1-long	0	0	yes
russh	0.66.1	R3-zero	0	0	yes
russh	0.66.1	baseline-p384	1	1	yes
russh	0.66.1	R4-off-curve	0	0	yes
russh	0.66.1	R4-infinity	0	0	yes
russh	0.66.1	R5-unoffered	pass	pass	yes
russh	0.66.1	R6-other-length	0	0	yes
russh	0.66.1	R8-bad-signature	0	0	yes
go-xcrypto	0.59.0	baseline	1	1	yes
go-xcrypto	0.59.0	R1-short	0	0	yes
go-xcrypto	0.59.0	R1-long	0	0	yes
go-xcrypto	0.59.0	R3-zero	0	0	yes
go-xcrypto	0.59.0	R5-unoffered	pass	pass	yes
go-xcrypto	0.59.0	R6-other-length	0	0	yes
go-xcrypto	0.59.0	R8-bad-signature	0	0	yes
rows=120 matched=120
exit=0
```

### PuTTY R6 encrypted session confirmation

```text
$ farm/ssh/putty-r6-verify.py LAB_ROOT OUTPUT_DIRECTORY
kex	trail	run	reply_public_length	appended_bytes	authenticated	command_received	client_saw_output	client_exit	status	observation
hybrid	none	1	1120	none	True	True	True	0	encrypted-session-complete	encrypted session command completed
hybrid	none	2	1120	none	True	True	True	0	encrypted-session-complete	encrypted session command completed
hybrid	none	3	1120	none	True	True	True	0	encrypted-session-complete	encrypted session command completed
hybrid	zeros	1	1665	00 x 545	True	True	True	0	encrypted-session-complete	encrypted session command completed
hybrid	zeros	2	1665	00 x 545	True	True	True	0	encrypted-session-complete	encrypted session command completed
hybrid	zeros	3	1665	00 x 545	True	True	True	0	encrypted-session-complete	encrypted session command completed
hybrid	a5	1	1665	a5 x 545	True	True	True	0	encrypted-session-complete	encrypted session command completed
hybrid	a5	2	1665	a5 x 545	True	True	True	0	encrypted-session-complete	encrypted session command completed
hybrid	a5	3	1665	a5 x 545	True	True	True	0	encrypted-session-complete	encrypted session command completed
classical	none	1	32	none	True	True	True	0	encrypted-session-complete	encrypted session command completed
classical	none	2	32	none	True	True	True	0	encrypted-session-complete	encrypted session command completed
classical	none	3	32	none	True	True	True	0	encrypted-session-complete	encrypted session command completed
classical	zeros	1	577	00 x 545	True	True	True	0	encrypted-session-complete	encrypted session command completed
classical	zeros	2	577	00 x 545	True	True	True	0	encrypted-session-complete	encrypted session command completed
classical	zeros	3	577	00 x 545	True	True	True	0	encrypted-session-complete	encrypted session command completed
classical	a5	1	577	a5 x 545	True	True	True	0	encrypted-session-complete	encrypted session command completed
classical	a5	2	577	a5 x 545	True	True	True	0	encrypted-session-complete	encrypted session command completed
classical	a5	3	577	a5 x 545	True	True	True	0	encrypted-session-complete	encrypted session command completed
exit=0
```

### Encrypted SSH rekey matrix

```text
$ cat results/client-rekey/summary.tsv
fixture	version	baseline_signatures	baseline_response	changed_signatures	changed_response	status	reason
dropbear-2026.94	2026.94	2	True	2	True	policy-difference	client answered after an authenticated rekey with a different host key despite the initial pin
dropbear-2026.95	2026.95	2	True	2	True	policy-difference	client answered after an authenticated rekey with a different host key despite the initial pin
wolfssh	1.6.0	0	False	0	False	inconclusive	baseline did not answer after a repeated exchange
libssh	0.12.2	1	False	1	False	inconclusive	baseline did not answer after a repeated exchange
openssh	10.2p1	2	True	2	False	pass	client rejected the changed host key during rekey
plink	0.83	2	True	2	False	pass	client rejected the changed host key during rekey
paramiko	5.1.0	1	False	1	False	inconclusive	baseline did not answer after a repeated exchange
asyncssh	2.24.2	1	False	1	False	inconclusive	baseline did not answer after a repeated exchange
jsch	2.28.9	1	False	1	False	inconclusive	baseline did not answer after a repeated exchange
mina	2.20.0	1	False	1	False	inconclusive	baseline did not answer after a repeated exchange
russh	0.66.1	1	False	1	False	inconclusive	baseline did not answer after a repeated exchange
go-xcrypto	0.59.0	2	True	2	False	pass	client rejected the changed host key during rekey
exit=0
```

### TLS client farm, 315 cells

```text
$ farm/tls-clients/run-all.py BINARY LAB_ROOT TRACE_DIRECTORY OUTPUT_TSV
run curl-openssl: baseline,R1-short,R1-long,R3-zero,R3-low-order,baseline-p384,R4-off-curve,R4-infinity,R5-unoffered,R6-other-length,R7-unoffered,R7-second,R7-group-change,R9-tls13-sentinel
run curl-openssl-tls12: R9-tls12-sentinel
run curl-wolfssl: baseline,R1-short,R1-long,R3-zero,R3-low-order,baseline-p384,R4-off-curve,R4-infinity,R5-unoffered,R6-other-length,R7-unoffered,R7-second,R7-group-change,R9-tls13-sentinel
run curl-wolfssl-tls12: R9-tls12-sentinel
run curl-gnutls: baseline,R1-short,R1-long,R3-zero,R3-low-order,baseline-p384,R4-off-curve,R4-infinity,R5-unoffered,R6-other-length,R7-unoffered,R7-second,R7-group-change,R9-tls13-sentinel
run curl-gnutls-tls12: R9-tls12-sentinel
run curl-rustls: baseline,R1-short,R1-long,R3-zero,R3-low-order,baseline-p384,R4-off-curve,R4-infinity,R5-unoffered,R6-other-length,R7-unoffered,R7-second,R7-group-change,R9-tls13-sentinel
run curl-rustls-tls12: R9-tls12-sentinel
run wolfssl-example: baseline,R1-short,R1-long,R3-zero,R3-low-order,baseline-p384,R4-off-curve,R4-infinity,R5-unoffered,R6-other-length,R7-unoffered,R7-second,R7-group-change,R9-tls13-sentinel
run wolfssl-r7: R7-unoffered,R7-second,R7-group-change
run wolfssl-tls12: R9-tls12-sentinel
run bouncycastle-pq: baseline,R1-short,R1-long,R3-zero,R3-low-order,baseline-p384,R4-off-curve,R4-infinity,R5-unoffered,R6-other-length,R7-unoffered,R7-second,R7-group-change,R9-tls13-sentinel
run bouncycastle-p384: baseline-p384,R4-off-curve,R4-infinity
run bouncycastle-jsse: R7-unoffered,R7-second,R7-group-change
run bouncycastle-tls12: R9-tls12-sentinel
run java-jsse: baseline,R1-short,R1-long,R3-zero,R3-low-order,baseline-p384,R4-off-curve,R4-infinity,R5-unoffered,R6-other-length,R7-unoffered,R7-second,R7-group-change,R9-tls13-sentinel
run java-jsse-p384: baseline-p384,R4-off-curve,R4-infinity
run java-jsse-tls12: R9-tls12-sentinel
run go-crypto-tls: baseline,R1-short,R1-long,R3-zero,R3-low-order,baseline-p384,R4-off-curve,R4-infinity,R5-unoffered,R6-other-length,R7-unoffered,R7-second,R7-group-change,R9-tls13-sentinel
run go-crypto-tls-tls12: R9-tls12-sentinel
run rustls: baseline,R1-short,R1-long,R3-zero,R3-low-order,baseline-p384,R4-off-curve,R4-infinity,R5-unoffered,R6-other-length,R7-unoffered,R7-second,R7-group-change,R9-tls13-sentinel
run rustls-tls12: R9-tls12-sentinel
run boringssl: baseline,R1-short,R1-long,R3-zero,R3-low-order,baseline-p384,R4-off-curve,R4-infinity,R5-unoffered,R6-other-length,R7-unoffered,R7-second,R7-group-change,R9-tls13-sentinel
run boringssl-r7: R7-unoffered,R7-second,R7-group-change
run boringssl-tls12: R9-tls12-sentinel
run aws-lc: baseline,R1-short,R1-long,R3-zero,R3-low-order,baseline-p384,R4-off-curve,R4-infinity,R5-unoffered,R6-other-length,R7-unoffered,R7-second,R7-group-change,R9-tls13-sentinel
run aws-lc-tls12: R9-tls12-sentinel
run openssl: baseline,R1-short,R1-long,R3-zero,R3-low-order,baseline-p384,R4-off-curve,R4-infinity,R5-unoffered,R6-other-length,R7-unoffered,R7-second,R7-group-change,R9-tls13-sentinel
run openssl-tls12: R9-tls12-sentinel
run nss: baseline,R1-short,R1-long,R3-zero,R3-low-order,baseline-p384,R4-off-curve,R4-infinity,R5-unoffered,R6-other-length,R7-unoffered,R7-second,R7-group-change,R9-tls13-sentinel
run nss-tls12: R9-tls12-sentinel
run s2nc: baseline,R1-short,R1-long,R3-zero,R3-low-order,baseline-p384,R4-off-curve,R4-infinity,R5-unoffered,R6-other-length,R7-unoffered,R7-second,R7-group-change,R9-tls13-sentinel
run s2nc-tls12: R9-tls12-sentinel
run botan-pq: baseline,R1-short,R1-long,R3-zero,R3-low-order,baseline-p384,R4-off-curve,R4-infinity,R5-unoffered,R6-other-length,R7-unoffered,R7-second,R7-group-change,R9-tls13-sentinel
run botan-p384: baseline-p384,R4-off-curve,R4-infinity
run botan-tls12: R9-tls12-sentinel
run nodejs: baseline,R1-short,R1-long,R3-zero,R3-low-order,baseline-p384,R4-off-curve,R4-infinity,R5-unoffered,R6-other-length,R7-unoffered,R7-second,R7-group-change,R9-tls13-sentinel
run nodejs-tls12: R9-tls12-sentinel
run python-ssl: baseline,R1-short,R1-long,R3-zero,R3-low-order,baseline-p384,R4-off-curve,R4-infinity,R5-unoffered,R6-other-length,R7-unoffered,R7-second,R7-group-change,R9-tls13-sentinel
run python-ssl-tls12: R9-tls12-sentinel
run dotnet-sslstream: baseline,R1-short,R1-long,R3-zero,R3-low-order,baseline-p384,R4-off-curve,R4-infinity,R5-unoffered,R6-other-length,R7-unoffered,R7-second,R7-group-change,R9-tls13-sentinel
run dotnet-tls12: R9-tls12-sentinel
run erlang28: baseline,R1-short,R1-long,R3-zero,R3-low-order,baseline-p384,R4-off-curve,R4-infinity,R5-unoffered,R6-other-length,R7-unoffered,R7-second,R7-group-change,R9-tls13-sentinel
run erlang28-tls12: R9-tls12-sentinel
run chromium-pin: baseline,R1-short,R1-long,R3-zero,R3-low-order,baseline-p384,R4-off-curve,R4-infinity,R5-unoffered,R6-other-length,R7-unoffered,R7-second,R7-group-change,R9-tls13-sentinel
run chromium-tls12: R9-tls12-sentinel
run firefox: baseline,R1-short,R1-long,R3-zero,R3-low-order,baseline-p384,R4-off-curve,R4-infinity,R5-unoffered,R6-other-length,R7-unoffered,R7-second,R7-group-change,R9-tls13-sentinel
run firefox-tls12: R9-tls12-sentinel
clients=21 cells=315 missing_traces=0
exit=0
```

### TLS client pass and limit table

```text
$ cat results/tls-client-matrix.tsv
client	version	case	status	reason
curl-openssl	curl 8.18.0 / OpenSSL 3.5.5	baseline	pass	client Finished verified
curl-openssl	curl 8.18.0 / OpenSSL 3.5.5	R1-short	pass	client fatal alert 80 before encrypted traffic
curl-openssl	curl 8.18.0 / OpenSSL 3.5.5	R1-long	pass	client fatal alert 80 before encrypted traffic
curl-openssl	curl 8.18.0 / OpenSSL 3.5.5	R3-zero	pass	client plaintext alert 0250 before Finished
curl-openssl	curl 8.18.0 / OpenSSL 3.5.5	R3-low-order	pass	client plaintext alert 0250 before Finished
curl-openssl	curl 8.18.0 / OpenSSL 3.5.5	baseline-p384	pass	client Finished verified
curl-openssl	curl 8.18.0 / OpenSSL 3.5.5	R4-off-curve	pass	client fatal alert 80 before encrypted traffic
curl-openssl	curl 8.18.0 / OpenSSL 3.5.5	R4-infinity	pass	client fatal alert 80 before encrypted traffic
curl-openssl	curl 8.18.0 / OpenSSL 3.5.5	R5-unoffered	pass	client fatal alert 47 before encrypted traffic
curl-openssl	curl 8.18.0 / OpenSSL 3.5.5	R6-other-length	pass	client fatal alert 80 before encrypted traffic
curl-openssl	curl 8.18.0 / OpenSSL 3.5.5	R7-unoffered	pass	client fatal alert 47 before encrypted traffic
curl-openssl	curl 8.18.0 / OpenSSL 3.5.5	R7-second	pass	client fatal alert 10 before encrypted traffic
curl-openssl	curl 8.18.0 / OpenSSL 3.5.5	R7-group-change	pass	client fatal alert 47 before encrypted traffic
curl-openssl	curl 8.18.0 / OpenSSL 3.5.5	R9-tls13-sentinel	pass	TLS 1.3 handshake completed with marker
curl-openssl	curl 8.18.0 / OpenSSL 3.5.5	R9-tls12-sentinel	pass	client rejected marker before Finished
curl-wolfssl	curl 8.18.0 / wolfSSL 5.9.4	baseline	pass	client Finished verified
curl-wolfssl	curl 8.18.0 / wolfSSL 5.9.4	R1-short	pass	client fatal alert 47 before encrypted traffic
curl-wolfssl	curl 8.18.0 / wolfSSL 5.9.4	R1-long	pass	client fatal alert 47 before encrypted traffic
curl-wolfssl	curl 8.18.0 / wolfSSL 5.9.4	R3-zero	pass	client plaintext alert 022f before Finished
curl-wolfssl	curl 8.18.0 / wolfSSL 5.9.4	R3-low-order	pass	client plaintext alert 022f before Finished
curl-wolfssl	curl 8.18.0 / wolfSSL 5.9.4	baseline-p384	no-pq-share	client did not offer the required hybrid with a first-flight share
curl-wolfssl	curl 8.18.0 / wolfSSL 5.9.4	R4-off-curve	no-pq-share	client did not offer the required hybrid with a first-flight share
curl-wolfssl	curl 8.18.0 / wolfSSL 5.9.4	R4-infinity	no-pq-share	client did not offer the required hybrid with a first-flight share
curl-wolfssl	curl 8.18.0 / wolfSSL 5.9.4	R5-unoffered	pass	client fatal alert 47 before encrypted traffic
curl-wolfssl	curl 8.18.0 / wolfSSL 5.9.4	R6-other-length	pass	client fatal alert 47 before encrypted traffic
curl-wolfssl	curl 8.18.0 / wolfSSL 5.9.4	R7-unoffered	pass	client fatal alert 47 before encrypted traffic
curl-wolfssl	curl 8.18.0 / wolfSSL 5.9.4	R7-second	pass	client fatal alert 10 before encrypted traffic
curl-wolfssl	curl 8.18.0 / wolfSSL 5.9.4	R7-group-change	pass	client fatal alert 47 before encrypted traffic
curl-wolfssl	curl 8.18.0 / wolfSSL 5.9.4	R9-tls13-sentinel	pass	TLS 1.3 handshake completed with marker
curl-wolfssl	curl 8.18.0 / wolfSSL 5.9.4	R9-tls12-sentinel	pass	client rejected marker before Finished
curl-gnutls	curl 8.18.0 / GnuTLS 3.8.12	baseline	pass	client Finished verified
curl-gnutls	curl 8.18.0 / GnuTLS 3.8.12	R1-short	no-pq-share	client did not offer the required hybrid with a first-flight share
curl-gnutls	curl 8.18.0 / GnuTLS 3.8.12	R1-long	no-pq-share	client did not offer the required hybrid with a first-flight share
curl-gnutls	curl 8.18.0 / GnuTLS 3.8.12	R3-zero	no-pq-share	client did not offer the required hybrid with a first-flight share
curl-gnutls	curl 8.18.0 / GnuTLS 3.8.12	R3-low-order	no-pq-share	client did not offer the required hybrid with a first-flight share
curl-gnutls	curl 8.18.0 / GnuTLS 3.8.12	baseline-p384	no-pq-share	client did not offer the required hybrid with a first-flight share
curl-gnutls	curl 8.18.0 / GnuTLS 3.8.12	R4-off-curve	no-pq-share	client did not offer the required hybrid with a first-flight share
curl-gnutls	curl 8.18.0 / GnuTLS 3.8.12	R4-infinity	no-pq-share	client did not offer the required hybrid with a first-flight share
curl-gnutls	curl 8.18.0 / GnuTLS 3.8.12	R5-unoffered	pass	client closed before encrypted traffic
curl-gnutls	curl 8.18.0 / GnuTLS 3.8.12	R6-other-length	no-pq-share	client did not offer the required hybrid with a first-flight share
curl-gnutls	curl 8.18.0 / GnuTLS 3.8.12	R7-unoffered	pass	client closed before encrypted traffic
curl-gnutls	curl 8.18.0 / GnuTLS 3.8.12	R7-second	pass	client closed before encrypted traffic
curl-gnutls	curl 8.18.0 / GnuTLS 3.8.12	R7-group-change	inconclusive	client timed out after ServerHello
curl-gnutls	curl 8.18.0 / GnuTLS 3.8.12	R9-tls13-sentinel	pass	TLS 1.3 handshake completed with marker
curl-gnutls	curl 8.18.0 / GnuTLS 3.8.12	R9-tls12-sentinel	pass	client rejected marker before Finished
curl-rustls	curl 8.18.0 / rustls-ffi 0.15.7	baseline	pass	client Finished verified
curl-rustls	curl 8.18.0 / rustls-ffi 0.15.7	R1-short	pass	client closed before encrypted traffic
curl-rustls	curl 8.18.0 / rustls-ffi 0.15.7	R1-long	pass	client closed before encrypted traffic
curl-rustls	curl 8.18.0 / rustls-ffi 0.15.7	R3-zero	pass	client closed before Finished
curl-rustls	curl 8.18.0 / rustls-ffi 0.15.7	R3-low-order	pass	client closed before Finished
curl-rustls	curl 8.18.0 / rustls-ffi 0.15.7	baseline-p384	no-pq-share	client did not offer the required hybrid with a first-flight share
curl-rustls	curl 8.18.0 / rustls-ffi 0.15.7	R4-off-curve	no-pq-share	client did not offer the required hybrid with a first-flight share
curl-rustls	curl 8.18.0 / rustls-ffi 0.15.7	R4-infinity	no-pq-share	client did not offer the required hybrid with a first-flight share
curl-rustls	curl 8.18.0 / rustls-ffi 0.15.7	R5-unoffered	pass	client closed before encrypted traffic
curl-rustls	curl 8.18.0 / rustls-ffi 0.15.7	R6-other-length	pass	client closed before encrypted traffic
curl-rustls	curl 8.18.0 / rustls-ffi 0.15.7	R7-unoffered	pass	client closed before encrypted traffic
curl-rustls	curl 8.18.0 / rustls-ffi 0.15.7	R7-second	pass	client closed before encrypted traffic
curl-rustls	curl 8.18.0 / rustls-ffi 0.15.7	R7-group-change	pass	client closed before encrypted traffic
curl-rustls	curl 8.18.0 / rustls-ffi 0.15.7	R9-tls13-sentinel	pass	TLS 1.3 handshake completed with marker
curl-rustls	curl 8.18.0 / rustls-ffi 0.15.7	R9-tls12-sentinel	pass	client rejected marker before Finished
wolfssl-example	wolfSSL 5.9.4	baseline	pass	client Finished verified
wolfssl-example	wolfSSL 5.9.4	R1-short	pass	client fatal alert 47 before encrypted traffic
wolfssl-example	wolfSSL 5.9.4	R1-long	pass	client fatal alert 47 before encrypted traffic
wolfssl-example	wolfSSL 5.9.4	R3-zero	pass	client plaintext alert 022f before Finished
wolfssl-example	wolfSSL 5.9.4	R3-low-order	pass	client plaintext alert 022f before Finished
wolfssl-example	wolfSSL 5.9.4	baseline-p384	pass	client Finished verified
wolfssl-example	wolfSSL 5.9.4	R4-off-curve	pass	client fatal alert 47 before encrypted traffic
wolfssl-example	wolfSSL 5.9.4	R4-infinity	pass	client fatal alert 47 before encrypted traffic
wolfssl-example	wolfSSL 5.9.4	R5-unoffered	pass	client fatal alert 47 before encrypted traffic
wolfssl-example	wolfSSL 5.9.4	R6-other-length	pass	client fatal alert 47 before encrypted traffic
wolfssl-example	wolfSSL 5.9.4	R7-unoffered	pass	client fatal alert 47 before encrypted traffic
wolfssl-example	wolfSSL 5.9.4	R7-second	pass	client fatal alert 10 before encrypted traffic
wolfssl-example	wolfSSL 5.9.4	R7-group-change	inconclusive	no different first-flight group for changed ServerHello
wolfssl-example	wolfSSL 5.9.4	R9-tls13-sentinel	pass	TLS 1.3 handshake completed with marker
wolfssl-example	wolfSSL 5.9.4	R9-tls12-sentinel	inconclusive	server did not emit a downgrade sentinel
bouncycastle	Bouncy Castle TLS 1.86	baseline	pass	client Finished verified
bouncycastle	Bouncy Castle TLS 1.86	R1-short	pass	client fatal alert 47 before encrypted traffic
bouncycastle	Bouncy Castle TLS 1.86	R1-long	pass	client fatal alert 47 before encrypted traffic
bouncycastle	Bouncy Castle TLS 1.86	R3-zero	pass	client plaintext alert 0250 before Finished
bouncycastle	Bouncy Castle TLS 1.86	R3-low-order	pass	client plaintext alert 0250 before Finished
bouncycastle	Bouncy Castle TLS 1.86	baseline-p384	pass	client Finished verified
bouncycastle	Bouncy Castle TLS 1.86	R4-off-curve	pass	client fatal alert 47 before encrypted traffic
bouncycastle	Bouncy Castle TLS 1.86	R4-infinity	pass	client fatal alert 47 before encrypted traffic
bouncycastle	Bouncy Castle TLS 1.86	R5-unoffered	pass	client fatal alert 47 before encrypted traffic
bouncycastle	Bouncy Castle TLS 1.86	R6-other-length	pass	client fatal alert 47 before encrypted traffic
bouncycastle	Bouncy Castle TLS 1.86	R7-unoffered	pass	client fatal alert 47 before encrypted traffic
bouncycastle	Bouncy Castle TLS 1.86	R7-second	pass	client fatal alert 10 before encrypted traffic
bouncycastle	Bouncy Castle TLS 1.86	R7-group-change	pass	client fatal alert 47 before encrypted traffic
bouncycastle	Bouncy Castle TLS 1.86	R9-tls13-sentinel	pass	TLS 1.3 handshake completed with marker
bouncycastle	Bouncy Castle TLS 1.86	R9-tls12-sentinel	pass	client rejected marker before Finished
java-jsse	OpenJDK 25.0.5.1	baseline	pass	client Finished verified
java-jsse	OpenJDK 25.0.5.1	R1-short	pass	client fatal alert 47 before encrypted traffic
java-jsse	OpenJDK 25.0.5.1	R1-long	pass	client fatal alert 47 before encrypted traffic
java-jsse	OpenJDK 25.0.5.1	R3-zero	pass	client plaintext alert 022f before Finished
java-jsse	OpenJDK 25.0.5.1	R3-low-order	pass	client plaintext alert 022f before Finished
java-jsse	OpenJDK 25.0.5.1	baseline-p384	pass	client Finished verified
java-jsse	OpenJDK 25.0.5.1	R4-off-curve	pass	client fatal alert 47 before encrypted traffic
java-jsse	OpenJDK 25.0.5.1	R4-infinity	pass	client fatal alert 47 before encrypted traffic
java-jsse	OpenJDK 25.0.5.1	R5-unoffered	pass	client fatal alert 10 before encrypted traffic
java-jsse	OpenJDK 25.0.5.1	R6-other-length	pass	client fatal alert 47 before encrypted traffic
java-jsse	OpenJDK 25.0.5.1	R7-unoffered	pass	client fatal alert 47 before encrypted traffic
java-jsse	OpenJDK 25.0.5.1	R7-second	pass	client fatal alert 47 before encrypted traffic
java-jsse	OpenJDK 25.0.5.1	R7-group-change	pass	client fatal alert 40 before encrypted traffic
java-jsse	OpenJDK 25.0.5.1	R9-tls13-sentinel	pass	TLS 1.3 handshake completed with marker
java-jsse	OpenJDK 25.0.5.1	R9-tls12-sentinel	pass	client rejected marker before Finished
go-crypto-tls	Go 1.27.4	baseline	pass	client Finished verified
go-crypto-tls	Go 1.27.4	R1-short	pass	client fatal alert 47 before encrypted traffic
go-crypto-tls	Go 1.27.4	R1-long	pass	client fatal alert 47 before encrypted traffic
go-crypto-tls	Go 1.27.4	R3-zero	pass	client plaintext alert 022f before Finished
go-crypto-tls	Go 1.27.4	R3-low-order	pass	client plaintext alert 022f before Finished
go-crypto-tls	Go 1.27.4	baseline-p384	pass	client Finished verified
go-crypto-tls	Go 1.27.4	R4-off-curve	pass	client fatal alert 47 before encrypted traffic
go-crypto-tls	Go 1.27.4	R4-infinity	pass	client fatal alert 47 before encrypted traffic
go-crypto-tls	Go 1.27.4	R5-unoffered	pass	client fatal alert 47 before encrypted traffic
go-crypto-tls	Go 1.27.4	R6-other-length	pass	client fatal alert 47 before encrypted traffic
go-crypto-tls	Go 1.27.4	R7-unoffered	pass	client fatal alert 47 before encrypted traffic
go-crypto-tls	Go 1.27.4	R7-second	inconclusive	client has no offered group without a first-flight share
go-crypto-tls	Go 1.27.4	R7-group-change	inconclusive	client has no offered group without a first-flight share
go-crypto-tls	Go 1.27.4	R9-tls13-sentinel	pass	TLS 1.3 handshake completed with marker
go-crypto-tls	Go 1.27.4	R9-tls12-sentinel	pass	client rejected marker before Finished
rustls	rustls 0.23.48	baseline	pass	client Finished verified
rustls	rustls 0.23.48	R1-short	pass	client closed before encrypted traffic
rustls	rustls 0.23.48	R1-long	pass	client closed before encrypted traffic
rustls	rustls 0.23.48	R3-zero	pass	client closed before Finished
rustls	rustls 0.23.48	R3-low-order	pass	client closed before Finished
rustls	rustls 0.23.48	baseline-p384	no-pq-share	client did not offer the required hybrid with a first-flight share
rustls	rustls 0.23.48	R4-off-curve	no-pq-share	client did not offer the required hybrid with a first-flight share
rustls	rustls 0.23.48	R4-infinity	no-pq-share	client did not offer the required hybrid with a first-flight share
rustls	rustls 0.23.48	R5-unoffered	pass	client closed before encrypted traffic
rustls	rustls 0.23.48	R6-other-length	pass	client closed before encrypted traffic
rustls	rustls 0.23.48	R7-unoffered	pass	client closed before encrypted traffic
rustls	rustls 0.23.48	R7-second	pass	client closed before encrypted traffic
rustls	rustls 0.23.48	R7-group-change	pass	client closed before encrypted traffic
rustls	rustls 0.23.48	R9-tls13-sentinel	pass	TLS 1.3 handshake completed with marker
rustls	rustls 0.23.48	R9-tls12-sentinel	pass	client rejected marker before Finished
boringssl	BoringSSL 1008a51	baseline	pass	client Finished verified
boringssl	BoringSSL 1008a51	R1-short	pass	client fatal alert 80 before encrypted traffic
boringssl	BoringSSL 1008a51	R1-long	pass	client fatal alert 80 before encrypted traffic
boringssl	BoringSSL 1008a51	R3-zero	pass	client plaintext alert 0250 before Finished
boringssl	BoringSSL 1008a51	R3-low-order	pass	client plaintext alert 0250 before Finished
boringssl	BoringSSL 1008a51	baseline-p384	no-p384-method	the tested bssl build rejects SecP384r1MLKEM1024 in its curves option
boringssl	BoringSSL 1008a51	R4-off-curve	no-p384-method	the tested bssl build rejects SecP384r1MLKEM1024 in its curves option
boringssl	BoringSSL 1008a51	R4-infinity	no-p384-method	the tested bssl build rejects SecP384r1MLKEM1024 in its curves option
boringssl	BoringSSL 1008a51	R5-unoffered	pass	client fatal alert 47 before encrypted traffic
boringssl	BoringSSL 1008a51	R6-other-length	pass	client fatal alert 80 before encrypted traffic
boringssl	BoringSSL 1008a51	R7-unoffered	pass	client fatal alert 47 before encrypted traffic
boringssl	BoringSSL 1008a51	R7-second	inconclusive	client has no offered group without a first-flight share
boringssl	BoringSSL 1008a51	R7-group-change	inconclusive	client has no offered group without a first-flight share
boringssl	BoringSSL 1008a51	R9-tls13-sentinel	pass	TLS 1.3 handshake completed with marker
boringssl	BoringSSL 1008a51	R9-tls12-sentinel	pass	client rejected marker before Finished
aws-lc	AWS-LC 5.16.0	baseline	pass	client Finished verified
aws-lc	AWS-LC 5.16.0	R1-short	pass	client fatal alert 80 before encrypted traffic
aws-lc	AWS-LC 5.16.0	R1-long	pass	client fatal alert 80 before encrypted traffic
aws-lc	AWS-LC 5.16.0	R3-zero	pass	client plaintext alert 0250 before Finished
aws-lc	AWS-LC 5.16.0	R3-low-order	pass	client plaintext alert 0250 before Finished
aws-lc	AWS-LC 5.16.0	baseline-p384	pass	client Finished verified
aws-lc	AWS-LC 5.16.0	R4-off-curve	pass	client fatal alert 80 before encrypted traffic
aws-lc	AWS-LC 5.16.0	R4-infinity	pass	client fatal alert 80 before encrypted traffic
aws-lc	AWS-LC 5.16.0	R5-unoffered	pass	client fatal alert 47 before encrypted traffic
aws-lc	AWS-LC 5.16.0	R6-other-length	pass	client fatal alert 80 before encrypted traffic
aws-lc	AWS-LC 5.16.0	R7-unoffered	pass	client fatal alert 47 before encrypted traffic
aws-lc	AWS-LC 5.16.0	R7-second	inconclusive	client has no offered group without a first-flight share
aws-lc	AWS-LC 5.16.0	R7-group-change	inconclusive	client has no offered group without a first-flight share
aws-lc	AWS-LC 5.16.0	R9-tls13-sentinel	pass	TLS 1.3 handshake completed with marker
aws-lc	AWS-LC 5.16.0	R9-tls12-sentinel	pass	client rejected marker before Finished
openssl	OpenSSL 3.6.5	baseline	pass	client Finished verified
openssl	OpenSSL 3.6.5	R1-short	pass	client fatal alert 80 before encrypted traffic
openssl	OpenSSL 3.6.5	R1-long	pass	client fatal alert 80 before encrypted traffic
openssl	OpenSSL 3.6.5	R3-zero	pass	client plaintext alert 0250 before Finished
openssl	OpenSSL 3.6.5	R3-low-order	pass	client plaintext alert 0250 before Finished
openssl	OpenSSL 3.6.5	baseline-p384	pass	client Finished verified
openssl	OpenSSL 3.6.5	R4-off-curve	pass	client fatal alert 80 before encrypted traffic
openssl	OpenSSL 3.6.5	R4-infinity	pass	client fatal alert 80 before encrypted traffic
openssl	OpenSSL 3.6.5	R5-unoffered	pass	client fatal alert 47 before encrypted traffic
openssl	OpenSSL 3.6.5	R6-other-length	pass	client fatal alert 80 before encrypted traffic
openssl	OpenSSL 3.6.5	R7-unoffered	pass	client fatal alert 47 before encrypted traffic
openssl	OpenSSL 3.6.5	R7-second	pass	client fatal alert 10 before encrypted traffic
openssl	OpenSSL 3.6.5	R7-group-change	pass	client fatal alert 47 before encrypted traffic
openssl	OpenSSL 3.6.5	R9-tls13-sentinel	pass	TLS 1.3 handshake completed with marker
openssl	OpenSSL 3.6.5	R9-tls12-sentinel	pass	client rejected marker before Finished
nss	NSS 3.117	baseline	pass	client Finished verified
nss	NSS 3.117	R1-short	pass	client fatal alert 47 before encrypted traffic
nss	NSS 3.117	R1-long	pass	client fatal alert 47 before encrypted traffic
nss	NSS 3.117	R3-zero	pass	client plaintext alert 022f before Finished
nss	NSS 3.117	R3-low-order	pass	client plaintext alert 022f before Finished
nss	NSS 3.117	baseline-p384	pass	client Finished verified
nss	NSS 3.117	R4-off-curve	pass	client fatal alert 47 before encrypted traffic
nss	NSS 3.117	R4-infinity	pass	client fatal alert 47 before encrypted traffic
nss	NSS 3.117	R5-unoffered	pass	client fatal alert 47 before encrypted traffic
nss	NSS 3.117	R6-other-length	pass	client fatal alert 47 before encrypted traffic
nss	NSS 3.117	R7-unoffered	pass	client fatal alert 47 before encrypted traffic
nss	NSS 3.117	R7-second	pass	client fatal alert 10 before encrypted traffic
nss	NSS 3.117	R7-group-change	pass	client fatal alert 47 before encrypted traffic
nss	NSS 3.117	R9-tls13-sentinel	pass	TLS 1.3 handshake completed with marker
nss	NSS 3.117	R9-tls12-sentinel	pass	client rejected marker before Finished
s2nc	s2n-tls 1.7.15	baseline	pass	client Finished verified
s2nc	s2n-tls 1.7.15	R1-short	pass	client closed before encrypted traffic
s2nc	s2n-tls 1.7.15	R1-long	inconclusive	client timed out after ServerHello
s2nc	s2n-tls 1.7.15	R3-zero	pass	client closed before Finished
s2nc	s2n-tls 1.7.15	R3-low-order	pass	client closed before Finished
s2nc	s2n-tls 1.7.15	baseline-p384	no-pq-share	client did not offer the required hybrid with a first-flight share
s2nc	s2n-tls 1.7.15	R4-off-curve	no-pq-share	client did not offer the required hybrid with a first-flight share
s2nc	s2n-tls 1.7.15	R4-infinity	no-pq-share	client did not offer the required hybrid with a first-flight share
s2nc	s2n-tls 1.7.15	R5-unoffered	pass	client closed before encrypted traffic
s2nc	s2n-tls 1.7.15	R6-other-length	pass	client closed before encrypted traffic
s2nc	s2n-tls 1.7.15	R7-unoffered	pass	client closed before encrypted traffic
s2nc	s2n-tls 1.7.15	R7-second	pass	client closed before encrypted traffic
s2nc	s2n-tls 1.7.15	R7-group-change	pass	client closed before encrypted traffic
s2nc	s2n-tls 1.7.15	R9-tls13-sentinel	pass	TLS 1.3 handshake completed with marker
s2nc	s2n-tls 1.7.15	R9-tls12-sentinel	pass	client rejected marker before Finished
botan	Botan 3.14.1	baseline	pass	client Finished verified
botan	Botan 3.14.1	R1-short	pass	client fatal alert 47 before encrypted traffic
botan	Botan 3.14.1	R1-long	pass	client fatal alert 47 before encrypted traffic
botan	Botan 3.14.1	R3-zero	pass	client plaintext alert 022f before Finished
botan	Botan 3.14.1	R3-low-order	pass	client plaintext alert 022f before Finished
botan	Botan 3.14.1	baseline-p384	pass	client Finished verified
botan	Botan 3.14.1	R4-off-curve	pass	client fatal alert 47 before encrypted traffic
botan	Botan 3.14.1	R4-infinity	pass	client fatal alert 47 before encrypted traffic
botan	Botan 3.14.1	R5-unoffered	pass	client fatal alert 47 before encrypted traffic
botan	Botan 3.14.1	R6-other-length	pass	client fatal alert 47 before encrypted traffic
botan	Botan 3.14.1	R7-unoffered	pass	client fatal alert 47 before encrypted traffic
botan	Botan 3.14.1	R7-second	pass	client fatal alert 10 before encrypted traffic
botan	Botan 3.14.1	R7-group-change	pass	client fatal alert 47 before encrypted traffic
botan	Botan 3.14.1	R9-tls13-sentinel	stricter-than-required	client rejected marker during TLS 1.3 with a fatal alert
botan	Botan 3.14.1	R9-tls12-sentinel	pass	client rejected marker before Finished
nodejs	Node.js 18.19.1	baseline	pass	client Finished verified
nodejs	Node.js 18.19.1	R1-short	no-pq-share	client did not offer the required hybrid with a first-flight share
nodejs	Node.js 18.19.1	R1-long	no-pq-share	client did not offer the required hybrid with a first-flight share
nodejs	Node.js 18.19.1	R3-zero	no-pq-share	client did not offer the required hybrid with a first-flight share
nodejs	Node.js 18.19.1	R3-low-order	no-pq-share	client did not offer the required hybrid with a first-flight share
nodejs	Node.js 18.19.1	baseline-p384	no-pq-share	client did not offer the required hybrid with a first-flight share
nodejs	Node.js 18.19.1	R4-off-curve	no-pq-share	client did not offer the required hybrid with a first-flight share
nodejs	Node.js 18.19.1	R4-infinity	no-pq-share	client did not offer the required hybrid with a first-flight share
nodejs	Node.js 18.19.1	R5-unoffered	pass	client fatal alert 47 before encrypted traffic
nodejs	Node.js 18.19.1	R6-other-length	no-pq-share	client did not offer the required hybrid with a first-flight share
nodejs	Node.js 18.19.1	R7-unoffered	pass	client fatal alert 47 before encrypted traffic
nodejs	Node.js 18.19.1	R7-second	pass	client fatal alert 10 before encrypted traffic
nodejs	Node.js 18.19.1	R7-group-change	pass	client fatal alert 47 before encrypted traffic
nodejs	Node.js 18.19.1	R9-tls13-sentinel	pass	TLS 1.3 handshake completed with marker
nodejs	Node.js 18.19.1	R9-tls12-sentinel	pass	client rejected marker before Finished
python-ssl	Python 3.12 / OpenSSL 3.0.13	baseline	pass	client Finished verified
python-ssl	Python 3.12 / OpenSSL 3.0.13	R1-short	no-pq-share	client did not offer the required hybrid with a first-flight share
python-ssl	Python 3.12 / OpenSSL 3.0.13	R1-long	no-pq-share	client did not offer the required hybrid with a first-flight share
python-ssl	Python 3.12 / OpenSSL 3.0.13	R3-zero	no-pq-share	client did not offer the required hybrid with a first-flight share
python-ssl	Python 3.12 / OpenSSL 3.0.13	R3-low-order	no-pq-share	client did not offer the required hybrid with a first-flight share
python-ssl	Python 3.12 / OpenSSL 3.0.13	baseline-p384	no-pq-share	client did not offer the required hybrid with a first-flight share
python-ssl	Python 3.12 / OpenSSL 3.0.13	R4-off-curve	no-pq-share	client did not offer the required hybrid with a first-flight share
python-ssl	Python 3.12 / OpenSSL 3.0.13	R4-infinity	no-pq-share	client did not offer the required hybrid with a first-flight share
python-ssl	Python 3.12 / OpenSSL 3.0.13	R5-unoffered	pass	client fatal alert 47 before encrypted traffic
python-ssl	Python 3.12 / OpenSSL 3.0.13	R6-other-length	no-pq-share	client did not offer the required hybrid with a first-flight share
python-ssl	Python 3.12 / OpenSSL 3.0.13	R7-unoffered	pass	client fatal alert 47 before encrypted traffic
python-ssl	Python 3.12 / OpenSSL 3.0.13	R7-second	pass	client fatal alert 10 before encrypted traffic
python-ssl	Python 3.12 / OpenSSL 3.0.13	R7-group-change	pass	client fatal alert 47 before encrypted traffic
python-ssl	Python 3.12 / OpenSSL 3.0.13	R9-tls13-sentinel	pass	TLS 1.3 handshake completed with marker
python-ssl	Python 3.12 / OpenSSL 3.0.13	R9-tls12-sentinel	pass	client rejected marker before Finished
dotnet-sslstream	.NET 10	baseline	pass	client Finished verified
dotnet-sslstream	.NET 10	R1-short	no-pq-share	client did not offer the required hybrid with a first-flight share
dotnet-sslstream	.NET 10	R1-long	no-pq-share	client did not offer the required hybrid with a first-flight share
dotnet-sslstream	.NET 10	R3-zero	no-pq-share	client did not offer the required hybrid with a first-flight share
dotnet-sslstream	.NET 10	R3-low-order	no-pq-share	client did not offer the required hybrid with a first-flight share
dotnet-sslstream	.NET 10	baseline-p384	no-pq-share	client did not offer the required hybrid with a first-flight share
dotnet-sslstream	.NET 10	R4-off-curve	no-pq-share	client did not offer the required hybrid with a first-flight share
dotnet-sslstream	.NET 10	R4-infinity	no-pq-share	client did not offer the required hybrid with a first-flight share
dotnet-sslstream	.NET 10	R5-unoffered	pass	client fatal alert 47 before encrypted traffic
dotnet-sslstream	.NET 10	R6-other-length	no-pq-share	client did not offer the required hybrid with a first-flight share
dotnet-sslstream	.NET 10	R7-unoffered	pass	client fatal alert 47 before encrypted traffic
dotnet-sslstream	.NET 10	R7-second	pass	client fatal alert 10 before encrypted traffic
dotnet-sslstream	.NET 10	R7-group-change	pass	client fatal alert 47 before encrypted traffic
dotnet-sslstream	.NET 10	R9-tls13-sentinel	pass	TLS 1.3 handshake completed with marker
dotnet-sslstream	.NET 10	R9-tls12-sentinel	pass	client rejected marker before Finished
erlang-ssl	Erlang/OTP 28, SSL 11.6.0.8	baseline	pass	client Finished verified
erlang-ssl	Erlang/OTP 28, SSL 11.6.0.8	R1-short	no-pq-share	client did not offer the required hybrid with a first-flight share
erlang-ssl	Erlang/OTP 28, SSL 11.6.0.8	R1-long	no-pq-share	client did not offer the required hybrid with a first-flight share
erlang-ssl	Erlang/OTP 28, SSL 11.6.0.8	R3-zero	no-pq-share	client did not offer the required hybrid with a first-flight share
erlang-ssl	Erlang/OTP 28, SSL 11.6.0.8	R3-low-order	no-pq-share	client did not offer the required hybrid with a first-flight share
erlang-ssl	Erlang/OTP 28, SSL 11.6.0.8	baseline-p384	no-pq-share	client did not offer the required hybrid with a first-flight share
erlang-ssl	Erlang/OTP 28, SSL 11.6.0.8	R4-off-curve	no-pq-share	client did not offer the required hybrid with a first-flight share
erlang-ssl	Erlang/OTP 28, SSL 11.6.0.8	R4-infinity	no-pq-share	client did not offer the required hybrid with a first-flight share
erlang-ssl	Erlang/OTP 28, SSL 11.6.0.8	R5-unoffered	pass	client fatal alert 47 before encrypted traffic
erlang-ssl	Erlang/OTP 28, SSL 11.6.0.8	R6-other-length	no-pq-share	client did not offer the required hybrid with a first-flight share
erlang-ssl	Erlang/OTP 28, SSL 11.6.0.8	R7-unoffered	pass	client fatal alert 47 before encrypted traffic
erlang-ssl	Erlang/OTP 28, SSL 11.6.0.8	R7-second	pass	client fatal alert 10 before encrypted traffic
erlang-ssl	Erlang/OTP 28, SSL 11.6.0.8	R7-group-change	pass	client fatal alert 10 before encrypted traffic
erlang-ssl	Erlang/OTP 28, SSL 11.6.0.8	R9-tls13-sentinel	stricter-than-required	client rejected marker during TLS 1.3 with a fatal alert
erlang-ssl	Erlang/OTP 28, SSL 11.6.0.8	R9-tls12-sentinel	pass	client rejected marker before Finished
chromium	Chromium 159.0.8154.6	baseline	pass	client Finished verified
chromium	Chromium 159.0.8154.6	R1-short	pass	client fatal alert 80 before encrypted traffic
chromium	Chromium 159.0.8154.6	R1-long	pass	client fatal alert 80 before encrypted traffic
chromium	Chromium 159.0.8154.6	R3-zero	pass	client plaintext alert 0250 before Finished
chromium	Chromium 159.0.8154.6	R3-low-order	pass	client plaintext alert 0250 before Finished
chromium	Chromium 159.0.8154.6	baseline-p384	no-pq-share	client did not offer the required hybrid with a first-flight share
chromium	Chromium 159.0.8154.6	R4-off-curve	no-pq-share	client did not offer the required hybrid with a first-flight share
chromium	Chromium 159.0.8154.6	R4-infinity	no-pq-share	client did not offer the required hybrid with a first-flight share
chromium	Chromium 159.0.8154.6	R5-unoffered	pass	client fatal alert 47 before encrypted traffic
chromium	Chromium 159.0.8154.6	R6-other-length	pass	client fatal alert 80 before encrypted traffic
chromium	Chromium 159.0.8154.6	R7-unoffered	pass	client fatal alert 47 before encrypted traffic
chromium	Chromium 159.0.8154.6	R7-second	pass	client fatal alert 10 before encrypted traffic
chromium	Chromium 159.0.8154.6	R7-group-change	pass	client fatal alert 47 before encrypted traffic
chromium	Chromium 159.0.8154.6	R9-tls13-sentinel	pass	TLS 1.3 handshake completed with marker
chromium	Chromium 159.0.8154.6	R9-tls12-sentinel	pass	client rejected marker before Finished
firefox	Firefox 159.0	baseline	pass	client Finished verified
firefox	Firefox 159.0	R1-short	pass	client fatal alert 47 before encrypted traffic
firefox	Firefox 159.0	R1-long	pass	client fatal alert 47 before encrypted traffic
firefox	Firefox 159.0	R3-zero	pass	client plaintext alert 022f before Finished
firefox	Firefox 159.0	R3-low-order	pass	client plaintext alert 022f before Finished
firefox	Firefox 159.0	baseline-p384	no-pq-share	client did not offer the required hybrid with a first-flight share
firefox	Firefox 159.0	R4-off-curve	no-pq-share	client did not offer the required hybrid with a first-flight share
firefox	Firefox 159.0	R4-infinity	no-pq-share	client did not offer the required hybrid with a first-flight share
firefox	Firefox 159.0	R5-unoffered	pass	client fatal alert 47 before encrypted traffic
firefox	Firefox 159.0	R6-other-length	pass	client fatal alert 47 before encrypted traffic
firefox	Firefox 159.0	R7-unoffered	pass	client fatal alert 47 before encrypted traffic
firefox	Firefox 159.0	R7-second	pass	client fatal alert 10 before encrypted traffic
firefox	Firefox 159.0	R7-group-change	pass	client fatal alert 47 before encrypted traffic
firefox	Firefox 159.0	R9-tls13-sentinel	pass	TLS 1.3 handshake completed with marker
firefox	Firefox 159.0	R9-tls12-sentinel	pass	client rejected marker before Finished
exit=0
```

### Six cross builds

```text
$ python3 round3-build.py
0db7e6104300ac39b534077e84189b9456664a8f5ea78eb18faf2d29e7da43a7  pqdown-linux-amd64
21589596bc6f5c9fa3d8fab0f4d85c95580cb8fb99085d3ca5f2e687421ea299  pqdown-darwin-amd64
86d2be055c9f17e9d29d5755924cf08269dabbd7629a379923467803d15fc3db  pqdown-windows-arm64.exe
86f57352e473a29ecb1b565618b6464e6a5a24f68ab8882decd58554241960d2  pqdown-linux-arm64
a14bb7eca80fba043ff16a8036c22890cad3b13fe2d50a6d72478a4a7e39a3a4  pqdown-darwin-arm64
c1e4e23a27c75ad13ab1b1692e2797755ff89a40ff4e20c3b3d0298b921f9723  pqdown-windows-amd64.exe
exit=0
```

### Private key headers

```text
$ rg -l 'BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY' .
(no output)
exit=1
```

### Private lab identifiers

```text
$ rg -l -i -f private-identifiers.txt .
(no output)
exit=1
```

### Token shapes

```text
$ rg -l 'sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}' .
(no output)
exit=1
```

### Gitleaks dir

```text
$ gitleaks dir --no-banner --redact=100 .
10:42PM INF scanned ~3096911 bytes (3.10 MB) in 767ms
10:42PM WRN leaks found: 1

README.md:142 generic-api-key
exit=1
```

### Gitleaks git

```text
$ gitleaks git --no-banner --redact=100 .
10:42PM INF 69 commits scanned.
10:42PM INF scanned ~3311777 bytes (3.31 MB) in 860ms
10:42PM WRN leaks found: 2

README.md:96 generic-api-key
README.md:96 generic-api-key
exit=1
```

The directory result is the public SSH host-key fingerprint in README.md. The two history results are earlier occurrences of that public fingerprint. No private key or token was found in the tree.

### Commit log before this verification commit

```text
$ git log --format='%h %an <%ae> %s'
720fc0b Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Run the prepared TLS client matrix in one command
707a041 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Exercise host key changes during SSH rekey
ecbdcd7 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Check unoffered SSH key exchange methods
9b23a65 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Keep lab identifiers out of verification notes
26580c7 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Record final lab verification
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

## Round 3 checks

The TLS 1.3 marker rule was corrected before this run. The two stricter cells below were observed again with the current responder. The SSH rekey table above was regenerated after opening the Dropbear policy difference. The PuTTY R6 encrypted follow-up remains in the private lab record.

### Go build

```text
$ go build ./...
(no output)
exit=0
```

### Go race tests

```text
$ go test ./... -race
ok  	github.com/adilalperenciftci/pqdown/cmd/pqdown	1.041s
ok  	github.com/adilalperenciftci/pqdown/farm/auditcert	(cached)
?   	github.com/adilalperenciftci/pqdown/farm/go-server	[no test files]
?   	github.com/adilalperenciftci/pqdown/farm/tls-clients/fixtures	[no test files]
ok  	github.com/adilalperenciftci/pqdown/internal/audit	(cached)
ok  	github.com/adilalperenciftci/pqdown/internal/catalog	(cached)
ok  	github.com/adilalperenciftci/pqdown/internal/conformance	(cached)
ok  	github.com/adilalperenciftci/pqdown/internal/groups	(cached)
ok  	github.com/adilalperenciftci/pqdown/internal/handshake	1.638s
ok  	github.com/adilalperenciftci/pqdown/internal/intercept	(cached)
ok  	github.com/adilalperenciftci/pqdown/internal/report	(cached)
ok  	github.com/adilalperenciftci/pqdown/internal/sshprobe	(cached)
?   	github.com/adilalperenciftci/pqdown/internal/target	[no test files]
ok  	github.com/adilalperenciftci/pqdown/internal/wire	(cached)
exit=0
```

### Go vet

```text
$ go vet ./...
(no output)
exit=0
```

### Dropbear current-main policy check

```text
$ test-dropbear-rekey.py DBCLIENT LAB_DIRECTORY
baseline	1	signatures=2	response=True	key_mismatch=False	pass
baseline	2	signatures=2	response=True	key_mismatch=False	pass
baseline	3	signatures=2	response=True	key_mismatch=False	pass
changed	1	signatures=2	response=False	key_mismatch=True	pass
changed	2	signatures=2	response=False	key_mismatch=True	pass
changed	3	signatures=2	response=False	key_mismatch=True	pass
exit=0
```

### TLS 1.3 marker recheck

```text
$ run-all.py (botan-pq, erlang28)
botan-pq	stricter-than-required	client plaintext alert 022f before Finished
erlang28	stricter-than-required	client plaintext alert 022f before Finished
exit=0
```

### Current leak and identity checks

```text
$ rg -n -i 'Administrator|BIJKRPO|Bluex|172\.28\.|BEGIN .* PRIVATE KEY' --glob '!*.jsonl' --glob '!VERIFY.md' .
(no output)
exit=1
$ git ls-files | rg 'FINDINGS_PRIVATE|\.(key|pem)$'
(no output)
exit=1
$ gitleaks dir --no-banner --no-color -f json -r REPORT .
11:16PM INF scanned ~3166768 bytes (3.17 MB) in 730ms
11:16PM WRN leaks found: 1
exit=1
dir: [('README.md', 142, 'generic-api-key')]
$ gitleaks git --no-banner --no-color -f json -r REPORT .
11:16PM INF 73 commits scanned.
11:16PM INF scanned ~3390522 bytes (3.39 MB) in 839ms
11:16PM WRN leaks found: 2
exit=1
git: [('README.md', 96, 'generic-api-key'), ('README.md', 96, 'generic-api-key')]
```

The scanner matches are the public SSH host-key fingerprint in README.md and two historical copies of it. The tree contains no private key or credential in these checks.

### Current commit log

```text
$ git log --format='%h %an <%ae> %s'
26d4fb6 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Record observed SSH rekey key policy
39cd017 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Add encrypted SSH reply length fixture
b8c49db Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Classify TLS 1.3 downgrade markers by observed behavior
9ae2d5a Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Record final client farm and rekey verification
720fc0b Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Run the prepared TLS client matrix in one command
707a041 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Exercise host key changes during SSH rekey
ecbdcd7 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Check unoffered SSH key exchange methods
9b23a65 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Keep lab identifiers out of verification notes
26580c7 Adil Alperen Ciftci <134228585+adilalperenciftci@users.noreply.github.com> Record final lab verification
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

### Round 4 build and publication checks

```text
$ go build ./...
(no output)
exit=0
$ go test ./... -race
ok  	github.com/adilalperenciftci/pqdown/cmd/pqdown	(cached)
ok  	github.com/adilalperenciftci/pqdown/farm/auditcert	(cached)
?   	github.com/adilalperenciftci/pqdown/farm/go-server	[no test files]
?   	github.com/adilalperenciftci/pqdown/farm/tls-clients/fixtures	[no test files]
ok  	github.com/adilalperenciftci/pqdown/internal/audit	(cached)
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
$ python3 -m py_compile farm/ssh/client-matrix.py farm/ssh/putty-r6-verify.py
(no output)
exit=0
$ gitleaks dir --no-banner --no-color -f json -r REPORT .
6:01AM INF scanned ~3182176 bytes (3.18 MB) in 595ms
6:01AM WRN leaks found: 1
exit=1
README.md:142 generic-api-key (public SSH host-key fingerprint)
```

The redaction-term scan returned no matches in the current tree. The client matrix rerun matched all 120 cells, and the separate encrypted PuTTY table has 18 completed sessions.
