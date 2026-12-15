# Roadmap

The weekly job now reruns two TLS servers, two SSH servers and ten TLS clients: 100 dated cells. The following saved builds remain fixed because their prepared-lab recipes have not passed a complete hosted container run within the job's 20-minute limit:

| Builds | Missing hosted step |
| --- | --- |
| JSSE, BCJSSE, Node.js, .NET and Erlang TLS servers | Repackage the prepared server fixtures with a version query and a dated A1-B6 collector. |
| SSH clients in `farm/ssh` | Replace prepared-lab paths, key imports and interactive invocation with disposable container fixtures. |
| BCJSSE TLS client | Fetch and pin the three provider JARs before compiling and measuring the driver. |
| curl/wolfSSL and curl/rustls | Build curl against the selected source libraries and verify the linked backend before measuring. The standalone wolfSSL and rustls clients are refreshed. |
| NSS and Botan TLS clients | Package `tstclnt` with its temporary certificate database and Botan with its hybrid policy files. |
| s2n-tls TLS client | Build with AWS-LC and instrument the undecided R1-long case before adding a current row. |
| .NET and Erlang TLS clients | Package the prepared assembly or escript with the matching runtime and a local responder runner. |
| Chromium and Firefox TLS clients | Package pinned browser distributions and their trust setup within a separate hosted time budget. |

Each fixed row keeps its saved version and source date until a hosted run replaces it.
- Resolve the s2n-tls 1.7.15 R1-long cell. An OpenSSL 3.5.5 build sent no first-flight hybrid share, so I rebuilt v1.7.15 against AWS-LC 5.16.0. The AWS-LC baseline completed and verified Finished, but R1-long still timed out after ServerHello with both 30- and 60-second client deadlines. Instrument s2nc's read loop before assigning a protocol result to the saved cell.
- Replace the SSH R2 placeholder with a changed-ciphertext key-confirmation case. ML-KEM ciphertexts of the correct length have no noncanonical encoding to reject, so the original R2 premise cannot yield a rejection cell. A full verified exchange is needed before measuring the new case.
- Add a farm-tested CNSA 2.0 SSH configuration recipe after a server completes the required P-384 hybrid exchange and authentication. Current OpenSSH and Dropbear containers returned `not-supported` for C4 with `mlkem1024nistp384-sha384`; neither can supply a passing example. The TLS report cites the passing Go certificate-chain fixture.
- Update the TLS responder's temporary certificate chain for Python 3.14. Its current chain lacks an Authority Key Identifier; Python rejects the baseline before Finished, so the weekly baseline and TLS 1.3 marker rows remain inconclusive rather than claiming a passing handshake or marker rejection.
