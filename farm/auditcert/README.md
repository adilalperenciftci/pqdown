# Certificate-chain fixtures

Run `./farm/auditcert/start.sh` in the Ubuntu lab. It builds a static Go 1.27 server, creates a local container image, and starts five servers bound to 127.0.0.1. Each server generates a three-certificate chain, presents the leaf and intermediate, and writes the root PEM under `.audit-certs/`. No private key leaves the container. Run `./farm/auditcert/run.py /path/to/pqdown /tmp/auditcert-results` to compare the observed leaf and intermediate algorithms. Run `./farm/auditcert/stop.sh` to remove these five containers.

The fixtures put RSA, ECDSA P-256, ECDSA P-384, Ed25519, and ML-DSA-87 in leaf and intermediate positions. The ML-DSA-87 fixture uses SecP384r1MLKEM1024 and is a positive `cnsa-2.0` example. The others use X25519MLKEM768. The root is deliberately omitted from the presented chain; the audit must report only the two certificates it saw. The generated root PEM is passed with `--ca-file`, so the certificate chain is verified during the test.
