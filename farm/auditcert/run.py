#!/usr/bin/env python3
"""Run the certificate-chain audit fixtures with their generated trust roots."""
import csv
import json
import pathlib
import subprocess
import sys

if len(sys.argv) != 3:
    raise SystemExit("usage: farm/auditcert/run.py BINARY OUTPUT_DIRECTORY")

binary = pathlib.Path(sys.argv[1]).resolve()
output = pathlib.Path(sys.argv[2]).resolve()
root = pathlib.Path(__file__).resolve().parents[2]
output.mkdir(parents=True, exist_ok=True)
expected = {"rsa": "RSA", "p256": "ECDSA P-256", "p384": "ECDSA P-384", "ed25519": "Ed25519", "mldsa87": "ML-DSA-87"}
signature = {"rsa": "rsa_pss_rsae_sha256", "p256": "ecdsa_secp256r1_sha256", "p384": "ecdsa_secp384r1_sha384", "ed25519": "ed25519", "mldsa87": "mldsa87"}

print("fixture\tgrade\tleaf\tintermediate\tmatch")
all_match = True
with (root / "farm/auditcert/fixtures.tsv").open() as f:
    for row in csv.DictReader(f, delimiter="\t"):
        name = row["fixture"]
        policy = "cnsa-2.0" if row["leaf"] == "mldsa87" else "baseline"
        args = [str(binary), "audit", f"localhost:{row['port']}", "--proto", "tls", "--server-name", "localhost", "--ca-file", str(root / ".audit-certs" / f"{name}-root.pem"), "--policy", policy, "--json"]
        process = subprocess.run(args, capture_output=True, text=True, timeout=60)
        path = output / f"{name}.json"
        path.write_text(process.stdout)
        try:
            page = json.loads(process.stdout)
            certs = page["inventory"]["presented_certificates"]
            actual = [c["public_key"] for c in certs]
            accepted = page["inventory"].get("signature_schemes_accepted", [])
            match = (process.returncode == 0 and page["grade"] == "pass"
                     and actual == [expected[row["leaf"]], expected[row["intermediate"]]]
                     and signature[row["leaf"]] in accepted)
            grade = page["grade"]
            leaf, intermediate = (actual + ["missing", "missing"])[:2]
        except (ValueError, KeyError):
            match = False
            grade, leaf, intermediate = "error", "missing", "missing"
        all_match &= match
        print(name, grade, leaf, intermediate, "yes" if match else "NO", sep="\t")
        if not match:
            print(process.stderr, file=sys.stderr)

sys.exit(0 if all_match else 1)
