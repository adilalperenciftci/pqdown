#!/usr/bin/env python3
"""Collect the prepared loopback TLS client runs into a public table.

Usage: collect.py TRACE_DIRECTORY OUTPUT_TSV
Raw traces stay in TRACE_DIRECTORY. Private observations are redacted here.
"""

import csv
import json
import pathlib
import sys


CASES = (
    "baseline", "R1-short", "R1-long", "R3-zero", "R3-low-order",
    "baseline-p384", "R4-off-curve", "R4-infinity", "R5-unoffered",
    "R6-other-length", "R7-unoffered", "R7-second", "R7-group-change",
    "R9-tls13-sentinel", "R9-tls12-sentinel",
)

CLIENTS = {
    "curl-openssl": ("curl-openssl", "curl 8.18.0 / OpenSSL 3.5.5"),
    "curl-wolfssl": ("curl-wolfssl", "curl 8.18.0 / wolfSSL 5.9.4"),
    "curl-gnutls": ("curl-gnutls", "curl 8.18.0 / GnuTLS 3.8.12"),
    "curl-rustls": ("curl-rustls", "curl 8.18.0 / rustls-ffi 0.15.7"),
    "wolfssl-example": ("wolfssl-example", "wolfSSL 5.9.4"),
    "bouncycastle": ("bouncycastle-pq", "Bouncy Castle TLS 1.86"),
    "java-jsse": ("java-jsse", "OpenJDK 25.0.5.1"),
    "go-crypto-tls": ("go-crypto-tls", "Go 1.27.4"),
    "rustls": ("rustls", "rustls 0.23.48"),
    "boringssl": ("boringssl", "BoringSSL 1008a51"),
    "aws-lc": ("aws-lc", "AWS-LC 5.16.0"),
    "openssl": ("openssl", "OpenSSL 3.6.5"),
    "nss": ("nss", "NSS 3.117"),
    "s2nc": ("s2nc", "s2n-tls 1.7.15"),
    "botan": ("botan-pq", "Botan 3.14.1"),
    "nodejs": ("nodejs", "Node.js 18.19.1"),
    "python-ssl": ("python-ssl", "Python 3.12 / OpenSSL 3.0.13"),
    "dotnet-sslstream": ("dotnet-sslstream", ".NET 10"),
    "erlang-ssl": ("erlang28", "Erlang/OTP 28, SSL 11.6.0.8"),
    "chromium": ("chromium-pin", "Chromium 159.0.8154.6"),
    "firefox": ("firefox", "Firefox 159.0"),
}

OVERRIDES = {
    ("wolfssl-example", "R7-unoffered"): "wolfssl-r7",
    ("wolfssl-example", "R7-second"): "wolfssl-r7",
    ("wolfssl-example", "R7-group-change"): "wolfssl-r7",
    ("boringssl", "R7-unoffered"): "boringssl-r7",
    ("boringssl", "R7-second"): "boringssl-r7",
    ("boringssl", "R7-group-change"): "boringssl-r7",
    ("bouncycastle", "baseline-p384"): "bouncycastle-p384",
    ("bouncycastle", "R4-off-curve"): "bouncycastle-p384",
    ("bouncycastle", "R4-infinity"): "bouncycastle-p384",
    ("bouncycastle", "R7-unoffered"): "bouncycastle-jsse",
    ("bouncycastle", "R7-second"): "bouncycastle-jsse",
    ("bouncycastle", "R7-group-change"): "bouncycastle-jsse",
    ("java-jsse", "baseline-p384"): "java-jsse-p384",
    ("java-jsse", "R4-off-curve"): "java-jsse-p384",
    ("java-jsse", "R4-infinity"): "java-jsse-p384",
    ("botan", "baseline-p384"): "botan-p384",
    ("botan", "R4-off-curve"): "botan-p384",
    ("botan", "R4-infinity"): "botan-p384",
}

TLS12 = {
    "curl-openssl": "curl-openssl-tls12",
    "curl-wolfssl": "curl-wolfssl-tls12",
    "curl-gnutls": "curl-gnutls-tls12",
    "curl-rustls": "curl-rustls-tls12",
    "wolfssl-example": "wolfssl-tls12",
    "bouncycastle": "bouncycastle-tls12",
    "java-jsse": "java-jsse-tls12",
    "go-crypto-tls": "go-crypto-tls-tls12",
    "rustls": "rustls-tls12",
    "boringssl": "boringssl-tls12",
    "aws-lc": "aws-lc-tls12",
    "openssl": "openssl-tls12",
    "nss": "nss-tls12",
    "s2nc": "s2nc-tls12",
    "botan": "botan-tls12",
    "nodejs": "nodejs-tls12",
    "python-ssl": "python-ssl-tls12",
    "dotnet-sslstream": "dotnet-tls12",
    "erlang-ssl": "erlang28-tls12",
    "chromium": "chromium-tls12",
    "firefox": "firefox-tls12",
}

def record(root, directory, case):
    trace = root / directory / f"{case}.jsonl"
    if not trace.exists() or trace.stat().st_size == 0:
        return "inconclusive", "no responder trace; see local client log"
    try:
        data = json.loads(trace.read_text(encoding="utf-8").splitlines()[0])
    except (ValueError, IndexError):
        return "inconclusive", "responder trace could not be parsed"
    return data["verdict"], data["observation"]


def public_status(client, case, verdict, observation):
    if client == "boringssl" and (case == "baseline-p384" or case.startswith("R4-")):
        return "no-p384-method", "the tested bssl build rejects SecP384r1MLKEM1024 in its curves option"
    if "did not offer the required hybrid" in observation:
        return "no-pq-share", observation
    if "no offered group without a first-flight share" in observation:
        return "inconclusive", observation
    if case == "R9-tls13-sentinel" and verdict == "control-pass":
        return "pass", "TLS 1.3 handshake completed with marker"
    if case == "R9-tls13-sentinel" and verdict in ("stricter-than-required", "control-fail") and "alert" in observation:
        return "stricter-than-required", "client rejected marker during TLS 1.3 with a fatal alert"
    if case == "R9-tls12-sentinel" and verdict == "pass":
        return "pass", "client rejected marker before Finished"
    if case.startswith("baseline") and verdict == "control-pass":
        return "pass", "client Finished verified"
    if verdict == "control-fail":
        return "inconclusive", observation
    return verdict, observation


def main():
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    root, output = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
    output.parent.mkdir(parents=True, exist_ok=True)
    rows = []
    for client, (directory, version) in CLIENTS.items():
        for case in CASES:
            selected = TLS12[client] if case == "R9-tls12-sentinel" else OVERRIDES.get((client, case), directory)
            verdict, observation = record(root, selected, case)
            status, reason = public_status(client, case, verdict, observation)
            rows.append((client, version, case, status, reason))
    with output.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream, delimiter="\t", lineterminator="\n")
        writer.writerow(("client", "version", "case", "status", "reason"))
        writer.writerows(rows)
    missing = [row for row in rows if row[3] == "inconclusive" and row[4].startswith("no responder trace")]
    print(f"clients={len(CLIENTS)} cells={len(rows)} missing_traces={len(missing)}")
    for row in missing:
        print(row[0], row[2], row[4])
    return 1 if missing else 0


if __name__ == "__main__":
    raise SystemExit(main())
