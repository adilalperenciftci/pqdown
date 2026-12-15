#!/usr/bin/env python3
"""Summarize current container runs against the loopback TLS responder."""

import csv
import datetime
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tls-clients"))
from collect import public_status, record


CASES = (
    "baseline", "R1-short", "R1-long", "R3-zero", "R3-low-order",
    "R5-unoffered", "R6-other-length", "R9-tls13-sentinel",
)
CLIENTS = ("gnutls", "rustls", "boringssl", "wolfssl", "nodejs", "python", "curl-openssl", "openssl", "go", "java")


def main():
    root = pathlib.Path(sys.argv[1])
    tested_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    writer = csv.writer(sys.stdout, delimiter="\t", lineterminator="\n")
    writer.writerow(("fixture", "version", "case", "status", "detail", "tested_at", "reproduce"))
    for client in CLIENTS:
        version = (root / f"{client}-version").read_text().strip()
        if not version:
            raise SystemExit(f"missing {client} version")
        decisive = False
        for case in CASES:
            verdict, observation = record(root / "traces", client, case)
            status, detail = public_status(client, case, verdict, observation)
            if case == "baseline" and verdict != "inconclusive":
                decisive = True
            writer.writerow((f"{client}-current", version, case, status, detail,
                             tested_at, "sh farm/live-clients/refresh.sh"))
        if not decisive:
            raise SystemExit(f"{client} baseline has no responder trace")


if __name__ == "__main__":
    main()
