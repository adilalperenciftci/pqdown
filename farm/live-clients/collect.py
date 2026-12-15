#!/usr/bin/env python3
"""Summarize current container runs against the loopback TLS responder."""

import csv
import datetime
import importlib.util
import os
import pathlib
import sys

source = pathlib.Path(__file__).resolve().parents[1] / "tls-clients/collect.py"
spec = importlib.util.spec_from_file_location("tls_client_collect", source)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
public_status = module.public_status
record = module.record


CASES = (
    "baseline", "R1-short", "R1-long", "R3-zero", "R3-low-order",
    "R5-unoffered", "R6-other-length", "R9-tls13-sentinel",
)
CLIENTS = ("gnutls", "rustls", "boringssl", "wolfssl", "nodejs", "python", "curl-openssl", "openssl", "go", "java")


def status_for(client, case, verdict, observation, log):
    status, detail = public_status(client, case, verdict, observation)
    if client == "python" and case in ("baseline", "R9-tls13-sentinel"):
        if "Missing Authority Key Identifier" in log:
            return "inconclusive", "fixture certificate lacks Authority Key Identifier"
    return status, detail


def main():
    root = pathlib.Path(sys.argv[1])
    tested_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    selected = os.environ.get("PQDOWN_LIVE_CLIENTS")
    clients = selected.split(",") if selected else CLIENTS
    if not clients or any(client not in CLIENTS for client in clients):
        raise SystemExit("unknown TLS client selection")
    writer = csv.writer(sys.stdout, delimiter="\t", lineterminator="\n")
    writer.writerow(("fixture", "version", "case", "status", "detail", "tested_at", "reproduce"))
    for client in clients:
        version = (root / f"{client}-version").read_text().strip()
        if not version:
            raise SystemExit(f"missing {client} version")
        decisive = False
        for case in CASES:
            verdict, observation = record(root / "traces", client, case)
            log = (root / "traces" / client / f"{case}-client.log").read_text(errors="replace")
            status, detail = status_for(client, case, verdict, observation, log)
            if case == "baseline" and verdict != "inconclusive":
                decisive = True
            writer.writerow((f"{client}-current", version, case, status, detail,
                             tested_at, "sh farm/live-clients/refresh.sh"))
        if not decisive:
            raise SystemExit(f"{client} baseline has no responder trace")


if __name__ == "__main__":
    main()
