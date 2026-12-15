#!/usr/bin/env python3
"""Merge independently measured TLS client groups."""

import csv
import pathlib
import sys

from collect import CASES, CLIENTS


GROUPS = {
    "gnutls": ("gnutls",),
    "rustls": ("rustls",),
    "boringssl": ("boringssl",),
    "wolfssl": ("wolfssl",),
    "system": ("nodejs", "python", "curl-openssl", "openssl", "go", "java"),
}


def main():
    root = pathlib.Path(sys.argv[1])
    rows = []
    columns = ("fixture", "version", "case", "status", "detail", "tested_at", "reproduce")
    for group, clients in GROUPS.items():
        with (root / f"{group}.tsv").open(newline="") as stream:
            reader = csv.DictReader(stream, delimiter="\t")
            if tuple(reader.fieldnames or ()) != columns:
                raise SystemExit(f"{group}: invalid columns")
            part = list(reader)
        expected = [(f"{client}-current", case) for client in clients for case in CASES]
        observed = [(row["fixture"], row["case"]) for row in part]
        if observed != expected or any(not all(row.values()) for row in part):
            raise SystemExit(f"{group}: incomplete client results")
        rows.extend(part)
    if len(rows) != len(CLIENTS) * len(CASES):
        raise SystemExit("incomplete TLS client matrix")
    writer = csv.DictWriter(sys.stdout, fieldnames=columns, delimiter="\t", lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)


if __name__ == "__main__":
    main()
