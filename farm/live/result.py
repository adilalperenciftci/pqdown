#!/usr/bin/env python3
"""Write one live A1 row from a measured TLS report."""

import csv
import datetime
import json
import pathlib
import re
import sys


FIXTURES = {
    "go": ("Go crypto/tls", "go-version", r"go(1\.27\.\d+)", "farm/live-go/refresh.sh"),
    "openssl": ("OpenSSL", "version", r"OpenSSL (\d+\.\d+\.\d+)", "farm/live-openssl/refresh.sh"),
}


def measured_row(kind, version_text, report, date):
    fixture, _, pattern, reproduce = FIXTURES[kind]
    version = re.search(pattern, version_text)
    if version is None:
        raise ValueError(f"missing {fixture} version")
    case = next(item for item in report["results"] if item["id"] == "A1")
    status = case["status"]
    if not isinstance(status, str) or re.fullmatch(r"[a-z-]+", status) is None:
        raise ValueError(f"invalid A1 status {status!r}")
    return fixture, version[1], "A1", status, date, f"sh {reproduce}"


def main():
    kind, directory = sys.argv[1:]
    path = pathlib.Path(directory)
    _, version_file, _, _ = FIXTURES[kind]
    report = json.loads((path / "result.json").read_text())
    row = measured_row(kind, (path / version_file).read_text(), report,
                       datetime.datetime.now(datetime.timezone.utc).date().isoformat())
    writer = csv.writer(sys.stdout, delimiter="\t", lineterminator="\n")
    writer.writerow(("fixture", "version", "case", "status", "tested_at", "reproduce"))
    writer.writerow(row)


if __name__ == "__main__":
    main()
