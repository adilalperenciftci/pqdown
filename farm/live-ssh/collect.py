#!/usr/bin/env python3
"""Write dated SSH server rows from the loopback fixture reports."""

import csv
import datetime
import json
import pathlib
import re
import sys


def version(app, text):
    if app == "openssh":
        found = re.search(r"OpenSSH_(\S+) (Ubuntu-[^,]+)", text)
        if found:
            return " ".join(found.groups())
    if app == "dropbear":
        found = re.search(r"Dropbear v(\d{4}\.\d+)", text)
        if found:
            return found[1]
    raise ValueError(f"missing {app} version")


def status(results):
    observed = {result["status"] for result in results}
    if len(observed) == 1:
        return observed.pop()
    for value in ("fail", "inconclusive", "warn", "not-supported", "pass"):
        if value in observed:
            return value
    raise ValueError(f"unknown statuses {observed}")


def rows(app, release, documents, date):
    fixture = "OpenSSH current" if app == "openssh" else "Dropbear current"
    reproduce = "sh farm/live-ssh/refresh.sh"
    cases = {case: [] for case in ("S1", "S2", "S3", "S4", "S5", "C1", "C2", "C3", "C4")}
    for document in documents:
        for result in document["results"]:
            cases[result["id"]].append(result)
    for case, results in cases.items():
        if not results:
            raise ValueError(f"missing {case} result for {app}")
        detail = ", ".join(f"{result['variant']}: {result['status']}" for result in results if "variant" in result)
        yield fixture, release, case, status(results), detail, date, reproduce


def main():
    path = pathlib.Path(sys.argv[1])
    date = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    writer = csv.writer(sys.stdout, delimiter="\t", lineterminator="\n")
    writer.writerow(("fixture", "version", "case", "status", "detail", "tested_at", "reproduce"))
    for app in ("openssh", "dropbear"):
        release = version(app, (path / f"{app}-version").read_text())
        documents = [json.loads((path / f"{app}-{case}.json").read_text()) for case in ("s", "c123", "c4")]
        writer.writerows(rows(app, release, documents, date))


if __name__ == "__main__":
    main()
