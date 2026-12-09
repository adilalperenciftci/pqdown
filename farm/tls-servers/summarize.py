#!/usr/bin/env python3
"""Build and check the five-server TLS fixture table.

Usage: summarize.py RESULT_DIRECTORY EXPECTED_TSV
"""
import csv
import json
import pathlib
import sys


def main():
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    root, expected_path = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
    with expected_path.open(encoding="utf-8") as file:
        expected = {r["fixture"]: r for r in csv.DictReader(file, delimiter="\t")}
    fields = ["fixture", "A1", "A2", "A3", "A4", "A5", "B1", "B2", "B3", "B4", "B5", "B6", "grade", "match"]
    rows = []
    for name in expected:
        data = json.loads((root / f"{name}.json").read_text(encoding="utf-8"))
        row = {"fixture": name, "grade": data["grade"]}
        row.update({r["id"]: r["status"] for r in data["results"]})
        row["match"] = "yes" if all(row.get(field) == expected[name][field] for field in fields[1:-1]) else "no"
        rows.append(row)
    with (root / "summary.tsv").open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fields, delimiter="\t", lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    print("\t".join(fields))
    for row in rows:
        print("\t".join(row.get(field, "") for field in fields))
    return 0 if all(row["match"] == "yes" for row in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
