#!/usr/bin/env python3
import json
import csv
import pathlib
import sys


def main() -> None:
    directory = pathlib.Path(sys.argv[1])
    ids = [f"A{i}" for i in range(1, 6)] + [f"B{i}" for i in range(1, 7)]
    print("fixture\t" + "\t".join(ids) + "\tgrade\texit\tmatch")
    exits = {}
    for line in (directory / "exits.tsv").read_text().splitlines():
        name, code = line.split("\t")
        exits[name] = code
    fixture_lines = (pathlib.Path(__file__).parent / "fixtures.tsv").read_text().splitlines()[1:]
    with (pathlib.Path(__file__).parent / "expected.tsv").open() as stream:
        expected = {row["fixture"]: row for row in csv.DictReader(stream, delimiter="\t")}
    all_match = True
    for line in fixture_lines:
        if not line:
            continue
        name = line.split("\t", 1)[0]
        report = json.loads((directory / f"{name}.json").read_text())
        statuses = {result["id"]: result["status"] for result in report["results"]}
        observed = {test_id: statuses.get(test_id, "-") for test_id in ids}
        observed.update({"grade": report["grade"], "exit": exits[name]})
        match = name in expected and all(observed[key] == expected[name][key] for key in observed)
        all_match &= match
        print("\t".join([name] + [observed[test_id] for test_id in ids] + [report["grade"], exits[name], "yes" if match else "NO"]))
    if set(expected) != {line.split("\t", 1)[0] for line in fixture_lines if line}:
        all_match = False
    if not all_match:
        sys.exit(1)


if __name__ == "__main__":
    main()
