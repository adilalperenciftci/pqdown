#!/usr/bin/env python3
import json
import pathlib
import sys


def main() -> None:
    directory = pathlib.Path(sys.argv[1])
    ids = [f"A{i}" for i in range(1, 6)] + [f"B{i}" for i in range(1, 7)]
    print("fixture\t" + "\t".join(ids) + "\tgrade\texit")
    exits = {}
    for line in (directory / "exits.tsv").read_text().splitlines():
        name, code = line.split("\t")
        exits[name] = code
    fixture_lines = (pathlib.Path(__file__).parent / "fixtures.tsv").read_text().splitlines()[1:]
    for line in fixture_lines:
        if not line:
            continue
        name = line.split("\t", 1)[0]
        report = json.loads((directory / f"{name}.json").read_text())
        statuses = {result["id"]: result["status"] for result in report["results"]}
        print("\t".join([name] + [statuses.get(test_id, "-") for test_id in ids] + [report["grade"], exits[name]]))


if __name__ == "__main__":
    main()
