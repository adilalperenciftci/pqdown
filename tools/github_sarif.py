#!/usr/bin/env python3

import json
import os
import pathlib
import sys


def rewrite(report, source, workspace):
    try:
        uri = source.resolve().relative_to(workspace.resolve()).as_posix()
    except ValueError:
        uri = source.name
    if not uri or uri == ".":
        raise ValueError("SARIF source must be a file")
    lines = {}
    for number, line in enumerate(source.read_text(encoding="utf-8").splitlines(), 1):
        lines.setdefault(line.strip(), number)
    for run in report["runs"]:
        for result in run.get("results", []):
            for location in result.get("locations", []):
                physical = location["physicalLocation"]
                endpoint = physical["artifactLocation"]["uri"]
                if "://" not in endpoint:
                    raise ValueError(f"invalid endpoint URI {endpoint!r}")
                protocol, target = endpoint.split("://", 1)
                result.setdefault("properties", {}).update(endpoint=target, protocol=protocol)
                physical["artifactLocation"]["uri"] = uri
                physical["region"] = {"startLine": lines.get(target, 1)}
    return report


def main():
    report_path, source_path = map(pathlib.Path, sys.argv[1:3])
    workspace = pathlib.Path(os.environ["GITHUB_WORKSPACE"])
    report = json.loads(report_path.read_text(encoding="utf-8"))
    rewritten = rewrite(report, source_path, workspace)
    report_path.write_text(json.dumps(rewritten, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
