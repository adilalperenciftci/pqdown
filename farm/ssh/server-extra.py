#!/usr/bin/env python3
"""Run four additional SSH server fixtures on loopback."""

import csv
import json
import os
import pathlib
import socket
import subprocess
import sys
import time


HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent
ROOT = pathlib.Path(os.environ.get("PQDOWN_MATRIX_ROOT", REPO.parent / "matrix"))
CASES = ("C1", "C2", "C3")


def wait_port(port, process):
    for _ in range(100):
        if process.poll() is not None:
            raise RuntimeError(f"fixture exited early: {process.returncode}")
        with socket.socket() as connection:
            connection.settimeout(0.1)
            if connection.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.05)
    raise RuntimeError("fixture did not open its loopback port")


def fixture_command(name, port, output):
    if name == "go-xcrypto":
        return [str(ROOT / "go-ssh-client/server"), str(port)]
    if name == "paramiko":
        return [str(ROOT / "pyclients/bin/python"), str(HERE / "server_paramiko.py"), str(port)]
    if name == "russh":
        return [str(ROOT / "russh/target/release/examples/pqdown_server")]
    if name == "mina":
        dependencies = pathlib.Path("/tmp/pqdown-mina-cp.txt").read_text(encoding="utf-8").strip()
        core = ROOT / "mina-release/sshd-core/target/sshd-core-2.20.0.jar"
        classes = ROOT / "mina-driver"
        classpath = os.pathsep.join((dependencies, str(core), str(classes)))
        return ["/usr/lib/jvm/java-25-openjdk-amd64/bin/java", "-cp", classpath, "MinaServer", str(port), str(output / "mina-hostkey")]
    raise ValueError(name)


def run_one(binary, output, name, port, expected):
    command = fixture_command(name, port, output)
    json_path = output / f"{name}.json"
    log_path = output / f"{name}.log"
    with log_path.open("wb") as log:
        process = subprocess.Popen(command, cwd=REPO, stdout=log, stderr=subprocess.STDOUT)
        try:
            wait_port(port, process)
            with json_path.open("wb") as result:
                probe = subprocess.run(
                    [str(binary), "conformance", "ssh", f"127.0.0.1:{port}", "--tests", "C1,C2,C3", "--json"],
                    stdout=result, stderr=subprocess.PIPE, timeout=35, check=False,
                )
        finally:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
            (output / "mina-hostkey").unlink(missing_ok=True)
    if probe.stderr:
        (output / f"{name}-probe.log").write_bytes(probe.stderr)
    doc = json.loads(json_path.read_text(encoding="utf-8"))
    grouped = {case: [] for case in CASES}
    for result in doc["results"]:
        if result["id"] in grouped:
            grouped[result["id"]].append(result["status"])
    observed = {case: ",".join(sorted(set(grouped[case]))) if grouped[case] else "missing" for case in CASES}
    matched = all(grouped[case] and all(status == expected[case] for status in grouped[case]) for case in CASES)
    return observed, matched


def main():
    if len(sys.argv) != 3:
        print("usage: farm/ssh/server-extra.py PQDOWN_BINARY OUTPUT_DIRECTORY", file=sys.stderr)
        return 2
    binary = pathlib.Path(sys.argv[1]).resolve()
    output = pathlib.Path(sys.argv[2]).resolve()
    output.mkdir(parents=True, exist_ok=True)
    rows = []
    with (HERE / "server-extra-expected.tsv").open(encoding="utf-8") as file:
        for fixture in csv.DictReader(file, delimiter="\t"):
            name, port = fixture["fixture"], int(fixture["port"])
            try:
                observed, matched = run_one(binary, output, name, port, fixture)
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
                observed, matched = {case: "not-run" for case in CASES}, False
                (output / f"{name}-error.log").write_text(str(exc), encoding="utf-8")
            rows.append((name, fixture["version"], *(observed[case] for case in CASES), "yes" if matched else "no"))
            print("\t".join(rows[-1]), flush=True)
    with (output / "summary.tsv").open("w", encoding="utf-8", newline="") as file:
        writer = csv.writer(file, delimiter="\t", lineterminator="\n")
        writer.writerow(("fixture", "version", *CASES, "match"))
        writer.writerows(rows)
    return 0 if all(row[-1] == "yes" for row in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
