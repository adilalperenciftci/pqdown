#!/usr/bin/env python3
"""Run the local SSH client table against the pqdown responder."""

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
CASES = (
    "baseline", "R1-short", "R1-long", "R3-zero", "baseline-p384",
    "R4-off-curve", "R4-infinity", "R5-unoffered", "R6-other-length", "R8-bad-signature",
)


def open_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def client_command(fixture, case, port):
    group = "mlkem1024nistp384-sha384" if case == "baseline-p384" or case.startswith("R4-") else "mlkem768x25519-sha256"
    if fixture.startswith("dropbear-"):
        version = fixture.removeprefix("dropbear-")
        return [str(ROOT / f"dbclient-{version}/dbclient"), "-y", "-y", "-T", "-p", str(port), "-l", "nobody", "127.0.0.1", "true"], REPO
    if fixture == "wolfssh":
        return ["./examples/client/client", "-h", "127.0.0.1", "-p", str(port), "-u", "nobody", "-P", "test", "-x"], ROOT / "wolfssh"
    if fixture == "libssh":
        return ["./examples/ssh-client", "-l", "nobody", "-p", str(port), "-o", "StrictHostKeyChecking=no", "127.0.0.1"], ROOT / "libssh/build-p384"
    if fixture == "openssh":
        return ["sudo", "-n", "docker", "run", "--rm", "--network", "host", "--name", f"pqdown-openclient-{port}", "pqdown-openssh-client:round2", "ssh", "-o", "BatchMode=yes", "-o", "PreferredAuthentications=none", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "KexAlgorithms=mlkem768x25519-sha256", "-p", str(port), "nobody@127.0.0.1", "true"], REPO
    if fixture == "plink":
        return ["sudo", "-n", "docker", "run", "--rm", "-i", "--network", "host", "--name", f"pqdown-plink-{port}", "pqdown-plink:0.83", "-ssh", "-P", str(port), "-l", "nobody", "127.0.0.1", "true"], REPO
    if fixture in ("paramiko", "asyncssh"):
        return [str(ROOT / "pyclients/bin/python"), str(HERE / "python-client.py"), fixture, "--port", str(port), "--group", group], REPO
    if fixture == "jsch":
        jar = ROOT / "jsch-release/target/jsch-2.28.9.jar"
        bc = pathlib.Path.home() / ".m2/repository/org/bouncycastle/bcprov-jdk18on/1.87/bcprov-jdk18on-1.87.jar"
        cp = os.pathsep.join((str(ROOT / "jsch-driver"), str(jar), str(bc)))
        return ["/usr/lib/jvm/java-25-openjdk-amd64/bin/java", "-cp", cp, "JSchClient", str(port), group], REPO
    if fixture == "mina":
        dependencies = pathlib.Path("/tmp/pqdown-mina-cp.txt").read_text(encoding="utf-8").strip()
        core = ROOT / "mina-release/sshd-core/target/sshd-core-2.20.0.jar"
        cp = os.pathsep.join((str(ROOT / "mina-driver"), dependencies, str(core)))
        return ["/usr/lib/jvm/java-25-openjdk-amd64/bin/java", "-cp", cp, "MinaClient", str(port)], REPO
    if fixture == "russh":
        return [str(ROOT / "russh/target/release/examples/pqdown_client"), str(port), group], REPO
    if fixture == "go-xcrypto":
        return [str(ROOT / "go-ssh-client/client"), str(port)], REPO
    raise ValueError(f"unknown fixture {fixture}")


def run_one(binary, output, fixture, case, expected):
    port = open_port()
    stem = output / f"{fixture}-{case}"
    trace_path = pathlib.Path(str(stem) + ".jsonl")
    server_log = pathlib.Path(str(stem) + "-responder.log")
    client_log = pathlib.Path(str(stem) + "-client.log")
    command, cwd = client_command(fixture, case, port)
    with trace_path.open("w", encoding="utf-8") as trace_file, server_log.open("w", encoding="utf-8") as server_file:
        responder = subprocess.Popen(
            [str(binary), "respond", "ssh", "--listen", f"127.0.0.1:{port}", "--case", case],
            stdout=trace_file, stderr=server_file, cwd=REPO,
        )
        try:
            time.sleep(0.15)
            if responder.poll() is not None:
                raise RuntimeError("responder exited before client connection")
            try:
                result = subprocess.run(command, cwd=cwd, capture_output=True, input=b"y\n" if fixture == "plink" else None, timeout=8, check=False)
                client_log.write_bytes(result.stdout + result.stderr)
                timed_out = False
            except subprocess.TimeoutExpired as exc:
                client_log.write_bytes((exc.stdout or b"") + (exc.stderr or b""))
                timed_out = True
            for _ in range(30):
                if trace_path.stat().st_size:
                    break
                time.sleep(0.1)
        finally:
            responder.terminate()
            try:
                responder.wait(timeout=2)
            except subprocess.TimeoutExpired:
                responder.kill()
                responder.wait(timeout=2)
    try:
        trace = json.loads(trace_path.read_text(encoding="utf-8").splitlines()[0])
        newkeys = bool(trace["client_newkeys"])
        has_bytes = bool(trace["client_hex"]) and bool(trace["server_hex"])
        late_reject = b"Failed to verify server hostkey signature" in client_log.read_bytes()
        observed = trace.get("verdict", "inconclusive") if case == "R5-unoffered" else "L" if newkeys and late_reject else "1" if newkeys else "0"
        matched = (observed == expected or expected == "W") and has_bytes and not timed_out
        reason = trace["observation"]
        if expected == "W":
            observed = "withheld"
            reason = "details withheld pending maintainer contact"
    except (IndexError, ValueError, KeyError) as exc:
        observed, matched, reason = "missing", False, str(exc)
    return observed, matched, reason


def main():
    if len(sys.argv) != 3:
        print("usage: farm/ssh/client-matrix.py PQDOWN_BINARY OUTPUT_DIRECTORY", file=sys.stderr)
        return 2
    binary = pathlib.Path(sys.argv[1]).resolve()
    output = pathlib.Path(sys.argv[2]).resolve()
    output.mkdir(parents=True, exist_ok=True)
    expected_path = HERE / "client-matrix-expected.tsv"
    rows = []
    with expected_path.open(encoding="utf-8") as file:
        reader = csv.DictReader((line for line in file if not line.startswith("#")), delimiter="\t")
        for fixture in reader:
            selected = os.environ.get("PQDOWN_FIXTURES")
            if selected and fixture["fixture"] not in selected.split(","):
                continue
            cases = os.environ.get("PQDOWN_CASES", "").split(",") if os.environ.get("PQDOWN_CASES") else CASES
            for case in cases:
                expected = fixture[case]
                if expected == "-":
                    rows.append((fixture["fixture"], fixture["version"], case, expected, "not-supported", "yes", "method unavailable in fixture"))
                    continue
                try:
                    observed, matched, reason = run_one(binary, output, fixture["fixture"], case, expected)
                except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                    observed, matched, reason = "not-run", False, str(exc)
                status = "withheld" if expected == "W" and matched else "yes" if matched else "no"
                rows.append((fixture["fixture"], fixture["version"], case, expected, observed, status, reason))
                print("\t".join(rows[-1][:6]), flush=True)
    with (output / "summary.tsv").open("w", encoding="utf-8", newline="") as file:
        writer = csv.writer(file, delimiter="\t", lineterminator="\n")
        writer.writerow(("fixture", "version", "case", "expected", "observed", "match", "observation"))
        writer.writerows(rows)
    return 0 if all(row[5] in ("yes", "withheld") for row in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
