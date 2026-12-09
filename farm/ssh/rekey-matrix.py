#!/usr/bin/env python3
"""Run first-key-pinned SSH rekey controls in the prepared loopback lab.

Usage: rekey-matrix.py LAB_ROOT OUTPUT_DIRECTORY
Builds the two Go fixture programs in LAB_ROOT/go-ssh-client using that lab's
existing x/crypto/ssh module. Raw encrypted wire traces stay in OUTPUT_DIRECTORY.
"""

import csv
import importlib.util
import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import time


HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("client_matrix", HERE / "client-matrix.py")
client_matrix = importlib.util.module_from_spec(spec)
spec.loader.exec_module(client_matrix)
PINNED = ("dropbear-2026.94", "dropbear-2026.95", "openssh", "plink", "go-xcrypto")


def open_port():
    with socket.socket() as test:
        test.bind(("127.0.0.1", 0))
        return test.getsockname()[1]


def build_fixture(lab, output, stem):
    source = lab / "go-ssh-client" / f"{stem}.go"
    shutil.copyfile(HERE / "fixtures" / f"{stem}.go.txt", source)
    command = [os.environ.get("PQDOWN_GO", "go"), "build", "-o", str(output / stem), source.name]
    subprocess.run(command, cwd=source.parent, check=True)
    return output / stem


def client_command(lab, fixture, port, public, home, client_binary):
    key = public.read_text(encoding="ascii").strip()
    home.mkdir(parents=True, exist_ok=True)
    (home / ".ssh").mkdir(exist_ok=True)
    (home / ".ssh" / "known_hosts").write_text(f"127.0.0.1 {key}\n", encoding="ascii")
    known = home / "known_hosts"
    known.write_text(f"[127.0.0.1]:{port} {key}\n", encoding="ascii")
    env = os.environ.copy()
    if fixture.startswith("dropbear-"):
        env["HOME"] = str(home)
        version = fixture.removeprefix("dropbear-")
        return [str(lab / f"dbclient-{version}/dbclient"), "-T", "-N", "-p", str(port), "-l", "nobody", "127.0.0.1"], lab, env
    if fixture == "openssh":
        return ["sudo", "-n", "docker", "run", "--rm", "--network", "host",
                "-v", f"{known}:/tmp/known_hosts:ro", "pqdown-openssh-client:round2", "ssh",
                "-o", "BatchMode=yes", "-o", "PreferredAuthentications=none",
                "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=/tmp/known_hosts",
                "-o", "KexAlgorithms=mlkem768x25519-sha256", "-p", str(port),
                "nobody@127.0.0.1", "true"], lab, env
    if fixture == "plink":
        key_id = subprocess.check_output(["ssh-keygen", "-lf", str(public)], text=True).split()[1]
        return ["sudo", "-n", "docker", "run", "--rm", "--network", "host", "pqdown-plink:0.83",
                "-batch", "-hostkey", key_id, "-ssh", "-P", str(port), "-l", "nobody",
                "127.0.0.1", "true"], lab, env
    if fixture == "go-xcrypto":
        return [str(client_binary), str(port), str(public)], lab, env
    command, cwd = client_matrix.client_command(fixture, "baseline", port)
    return command, cwd, env


def run_one(server_binary, client_binary, lab, output, fixture, mode, repetition):
    port = open_port()
    stem = f"{fixture}-{mode}-{repetition}"
    public = output / f"{stem}.pub"
    trace = output / f"{stem}.jsonl"
    server_log = output / f"{stem}-server.log"
    client_log = output / f"{stem}-client.log"
    home = output / f"home-{stem}"
    public.unlink(missing_ok=True)
    with trace.open("w", encoding="utf-8") as trace_file, server_log.open("w", encoding="utf-8") as error_file:
        server = subprocess.Popen([str(server_binary), str(port), mode, str(public)],
                                  stdout=trace_file, stderr=error_file)
        try:
            for _ in range(100):
                if public.exists():
                    break
                if server.poll() is not None:
                    raise RuntimeError("rekey server exited before publishing first key")
                time.sleep(0.02)
            if not public.exists():
                raise RuntimeError("rekey server did not publish first key")
            command, cwd, env = client_command(lab, fixture, port, public, home, client_binary)
            try:
                client = subprocess.run(command, cwd=cwd, env=env, capture_output=True,
                                        stdin=subprocess.DEVNULL, timeout=11, check=False)
                client_log.write_bytes(client.stdout + client.stderr)
            except subprocess.TimeoutExpired as exc:
                client_log.write_bytes((exc.stdout or b"") + (exc.stderr or b""))
        finally:
            try:
                server.wait(timeout=14)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait(timeout=2)
    try:
        return json.loads(trace.read_text(encoding="utf-8").splitlines()[0]), client_log.read_text(errors="replace")
    except (ValueError, IndexError):
        return {"signatures": 0, "post_rekey_response": False, "observation": "missing server trace"}, client_log.read_text(errors="replace")


def verdict(fixture, baseline, changed, client_log):
    if baseline.get("signatures", 0) < 2 or not baseline.get("post_rekey_response"):
        return "inconclusive", "baseline did not answer after a repeated exchange"
    if changed.get("signatures", 0) < 2:
        return "inconclusive", "changed second exchange was not signed"
    if fixture not in PINNED:
        return "inconclusive", "fixture did not pin the first host key"
    if changed.get("post_rekey_response"):
        return "fail", "client answered after the host key changed despite a first-key pin"
    if "host key changed" in client_log.lower() or "host key was different" in client_log.lower() or "host key verification failed" in client_log.lower():
        return "pass", "client rejected the changed host key during rekey"
    return "inconclusive", "no post-rekey answer; client reason does not identify host-key rejection"


def main():
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    lab, output = (pathlib.Path(p).resolve() for p in sys.argv[1:])
    output.mkdir(parents=True, exist_ok=True)
    server_binary = build_fixture(lab, output, "rekey-server")
    client_binary = build_fixture(lab, output, "rekey-client")
    rows = []
    with (HERE / "client-matrix-expected.tsv").open(encoding="utf-8") as stream:
        fixtures = list(csv.DictReader((line for line in stream if not line.startswith("#")), delimiter="\t"))
    for fixture in fixtures:
        name = fixture["fixture"]
        baseline, _ = run_one(server_binary, client_binary, lab, output, name, "baseline", 1)
        changed, client_log = run_one(server_binary, client_binary, lab, output, name, "changed", 1)
        status, reason = verdict(name, baseline, changed, client_log)
        rows.append((name, fixture["version"], baseline.get("signatures", 0),
                     baseline.get("post_rekey_response", False), changed.get("signatures", 0),
                     changed.get("post_rekey_response", False), status, reason))
        public = (name, fixture["version"], "-", "-", "-", "-", "withheld",
                  "details withheld pending maintainer contact") if name.startswith("dropbear-") else rows[-1]
        print("\t".join(str(part) for part in public), flush=True)
    header = ("fixture", "version", "baseline_signatures", "baseline_response",
              "changed_signatures", "changed_response", "status", "reason")
    for filename, values in (("summary-private.tsv", rows),
                             ("summary.tsv", [
                                 (row[0], row[1], "-", "-", "-", "-", "withheld",
                                  "details withheld pending maintainer contact")
                                 if row[0].startswith("dropbear-") else row for row in rows])):
        with (output / filename).open("w", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream, delimiter="\t", lineterminator="\n")
            writer.writerow(header)
            writer.writerows(values)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
