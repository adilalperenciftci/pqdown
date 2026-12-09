#!/usr/bin/env python3
"""Run encrypted PuTTY R6 and classical length controls on loopback.

Usage: putty-r6-verify.py LAB_ROOT OUTPUT_DIRECTORY
Requires the prepared pqdown-plink:0.83 image and cached x/crypto v0.59.0.
"""

import csv
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import time

here = Path(__file__).resolve().parent
fixtures = here / "fixtures"

def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]

def reply_public(server_hex):
    stream = bytes.fromhex(server_hex)
    cursor = stream.index(b"\r\n") + 2
    while cursor + 5 <= len(stream):
        packet_len = int.from_bytes(stream[cursor:cursor + 4], "big")
        if packet_len < 6 or cursor + 4 + packet_len > len(stream):
            break
        padding_len = stream[cursor + 4]
        payload = stream[cursor + 5:cursor + 4 + packet_len - padding_len]
        cursor += 4 + packet_len
        if not payload or payload[0] != 31:
            continue
        pos = 1
        values = []
        for _ in range(3):
            size = int.from_bytes(payload[pos:pos + 4], "big")
            pos += 4
            values.append(payload[pos:pos + size])
            pos += size
        if pos != len(payload):
            raise ValueError("KEX reply has trailing fields")
        return values[1]
    raise ValueError("no cleartext KEX reply")

def build(lab, output):
    go = os.environ.get("PQDOWN_GO", "go")
    cache = Path(os.environ.get("PQDOWN_XCRYPTO_CACHE", str(Path.home() / "go/pkg/mod/golang.org/x/crypto@v0.59.0")))
    fork = lab / "putty-r6-crypto"
    if not fork.exists():
        subprocess.run([sys.executable, str(fixtures / "prepare-r6-crypto.py"), str(cache), str(fork)], check=True)
    module = lab / "putty-r6-fixture"
    module.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(fixtures / "putty-r6-server.go.txt", module / "main.go")
    (module / "go.mod").write_text(
        "module pqdown-r6-fixture\n\ngo 1.27.4\n\nrequire golang.org/x/crypto v0.59.0\n\n"
        f"replace golang.org/x/crypto => {fork}\n", encoding="ascii")
    environment = os.environ.copy()
    environment.update(GOWORK="off", GOPROXY="off", GOSUMDB="off")
    binary = output / "putty-r6-server"
    subprocess.run([go, "build", "-o", str(binary), "."], cwd=module, env=environment, check=True)
    return binary

def run_one(binary, output, kex, trail, repetition):
    selected_port = port()
    stem = f"{kex}-{trail}-{repetition}"
    public = output / f"{stem}.pub"
    trace_file = output / f"{stem}.jsonl"
    server_log = output / f"{stem}-server.log"
    client_log = output / f"{stem}-client.log"
    public.unlink(missing_ok=True)
    environment = os.environ.copy()
    environment["PQDOWN_R6_TRAIL"] = trail
    with trace_file.open("wb") as trace, server_log.open("wb") as error:
        server = subprocess.Popen([str(binary), str(selected_port), kex, str(public)],
                                  stdout=trace, stderr=error, env=environment)
        try:
            for _ in range(100):
                if public.exists() or server.poll() is not None:
                    break
                time.sleep(0.02)
            if not public.exists():
                raise RuntimeError(f"server did not start: {server_log.read_text(errors='replace')}")
            fingerprint = subprocess.check_output(["ssh-keygen", "-lf", str(public)], text=True).split()[1]
            command = ["sudo", "-n", "docker", "run", "--rm", "--network", "host", "pqdown-plink:0.83",
                       "-batch", "-hostkey", fingerprint, "-ssh", "-P", str(selected_port),
                       "-l", "nobody", "127.0.0.1", "true"]
            try:
                client = subprocess.run(command, capture_output=True, stdin=subprocess.DEVNULL, timeout=11)
                client_log.write_bytes(client.stdout + client.stderr)
                client_exit = client.returncode
            except subprocess.TimeoutExpired as exc:
                client_log.write_bytes((exc.stdout or b"") + (exc.stderr or b""))
                client_exit = -1
        finally:
            try:
                server.wait(timeout=12)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait(timeout=2)
    trace = json.loads(trace_file.read_text().splitlines()[0])
    public_bytes = reply_public(trace["server_hex"])
    base = 1120 if kex == "hybrid" else 32
    expected = b"" if trail == "none" else bytes([0 if trail == "zeros" else 0xa5]) * 545
    actual = public_bytes[base:]
    if actual != expected:
        raise ValueError(f"{stem}: unexpected trailing bytes, length={len(actual)}")
    output_marker = "pqdown-r6-session-ok" in client_log.read_text(errors="replace")
    success = trace["authenticated"] and trace["command_received"] and output_marker and client_exit == 0
    return (kex, trail, repetition, len(public_bytes),
            "none" if not actual else ("00" if trail == "zeros" else "a5") + " x 545",
            trace["authenticated"], trace["command_received"], output_marker, client_exit,
            "encrypted-session-complete" if success else "inconclusive", trace["observation"])

def main():
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    lab, output = (Path(value).resolve() for value in sys.argv[1:])
    output.mkdir(parents=True, exist_ok=True)
    binary = build(lab, output)
    rows = []
    for kex in ("hybrid", "classical"):
        for trail in ("none", "zeros", "a5"):
            for repetition in range(1, 4):
                row = run_one(binary, output, kex, trail, repetition)
                rows.append(row)
                print("\t".join(str(value) for value in row), flush=True)
    with (output / "summary.tsv").open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file, delimiter="\t", lineterminator="\n")
        writer.writerow(("kex", "trail", "run", "reply_public_length", "appended_bytes", "authenticated",
                         "command_received", "client_saw_output", "client_exit", "status", "observation"))
        writer.writerows(rows)
    return 0 if all(row[9] == "encrypted-session-complete" for row in rows) else 1

if __name__ == "__main__":
    raise SystemExit(main())
