#!/usr/bin/env python3
"""Exercise a release binary against its loopback TLS fixture."""

import json
import pathlib
import socket
import subprocess
import sys
import tempfile
import time


def main():
    binary = pathlib.Path(sys.argv[1]).resolve()
    expected = sys.argv[2]
    server_binary = pathlib.Path(sys.argv[3]).resolve()
    version = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=10, check=True)
    if version.stdout.strip() != expected:
        raise RuntimeError(f"version {version.stdout.strip()!r} != {expected!r}")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix="pqdown-runtime-") as directory:
        root = pathlib.Path(directory)
        ca = root / "ca.pem"
        server = subprocess.Popen(
            [server_binary, "-addr", f"127.0.0.1:{port}", "-groups", "X25519", "-tls12",
             "-cert-out", ca],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            for _ in range(100):
                if ca.is_file():
                    break
                if server.poll() is not None:
                    raise RuntimeError(server.stderr.read().decode(errors="replace"))
                time.sleep(0.05)
            else:
                raise RuntimeError("fixture did not create a CA")
            result = subprocess.run(
                [binary, "tls", f"localhost:{port}", "--tests", "A1", "--ca-file", ca, "--json",
                 "--interval", "0", "--timeout", "3s"],
                capture_output=True, text=True, timeout=20,
            )
            if result.returncode not in (0, 1):
                raise RuntimeError(result.stderr + result.stdout)
            data = json.loads(result.stdout)
            a1 = next(item for item in data["results"] if item["id"] == "A1")
            verified = any(attempt.get("selected") == "x25519" and attempt.get("verified")
                           for attempt in a1["attempts"])
            if a1["status"] != "warn" or not verified:
                raise RuntimeError(f"unexpected TLS A1 result: {a1['status']}, verified={verified}")
            print(f"{expected}: verified classical loopback TLS handshake")
        finally:
            server.terminate()
            server.communicate(timeout=5)


if __name__ == "__main__":
    main()
