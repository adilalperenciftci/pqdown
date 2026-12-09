import json
import os
import pathlib
import socket
import subprocess
import sys
import time


name = sys.argv[1]
template = sys.argv[2:]
root = pathlib.Path(os.environ.get("PQDOWN_TLS_RESULTS", "/srv/pqdown/matrix/verify-round2/tls-clients")) / name
root.mkdir(parents=True, exist_ok=True)
binary = os.environ.get("PQDOWN_BINARY", "/srv/pqdown/matrix/verify-round2/pqdown-tls")
cases = (
    "baseline", "R1-short", "R1-long", "R3-zero", "R3-low-order",
    "baseline-p384", "R4-off-curve", "R4-infinity", "R5-unoffered",
    "R6-other-length", "R7-unoffered", "R7-second", "R7-group-change",
    "R9-tls13-sentinel",
)
if os.environ.get("TLS_CASES"):
    cases = tuple(os.environ["TLS_CASES"].split(","))

for case in cases:
    with socket.socket() as test:
        test.bind(("127.0.0.1", 0))
        port = test.getsockname()[1]
    ca = root / f"{case}.pem"
    leaf = root / f"{case}.leaf.pem"
    trace = root / f"{case}.jsonl"
    ca.unlink(missing_ok=True)
    leaf.unlink(missing_ok=True)
    with trace.open("wb") as output, (root / f"{case}-responder.log").open("wb") as error_file:
        server = subprocess.Popen([binary, "respond", "tls", "--listen", f"127.0.0.1:{port}", "--case", case, "--ca-out", str(ca), "--leaf-out", str(leaf)], stdout=output, stderr=error_file)
        try:
            for _ in range(50):
                if ca.exists():
                    break
                if server.poll() is not None:
                    raise RuntimeError((root / f"{case}-responder.log").read_text())
                time.sleep(0.05)
            if not ca.exists():
                raise RuntimeError("CA not created")
            group = "SecP384r1MLKEM1024" if case == "baseline-p384" or case.startswith("R4-") else "X25519MLKEM768:X25519:SecP384r1MLKEM1024" if case.startswith("R7-") else "X25519" if case == "R9-tls12-sentinel" else "X25519MLKEM768"
            group = os.environ.get("TLS_GROUPS", group)
            command = [arg.format(port=port, ca=ca, leaf=leaf, group=group) for arg in template]
            try:
                client = subprocess.run(command, capture_output=True, stdin=subprocess.DEVNULL, timeout=10,
                                        cwd=os.environ.get("PQDOWN_CLIENT_CWD"))
                (root / f"{case}-client.log").write_bytes(client.stdout + client.stderr)
                exit_code = client.returncode
            except subprocess.TimeoutExpired as exc:
                (root / f"{case}-client.log").write_bytes((exc.stdout or b"") + (exc.stderr or b""))
                exit_code = "timeout"
            for _ in range(50):
                if trace.stat().st_size:
                    break
                time.sleep(0.05)
        finally:
            server.terminate()
            server.wait(timeout=3)
    if trace.stat().st_size:
        data = json.loads(trace.read_text().splitlines()[0])
        print(name, case, data["verdict"], data["observation"], "finished", data["client_finished_verified"], "client_exit", exit_code, flush=True)
    else:
        print(name, case, "no-trace", "client_exit", exit_code, flush=True)
