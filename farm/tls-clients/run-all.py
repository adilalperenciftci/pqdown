#!/usr/bin/env python3
"""Run the prepared loopback TLS client farm and regenerate its public table.

Usage: run-all.py PQDOWN_BINARY LAB_ROOT TRACE_DIRECTORY OUTPUT_TSV
The lab root contains released client builds described in README.md. Certificates,
raw traces, and client logs remain in TRACE_DIRECTORY.
"""

import os
import pathlib
import subprocess
import sys


HERE = pathlib.Path(__file__).resolve().parent
DEFAULT_CASES = (
    "baseline,R1-short,R1-long,R3-zero,R3-low-order,baseline-p384,"
    "R4-off-curve,R4-infinity,R5-unoffered,R6-other-length,"
    "R7-unoffered,R7-second,R7-group-change,R9-tls13-sentinel"
)
P384_CASES = "baseline-p384,R4-off-curve,R4-infinity"
R7_CASES = "R7-unoffered,R7-second,R7-group-change"


def main():
    if len(sys.argv) != 5:
        print(__doc__, file=sys.stderr)
        return 2
    binary, lab, traces, table = (pathlib.Path(p).resolve() for p in sys.argv[1:])
    if not binary.is_file() or not lab.is_dir():
        print("binary or prepared lab root is missing", file=sys.stderr)
        return 2
    traces.mkdir(parents=True, exist_ok=True)
    matrix = str(lab)
    output = str(traces)
    fixtures = str(HERE / "fixtures")
    java = "/usr/lib/jvm/java-25-openjdk-amd64/bin/java"
    bc = [str(pathlib.Path.home() / f".m2/repository/org/bouncycastle/{name}/1.86/{name}-1.86.jar")
          for name in ("bcprov-jdk18on", "bcutil-jdk18on", "bctls-jdk18on")]
    java_cp = os.pathsep.join([matrix] + bc)

    def bc_early_share(group):
        return "-Dorg.bouncycastle.jsse.client.earlyKeyShares=" + group

    def docker(image, *args):
        return ["sudo", "-n", "docker", "run", "--rm", "--network", "host",
                "--mount", f"type=bind,src={output},dst={output},readonly", image, *args]

    recipes = {
        "curl-openssl": (docker("pqdown-curl-openssl:ubuntu26", "--cacert", "{ca}", "--curves", "{group}", "-sS", "https://localhost:{port}/"), None),
        "curl-wolfssl": ([f"{matrix}/curl-8.18.0/build-wolf/src/curl", "--cacert", "{ca}", "-sS", "https://localhost:{port}/"], None),
        "curl-gnutls": (docker("pqdown-curl-gnutls:8.18.0", "--cacert", "{ca}", "-sS", "https://localhost:{port}/"), None),
        "curl-rustls": ([f"{matrix}/curl-8.18.0/build-rustls/src/curl", "--cacert", "{ca}", "--curves", "{group}", "-sS", "https://localhost:{port}/"], None),
        "wolfssl-example": ([f"{matrix}/wolfssl/examples/client/client", "-h", "127.0.0.1", "-p", "{port}", "-A", "{ca}", "-v", "4", "-x", "-S", "localhost", "--pqc", "{group}"], matrix + "/wolfssl"),
        "bouncycastle-pq": ([java, "-Djdk.tls.namedGroups=X25519MLKEM768,SecP384r1MLKEM1024,x25519", bc_early_share("X25519MLKEM768"), "-cp", java_cp, "TLSClient", "{port}", "{ca}", "bc"], None),
        "java-jsse": ([java, "-cp", matrix, "TLSClient", "{port}", "{ca}"], None),
        "go-crypto-tls": ([f"{matrix}/go-tls-client", "{port}", "{ca}", "{group}"], None),
        "rustls": ([f"{matrix}/rustls-target/release/tlsclient-mio", "localhost", "--port", "{port}", "--cafile", "{ca}", "--http"], None),
        "boringssl": (docker("pqdown-boringssl:1008a51", "client", "-connect", "127.0.0.1:{port}", "-server-name", "localhost", "-root-certs", "{ca}", "-curves", "{group}"), None),
        "aws-lc": (docker("pqdown-aws-lc:v5.16.0", "client", "-connect", "127.0.0.1:{port}", "-server-name", "localhost", "-root-certs", "{ca}", "-curves", "{group}"), None),
        "openssl": (["env", f"LD_LIBRARY_PATH={matrix}/openssl-3.6.5/install/lib64", f"{matrix}/openssl-3.6.5/install/bin/openssl", "s_client", "-connect", "127.0.0.1:{port}", "-servername", "localhost", "-CAfile", "{ca}", "-groups", "{group}"], None),
        "nss": (["bash", f"{fixtures}/nss-tls-client.sh", "{port}", "{ca}", "{group}"], None),
        "s2nc": (docker("pqdown-s2nc:v1.7.15", "-c", "default_pq", "-f", "{ca}", "-n", "localhost", "127.0.0.1", "{port}"), None),
        "botan-pq": ([f"{matrix}/botan/botan", "tls_client", "localhost", "--port={port}", f"--policy={fixtures}/botan-hybrid.policy", "--skip-system-cert-store", "--trusted-cas={ca}"], None),
        "nodejs": (["node", f"{fixtures}/node-tls-client.js", "{port}", "{ca}"], None),
        "python-ssl": (["python3", f"{fixtures}/python-tls-client.py", "{port}", "{ca}"], None),
        "dotnet-sslstream": (docker("mcr.microsoft.com/dotnet/sdk:10.0", "dotnet", f"{matrix}/dotnet-tls-client/bin/Release/net10.0/DotnetTLSClient.dll", "{port}", "{ca}"), None),
        "erlang28": (docker("erlang:28", "escript", f"{fixtures}/erlang-tls-client.erl", "{port}", "{ca}"), None),
        "chromium-pin": ([f"{matrix}/playwright/node_modules/node/bin/node", f"{matrix}/playwright/browser-tls-client.js", "chromium", "{port}", "{ca}", "{leaf}"], None),
        "firefox": ([f"{matrix}/playwright/node_modules/node/bin/node", f"{matrix}/playwright/browser-tls-client.js", "firefox", "{port}", "{ca}", "{leaf}"], None),
    }

    # The fixture sources and .NET assembly are mounted read-only in containers.
    for name in ("dotnet-sslstream", "erlang28"):
        command, cwd = recipes[name]
        index = command.index("--mount") + 2
        command[index:index] = ["--mount", f"type=bind,src={matrix},dst={matrix},readonly",
                                "--mount", f"type=bind,src={fixtures},dst={fixtures},readonly"]

    extras = {
        "wolfssl-example": [("wolfssl-r7", R7_CASES, [f"{matrix}/wolfssl/examples/client/client", "-h", "127.0.0.1", "-p", "{port}", "-A", "{ca}", "-v", "4", "-x", "-S", "localhost", "-J"], matrix + "/wolfssl")],
        "boringssl": [("boringssl-r7", R7_CASES, docker("pqdown-boringssl:1008a51", "client", "-connect", "127.0.0.1:{port}", "-server-name", "localhost", "-root-certs", "{ca}", "-curves", "X25519MLKEM768:X25519"), None)],
        "bouncycastle-pq": [("bouncycastle-p384", P384_CASES, [java, "-Djdk.tls.namedGroups=SecP384r1MLKEM1024,X25519MLKEM768,x25519", bc_early_share("SecP384r1MLKEM1024"), "-cp", java_cp, "TLSClient", "{port}", "{ca}", "bc"], None),
                              ("bouncycastle-jsse", R7_CASES, [java, "-Djdk.tls.namedGroups=X25519MLKEM768,SecP384r1MLKEM1024,x25519", bc_early_share("X25519MLKEM768"), "-cp", java_cp, "TLSClient", "{port}", "{ca}", "bc"], None)],
        "java-jsse": [("java-jsse-p384", P384_CASES, [java, "-Djdk.tls.namedGroups=SecP384r1MLKEM1024", "-cp", matrix, "TLSClient", "{port}", "{ca}"], None)],
        "botan-pq": [("botan-p384", P384_CASES, [f"{matrix}/botan/botan", "tls_client", "localhost", "--port={port}", f"--policy={fixtures}/botan-p384.policy", "--skip-system-cert-store", "--trusted-cas={ca}"], None)],
    }
    tls12 = {
        "curl-openssl": "curl-openssl-tls12", "curl-wolfssl": "curl-wolfssl-tls12",
        "curl-gnutls": "curl-gnutls-tls12", "curl-rustls": "curl-rustls-tls12",
        "wolfssl-example": "wolfssl-tls12", "bouncycastle-pq": "bouncycastle-tls12",
        "java-jsse": "java-jsse-tls12", "go-crypto-tls": "go-crypto-tls-tls12",
        "rustls": "rustls-tls12", "boringssl": "boringssl-tls12",
        "aws-lc": "aws-lc-tls12", "openssl": "openssl-tls12",
        "nss": "nss-tls12", "s2nc": "s2nc-tls12", "botan-pq": "botan-tls12",
        "nodejs": "nodejs-tls12", "python-ssl": "python-ssl-tls12",
        "dotnet-sslstream": "dotnet-tls12", "erlang28": "erlang28-tls12",
        "chromium-pin": "chromium-tls12", "firefox": "firefox-tls12",
    }

    selected = set(os.environ.get("PQDOWN_TLS_CLIENTS", "").split(",")) if os.environ.get("PQDOWN_TLS_CLIENTS") else set(recipes)
    override_cases = os.environ.get("PQDOWN_TLS_CASES")
    failures = []
    for name, (command, cwd) in recipes.items():
        if name not in selected:
            continue
        tls12_command = command
        if name == "wolfssl-example":
            tls12_command = [f"{matrix}/wolfssl/examples/client/client", "-h", "127.0.0.1", "-p", "{port}", "-A", "{ca}", "-v", "4", "-x", "-S", "localhost"]
        runs = [(name, DEFAULT_CASES, command, cwd)] + extras.get(name, []) + [
            (tls12[name], "R9-tls12-sentinel", tls12_command, cwd)]
        for directory, cases, args, workdir in runs:
            if override_cases:
                cases = override_cases
            env = os.environ.copy()
            env.update(PQDOWN_BINARY=str(binary), PQDOWN_TLS_RESULTS=output,
                       TLS_CASES=cases)
            if workdir:
                env["PQDOWN_CLIENT_CWD"] = workdir
            print(f"run {directory}: {cases}", flush=True)
            log = traces / f"{directory}-run.log"
            with log.open("w", encoding="utf-8") as stream:
                result = subprocess.run([sys.executable, str(HERE / "smoke.py"), directory, *args],
                                        env=env, stdout=stream, stderr=subprocess.STDOUT, check=False)
            if result.returncode:
                failures.append(f"{directory}: runner exited {result.returncode}; {log}")
    if override_cases or selected != set(recipes):
        for failure in failures:
            print(failure, file=sys.stderr)
        return 1 if failures else 0
    result = subprocess.run([sys.executable, str(HERE / "collect.py"), output, str(table)], check=False)
    for failure in failures:
        print(failure, file=sys.stderr)
    return 1 if failures or result.returncode else 0


if __name__ == "__main__":
    raise SystemExit(main())
