#!/usr/bin/env python3
"""Drive one local SSH client connection without sending a password."""

import argparse
import asyncio
import socket
import sys


def run_paramiko(port: int, group: str) -> None:
    import paramiko

    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    transport = paramiko.Transport(sock)
    transport.get_security_options().kex = (group,)
    try:
        transport.start_client(timeout=5)
        print("transport established")
    finally:
        transport.close()


async def run_asyncssh(port: int, group: str) -> None:
    import asyncssh

    connection = await asyncssh.connect(
        "127.0.0.1",
        port=port,
        username="nobody",
        known_hosts=None,
        client_keys=[],
        kex_algs=[group],
        preferred_auth="none",
        connect_timeout=5,
        login_timeout=5,
    )
    connection.close()
    await connection.wait_closed()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("provider", choices=("paramiko", "asyncssh"))
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--group", default="mlkem768x25519-sha256")
    args = parser.parse_args()
    try:
        if args.provider == "paramiko":
            run_paramiko(args.port, args.group)
        else:
            asyncio.run(run_asyncssh(args.port, args.group))
    except Exception as exc:
        print(type(exc).__name__ + ": " + str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
