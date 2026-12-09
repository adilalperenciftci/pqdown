#!/usr/bin/env python3
"""Local Paramiko SSH server fixture for conformance checks."""

import argparse
import socket
import threading

import paramiko


def serve_one(conn, host_key):
    with conn:
        transport = paramiko.Transport(conn)
        transport.add_server_key(host_key)
        options = transport.get_security_options()
        options.kex = ("mlkem768x25519-sha256",)
        try:
            transport.start_server(server=paramiko.ServerInterface())
            transport.atfork()
        except (EOFError, OSError, paramiko.SSHException):
            pass
        finally:
            transport.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("port", type=int)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("invalid port")
    host_key = paramiko.RSAKey.generate(2048)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", args.port))
        listener.listen()
        while True:
            conn, _ = listener.accept()
            threading.Thread(target=serve_one, args=(conn, host_key), daemon=True).start()


if __name__ == "__main__":
    main()
