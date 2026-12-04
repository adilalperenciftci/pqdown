#!/usr/bin/env python3
"""Check normalized verified A2 transcripts for each server stack."""

import json
import pathlib
import sys


EXPECTED = {
    "go-pq": "X25519MLKEM768",
    "openssl-pq": "X25519MLKEM768",
    "boringssl-pq": "X25519MLKEM768",
    "nginx-pq": "X25519MLKEM768",
    "go-classic": "x25519",
    "openssl-classic": "x25519",
    "boringssl-classic": "x25519",
    "nginx-classic": "x25519",
}
FLIGHT = [
    ("sent", 1),
    ("received", 2),
    ("received", 8),
    ("received", 11),
    ("received", 15),
    ("received", 20),
    ("sent", 20),
]


def main() -> None:
    directory = pathlib.Path(sys.argv[1])
    print("fixture\tselected\tverified\ttranscript")
    for fixture, group in EXPECTED.items():
        report = json.loads((directory / f"{fixture}.json").read_text())
        attempt = next(result for result in report["results"] if result["id"] == "A2")["attempts"][0]
        flight = [(event["direction"], event["message_type"]) for event in attempt["events"]]
        good = attempt["selected"] == group and attempt["verified"] and flight == FLIGHT
        print(f"{fixture}\t{attempt['selected']}\t{attempt['verified']}\t{'pass' if good else 'fail'}")
        if not good:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
