#!/usr/bin/env python3
"""Copy cached x/crypto v0.59.0 for a lab-only responder variant.

Usage: prepare-r6-crypto.py MODULE_CACHE_COPY OUTPUT_COPY
The existing pqdown Go module is not changed.
"""

import os
from pathlib import Path
import shutil
import sys

if len(sys.argv) != 3:
    raise SystemExit(__doc__)
source, target = map(Path, sys.argv[1:])
if target.exists():
    raise SystemExit(f"output already exists: {target}")
if not (source / "go.mod").read_text().startswith("module golang.org/x/crypto\n"):
    raise SystemExit("unexpected module source")
shutil.copytree(source, target)
for directory in (target, *(path for path in target.rglob("*") if path.is_dir())):
    directory.chmod(directory.stat().st_mode | 0o200)

def edit(name, old, new):
    path = target / "ssh" / name
    path.chmod(path.stat().st_mode | 0o200)
    data = path.read_text()
    if data.count(old) != 1:
        raise SystemExit(f"unexpected {name} match count: {data.count(old)}")
    path.write_text(data.replace(old, new))

edit("mlkem.go",
     "hybridKey := append(mlkem768Ciphertext, c25519kp.pub[:]...)",
     "hybridKey := append(mlkem768Ciphertext, c25519kp.pub[:]...)\n\thybridKey = append(hybridKey, r6LabPadding()...)")

path = target / "ssh" / "kex.go"
path.chmod(path.stat().st_mode | 0o200)
data = path.read_text()
marker = "func (kex *curve25519sha256) Server("
before, after = data.split(marker, 1)
after = marker + after
server, remainder = after.split("// dhGEXSHA implements", 1)
replacements = (
    ("hostKeyBytes := priv.PublicKey().Marshal()",
     "serverPub := append(append([]byte(nil), kp.pub[:]...), r6LabPadding()...)\n\thostKeyBytes := priv.PublicKey().Marshal()"),
    ("writeString(h, kp.pub[:])", "writeString(h, serverPub)"),
    ("EphemeralPubKey: kp.pub[:],", "EphemeralPubKey: serverPub,"),
)
for old, new in replacements:
    if server.count(old) != 1:
        raise SystemExit(f"unexpected kex.go match count for {old}: {server.count(old)}")
    server = server.replace(old, new)
path.write_text(before + server + "// dhGEXSHA implements" + remainder)

lab = target / "ssh" / "r6_lab.go"
lab.write_text('''package ssh

import "os"

// The zero suffix makes the hybrid reply exactly as long as the other hybrid.
// The nonzero suffix exercises the classical parser with the same extra length.
func r6LabPadding() []byte {
    switch os.Getenv("PQDOWN_R6_TRAIL") {
    case "zeros", "a5":
        value := byte(0)
        if os.Getenv("PQDOWN_R6_TRAIL") == "a5" { value = 0xa5 }
        output := make([]byte, 545)
        for i := range output { output[i] = value }
        return output
    }
    return nil
}
''')
os.chmod(lab, 0o644)
print(target)
