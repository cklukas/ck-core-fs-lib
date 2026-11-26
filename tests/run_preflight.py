#!/usr/bin/env python3
"""Fixtures stay under the explicitly selected native-test root."""
import hashlib
import os
import pathlib
import subprocess
import sys
import tempfile

parent = pathlib.Path(sys.argv[2])
if not parent.is_absolute():
    raise ValueError("preflight fixture root must be absolute")
native_parent = os.fspath(parent)
if os.name == "nt":
    native_parent = native_parent.replace("/", "\\")
    if not native_parent.startswith("\\\\?\\"):
        native_parent = "\\\\?\\UNC\\" + native_parent[2:] if native_parent.startswith("\\\\") else "\\\\?\\" + native_parent
with tempfile.TemporaryDirectory(prefix="preflight-", dir=native_parent) as work:
    root = pathlib.Path(work)
    (root / "source").write_bytes(b"original data\x00must survive")
    def fingerprint():
        return [(p.name, p.stat().st_ino, p.stat().st_mtime_ns,
                 hashlib.sha256(p.read_bytes()).hexdigest()) for p in sorted(root.iterdir())]
    before = fingerprint()
    subprocess.run([sys.argv[1], str(root)], check=True,
                   env=dict(os.environ, TMPDIR=work, TEMP=work, TMP=work))
    assert fingerprint() == before, "preflight changed files or created journal/staging"
