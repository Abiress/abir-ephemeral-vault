#!/usr/bin/env python3
"""Verify deterministic release artifact generation and manifest integrity."""

from __future__ import annotations

import argparse
import hashlib
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd: list[str]) -> int:
    print("$", " ".join(cmd))
    return subprocess.run(cmd, cwd=str(ROOT), check=False).returncode


def main() -> int:
    parser = argparse.ArgumentParser(description="Deterministic build/release verification")
    parser.add_argument("--manifest-a", default="dist/release-manifest.a.json")
    parser.add_argument("--manifest-b", default="dist/release-manifest.b.json")
    args = parser.parse_args()

    ma = ROOT / args.manifest_a
    mb = ROOT / args.manifest_b

    if run([".venv/bin/python", "scripts/release_hardening.py", "generate", "--manifest", args.manifest_a]) != 0:
        return 1
    if run([".venv/bin/python", "scripts/release_hardening.py", "generate", "--manifest", args.manifest_b]) != 0:
        return 1
    if run([".venv/bin/python", "scripts/release_hardening.py", "verify", "--manifest", args.manifest_a]) != 0:
        return 1
    if run([".venv/bin/python", "scripts/release_hardening.py", "verify", "--manifest", args.manifest_b]) != 0:
        return 1

    digest_a = sha256_file(ma)
    digest_b = sha256_file(mb)
    if digest_a != digest_b:
        print("Determinism check failed: manifest digests differ")
        print("A:", digest_a)
        print("B:", digest_b)
        return 1

    print("Deterministic build/release artifact verification passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
