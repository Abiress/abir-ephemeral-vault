#!/usr/bin/env python3
"""Run cross-language fortress conformance checks."""

from __future__ import annotations

import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent


def run(cmd: list[str], cwd: Path) -> None:
    print("$", " ".join(cmd))
    proc = subprocess.run(cmd, cwd=str(cwd), check=False)
    if proc.returncode != 0:
        raise SystemExit(proc.returncode)


def main() -> int:
    # JavaScript conformance
    run(["node", "--test", "--test-name-pattern", "fortress conformance vectors", "tests/vault.test.js"], ROOT)

    # Python conformance
    run([str(ROOT / ".venv/bin/pytest"), "tests/test_vault.py", "-q", "-k", "fortress_conformance_vectors"], ROOT)

    # Rust conformance (adapter vector test)
    run(["cargo", "test", "-q", "fortress_adapter_conformance_vectors"], ROOT)

    # Go conformance
    run(["go", "test", "./...", "-run", "TestFortressConformanceVectors", "-count=1"], ROOT / "sdk/go")

    print("Cross-language fortress conformance passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
