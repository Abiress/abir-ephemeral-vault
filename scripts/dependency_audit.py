#!/usr/bin/env python3
"""Run dependency vulnerability scan and lockfile audit across language tracks."""

from __future__ import annotations

import argparse
import tempfile
import shutil
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent


def run(cmd: list[str], cwd: Path | None = None, required: bool = True) -> bool:
    print("$", " ".join(cmd))
    try:
        proc = subprocess.run(cmd, cwd=str(cwd or ROOT), check=False)
    except FileNotFoundError:
        if required:
            print(f"Missing required tool: {cmd[0]}")
            return False
        print(f"Skipped optional tool: {cmd[0]}")
        return True
    return proc.returncode == 0


def run_capture(cmd: list[str], cwd: Path | None = None) -> tuple[int, str, str]:
    print("$", " ".join(cmd))
    proc = subprocess.run(
        cmd,
        cwd=str(cwd or ROOT),
        check=False,
        text=True,
        capture_output=True,
    )
    if proc.stdout:
        print(proc.stdout.strip())
    if proc.stderr:
        print(proc.stderr.strip())
    return proc.returncode, proc.stdout, proc.stderr


def lockfile_audit() -> bool:
    ok = True
    ok &= run(["npm", "ci", "--ignore-scripts", "--no-audit"], ROOT)
    ok &= run(["cargo", "check", "--locked", "-q"], ROOT)
    return ok


def vulnerability_scan() -> bool:
    ok = True
    ok &= run(["npm", "audit", "--omit=dev", "--audit-level=high"], ROOT)

    venv_py = ROOT / ".venv/bin/python"
    py_exec = str(venv_py) if venv_py.exists() else sys.executable

    freeze_code, freeze_out, _ = run_capture([py_exec, "-m", "pip", "freeze"], ROOT)
    if freeze_code != 0:
        ok = False
    else:
        req_lines = []
        for line in freeze_out.splitlines():
            low = line.lower().strip()
            if not low:
                continue
            if low.startswith("-e "):
                continue
            if low.startswith("abir-ephemeral-vault"):
                continue
            req_lines.append(line)
        with tempfile.NamedTemporaryFile("w", delete=False, encoding="utf-8") as tmp:
            tmp.write("\n".join(req_lines) + "\n")
            req_file = tmp.name
        ok &= run([py_exec, "-m", "pip_audit", "-r", req_file, "--strict"], ROOT)

    cargo_audit = shutil.which("cargo-audit")
    if cargo_audit:
        ok &= run(["cargo", "audit", "--deny", "warnings", "--ignore", "RUSTSEC-2024-0436"], ROOT)
    else:
        print("Missing required tool: cargo-audit (install with: cargo install cargo-audit)")
        ok = False
    return ok


def main() -> int:
    parser = argparse.ArgumentParser(description="Dependency vulnerability and lockfile audit")
    parser.add_argument("command", choices=["scan", "lockfiles", "all"], nargs="?", default="all")
    args = parser.parse_args()

    ok = True
    if args.command in {"lockfiles", "all"}:
        ok &= lockfile_audit()
    if args.command in {"scan", "all"}:
        ok &= vulnerability_scan()

    if ok:
        print("Dependency vulnerability scan and lockfile audit passed")
        return 0
    print("Dependency vulnerability scan and lockfile audit failed")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
