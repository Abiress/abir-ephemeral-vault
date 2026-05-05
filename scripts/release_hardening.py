#!/usr/bin/env python3
"""
Phase 6: release hardening utility.

Generates a deterministic artifact manifest with SHA-256 hashes and verifies it.
Optionally attempts SBOM generation when tooling is available.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import List


DEFAULT_PATTERNS = [
    "README.md",
    "LICENSE",
    "SECURITY.md",
    "package.json",
    "pyproject.toml",
    "Cargo.toml",
    "src/**/*.js",
    "abir_ephemeral_vault/**/*.py",
    "rust/src/**/*.rs",
    "sdk/go/**/*.go",
    "tests/**/*.py",
    "tests/**/*.js",
]


@dataclass
class Artifact:
    path: str
    sha256: str
    size: int


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def collect_artifacts(repo_root: Path, patterns: List[str]) -> List[Artifact]:
    files = set()
    for pattern in patterns:
        files.update(repo_root.glob(pattern))

    artifacts: List[Artifact] = []
    for p in sorted(files):
        if not p.is_file():
            continue
        rel = p.relative_to(repo_root).as_posix()
        artifacts.append(Artifact(path=rel, sha256=sha256_file(p), size=p.stat().st_size))
    return artifacts


def write_manifest(repo_root: Path, output_path: Path, artifacts: List[Artifact]) -> None:
    manifest = {
        "schema": "abir-release-manifest/v1",
        "artifact_count": len(artifacts),
        "artifacts": [a.__dict__ for a in artifacts],
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def verify_manifest(repo_root: Path, manifest_path: Path) -> int:
    doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    failures = 0
    for entry in doc.get("artifacts", []):
        path = repo_root / entry["path"]
        if not path.exists():
            print(f"MISSING: {entry['path']}")
            failures += 1
            continue
        actual = sha256_file(path)
        if actual != entry["sha256"]:
            print(f"MISMATCH: {entry['path']}")
            failures += 1
    if failures == 0:
        print("Manifest verification passed")
        return 0
    print(f"Manifest verification failed: {failures} issue(s)")
    return 1


def maybe_generate_sbom(repo_root: Path, sbom_out: Path) -> None:
    syft = shutil.which("syft")
    if not syft:
        print("SBOM skipped: syft not installed")
        return
    sbom_out.parent.mkdir(parents=True, exist_ok=True)
    cmd = [syft, str(repo_root), "-o", f"cyclonedx-json={sbom_out}"]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode == 0:
        print(f"SBOM generated: {sbom_out}")
        return
    print("SBOM generation failed")
    if proc.stderr:
        print(proc.stderr.strip())


def main() -> int:
    parser = argparse.ArgumentParser(description="Release hardening utility")
    parser.add_argument("command", choices=["generate", "verify", "sbom"]) 
    parser.add_argument("--repo-root", default=".")
    parser.add_argument("--manifest", default="dist/release-manifest.json")
    parser.add_argument("--sbom", default="dist/sbom.cdx.json")
    args = parser.parse_args()

    repo_root = Path(args.repo_root).resolve()
    manifest_path = (repo_root / args.manifest).resolve()

    if args.command == "generate":
        artifacts = collect_artifacts(repo_root, DEFAULT_PATTERNS)
        write_manifest(repo_root, manifest_path, artifacts)
        print(f"Manifest generated: {manifest_path} ({len(artifacts)} artifacts)")
        return 0

    if args.command == "verify":
        return verify_manifest(repo_root, manifest_path)

    if args.command == "sbom":
        maybe_generate_sbom(repo_root, (repo_root / args.sbom).resolve())
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
