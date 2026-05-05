#!/usr/bin/env python3
"""Performance and soak tests for vault create/consume/burn paths."""

from __future__ import annotations

import argparse
import json
import subprocess
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent


def python_soak(iterations: int) -> dict:
    from abir_ephemeral_vault import EphemeralVault

    now = [1_700_000_000.0]
    vault = EphemeralVault(now=lambda: now[0])

    created = []
    t0 = time.perf_counter()
    for i in range(iterations):
        created.append(
            vault.create_payload(
                tenant_id="tenant-soak",
                plaintext=f"payload-{i}",
                ttl_seconds=300,
                one_time_read=True,
            )
        )
    t1 = time.perf_counter()

    for item in created:
        vault.consume_payload(item["payload_id"], item["access_token"])
    t2 = time.perf_counter()

    for i in range(iterations):
        vault.create_payload(
            tenant_id="tenant-soak-burn",
            plaintext=f"burn-{i}",
            ttl_seconds=300,
            one_time_read=False,
        )
    burned = vault.burn_all_for_incident("soak-burn")
    t3 = time.perf_counter()

    return {
        "language": "python",
        "iterations": iterations,
        "create_ms_total": round((t1 - t0) * 1000, 3),
        "consume_ms_total": round((t2 - t1) * 1000, 3),
        "burn_ms_total": round((t3 - t2) * 1000, 3),
        "burned_count": len(burned),
    }


def js_soak(iterations: int) -> dict:
    cmd = ["node", "scripts/soak_js.js", str(iterations)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise SystemExit(proc.returncode)
    return json.loads(proc.stdout.strip().splitlines()[-1])


def main() -> int:
    parser = argparse.ArgumentParser(description="Run performance/soak benchmark")
    parser.add_argument("--iterations", type=int, default=1000)
    parser.add_argument("--output", default="dist/perf-soak-results.json")
    args = parser.parse_args()

    results = {
        "python": python_soak(args.iterations),
        "javascript": js_soak(args.iterations),
    }

    out_path = ROOT / args.output
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

    print(json.dumps(results, indent=2))
    print(f"Performance and soak tests passed. Results: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
