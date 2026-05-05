#!/usr/bin/env python3
"""Generate architecture diagram PNG and SVG for README."""

from __future__ import annotations

from pathlib import Path

import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch


ROOT = Path(__file__).resolve().parent.parent
OUT_PNG = ROOT / "docs" / "architecture.png"
OUT_SVG = ROOT / "docs" / "architecture.svg"


def box(ax, x, y, w, h, title, body, fc="#f7fbff", ec="#1f4e79"):
    patch = FancyBboxPatch(
        (x, y),
        w,
        h,
        boxstyle="round,pad=0.02,rounding_size=0.02",
        linewidth=1.4,
        edgecolor=ec,
        facecolor=fc,
    )
    ax.add_patch(patch)
    ax.text(x + w / 2, y + h - 0.03, title, ha="center", va="top", fontsize=10, fontweight="bold")
    ax.text(x + 0.02, y + h - 0.08, body, ha="left", va="top", fontsize=8)


def arrow(ax, x1, y1, x2, y2):
    ax.annotate(
        "",
        xy=(x2, y2),
        xytext=(x1, y1),
        arrowprops={"arrowstyle": "->", "linewidth": 1.2, "color": "#1f4e79"},
    )


def main() -> int:
    fig = plt.figure(figsize=(12, 7), dpi=150)
    ax = fig.add_subplot(111)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    ax.text(
        0.5,
        0.96,
        "Abir-Ephemeral-Vault Architecture",
        ha="center",
        va="center",
        fontsize=14,
        fontweight="bold",
    )

    box(
        ax,
        0.05,
        0.72,
        0.26,
        0.18,
        "Client and Integrations",
        "Python SDK\nRust Core\nGo SDK\nJavaScript SDK\nabir-guard Fortress Adapter",
        fc="#fff8ef",
        ec="#8a4f08",
    )

    box(
        ax,
        0.37,
        0.63,
        0.26,
        0.27,
        "Ephemeral Vault Core",
        "State machine:\nsealed -> consumed -> burned\nTTL and one-time read\nKill switch and incident burn\nDead-man sync and geofence",
        fc="#eef7ff",
        ec="#0d3b66",
    )

    box(
        ax,
        0.69,
        0.72,
        0.26,
        0.18,
        "Crypto Layer",
        "AES-256-GCM envelope\nX25519 + ML-KEM-1024 hybrid wrap\nML-DSA-87 signed wrapped DEKs\nFail-closed policy",
        fc="#effbf3",
        ec="#0f5d2f",
    )

    box(
        ax,
        0.37,
        0.28,
        0.26,
        0.23,
        "Storage and Audit",
        "Encrypted payload record\nWrapped DEK metadata\nSHA-256/SHA3 hash-chain audit\nOptional WORM mirror",
        fc="#f4effb",
        ec="#4b2e83",
    )

    box(
        ax,
        0.69,
        0.28,
        0.26,
        0.23,
        "Assurance and Automation",
        "Dependency audit and lockfile checks\nDeterministic release verification\nConformance suite\nPerformance and soak benchmarking",
        fc="#fef3f2",
        ec="#7a1f1f",
    )

    arrow(ax, 0.31, 0.80, 0.37, 0.77)
    arrow(ax, 0.63, 0.77, 0.69, 0.80)
    arrow(ax, 0.50, 0.63, 0.50, 0.51)
    arrow(ax, 0.63, 0.40, 0.69, 0.40)
    arrow(ax, 0.82, 0.72, 0.82, 0.51)

    OUT_PNG.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(OUT_PNG, bbox_inches="tight")
    print(f"Generated: {OUT_PNG}")
    fig.savefig(OUT_SVG, bbox_inches="tight", format="svg")
    print(f"Generated: {OUT_SVG}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
