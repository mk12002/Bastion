#!/usr/bin/env python3
"""Answer the question people actually ask: "who can reach cluster secrets?"

This is the programmatic form of ``bastion paths``. It scans, then filters the
escalation paths to a chosen terminal and prints them shortest-first.

Run:
    python examples/find_paths.py
"""

from __future__ import annotations

import pathlib

from bastion.core import engine
from bastion.rules.context import AnalysisOptions

HERE = pathlib.Path(__file__).parent


def paths_to_secrets(manifest: pathlib.Path):
    report = engine.scan(
        engine.ScanOptions(
            target=manifest,
            analysis=AnalysisOptions(include_system=False),
            timestamp="2026-01-01T00:00:00Z",
        )
    ).report
    # Terminals that represent cluster secrets are named "<all secrets>".
    secret_paths = [p for p in report.paths if "secret" in (p.terminal.name or "").lower()]
    return sorted(secret_paths, key=lambda p: p.length)


def main() -> None:
    for label, manifest in (
        ("vulnerable.yaml", HERE / "manifests" / "vulnerable.yaml"),
        ("hardened.yaml", HERE / "manifests" / "hardened.yaml"),
    ):
        print(f"\n=== {label}: routes to cluster secrets ===")
        found = paths_to_secrets(manifest)
        if not found:
            print("  none — no identity in this manifest set reaches cluster secrets.")
            print("  (a clean result is evidence, not proof; see the Limitations doc)")
            continue
        for path in found:
            hops = " → ".join(
                [path.source.name, *[e.target.name for e in path.edges]]
            )
            print(f"  {hops}   [{path.confidence.name}]")


if __name__ == "__main__":
    main()
