#!/usr/bin/env python3
"""Run Bastion over a corpus of real rendered Helm charts and report honestly.

Usage:
    helm template <release> <chart> > corpus/<name>.yaml   # for each chart
    python tools/calibrate.py corpus/ --out calibration-results

This exists because a rule set that has only ever seen its own fixtures is
tuned to its own fixtures. The output is a table you can audit by hand, plus a
JSON blob per chart so the audit is reproducible.

It reports what it finds. It does not decide whether a finding is a false
positive - that judgement needs a human who knows what the component does, and
`docs/CALIBRATION.md` describes how to make it.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "src"))  # src/ layout

from bastion.core import engine  # noqa: E402
from bastion.rules import catalog  # noqa: E402
from bastion.rules.context import AnalysisOptions  # noqa: E402


def analyse(path: Path, max_depth: int) -> dict:
    started = time.monotonic()
    result = engine.scan(
        engine.ScanOptions(
            target=path,
            analysis=AnalysisOptions(max_depth=max_depth),
            timestamp="2026-01-01T00:00:00Z",
        )
    )
    elapsed = time.monotonic() - started
    report = result.report
    counts = report.counts_by_priority()
    critical = report.critical_paths()
    headline = report.headline_path()

    return {
        "chart": path.stem,
        "seconds": round(elapsed, 2),
        "documents": report.stats.documents_parsed,
        "resources": dict(sorted(report.stats.resources_by_kind.items())),
        "unknownKinds": sum(report.stats.unknown_kinds.values()),
        "graphNodes": report.stats.nodes,
        "graphEdges": report.stats.edges,
        "truncated": report.stats.traversal_truncated,
        "posture": report.posture_score,
        "findings": len(report.findings),
        "byPriority": counts,
        "byRule": dict(sorted(Counter(f.rule_id for f in report.findings).items())),
        "criticalPaths": len(critical),
        "pathLengths": sorted(p.length for p in critical),
        "headline": (
            {
                "source": headline.source.label(),
                "terminal": headline.terminal.label(),
                "length": headline.length,
                "confidence": headline.confidence.value,
                "edges": [
                    {
                        "type": e.edge_type.value,
                        "rule": e.rule_id,
                        "to": e.target.label(),
                        "confidence": e.confidence.value,
                        "justification": e.justification,
                        "evidence": e.evidence.location(),
                    }
                    for e in headline.edges
                ],
            }
            if headline
            else None
        ),
        "topFindings": [
            {
                "priority": f.priority.value,
                "rule": f.rule_id,
                "severity": f.severity.value,
                "confidence": f.confidence.value,
                "resource": f"{f.resource_kind} {f.resource_namespace or 'cluster'}/{f.resource_name}",
                "evidence": f.evidence.location(),
                "description": f.description,
                "onPath": f.path_context.on_path,
                "crossLinked": f.path_context.cross_linked,
            }
            for f in report.findings
            if f.priority.value in ("P0", "P1")
        ][:40],
        "warnings": report.warnings[:5],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("corpus", type=Path, help="directory of rendered chart YAML files")
    parser.add_argument("--out", type=Path, default=Path("calibration-results"))
    parser.add_argument("--max-depth", type=int, default=6)
    args = parser.parse_args()

    files = sorted(p for p in args.corpus.glob("*.yaml") if p.is_file())
    if not files:
        print(f"no .yaml files in {args.corpus}", file=sys.stderr)
        return 2

    args.out.mkdir(parents=True, exist_ok=True)
    results = []
    for path in files:
        print(f"scanning {path.name} ...", flush=True)
        record = analyse(path, args.max_depth)
        results.append(record)
        (args.out / f"{path.stem}.json").write_text(
            json.dumps(record, indent=2), encoding="utf-8"
        )

    (args.out / "summary.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    print_summary(results)
    return 0


def print_summary(results: list[dict]) -> None:
    print("\n" + "=" * 108)
    print(f"{'chart':<26} {'docs':>5} {'nodes':>6} {'edges':>6} {'find':>5} "
          f"{'P0':>4} {'P1':>4} {'P2':>4} {'P3':>4} {'paths':>6} {'score':>6} {'sec':>6}")
    print("-" * 108)
    for r in results:
        c = r["byPriority"]
        print(f"{r['chart']:<26} {r['documents']:>5} {r['graphNodes']:>6} {r['graphEdges']:>6} "
              f"{r['findings']:>5} {c['P0']:>4} {c['P1']:>4} {c['P2']:>4} {c['P3']:>4} "
              f"{r['criticalPaths']:>6} {r['posture']:>6} {r['seconds']:>6.2f}")
    print("=" * 108)

    scores = [r["posture"] for r in results]
    p0 = sum(r["byPriority"]["P0"] for r in results)
    paths = sum(r["criticalPaths"] for r in results)
    print(f"\ncharts:            {len(results)}")
    print(f"total documents:   {sum(r['documents'] for r in results):,}")
    print(f"total findings:    {sum(r['findings'] for r in results):,}")
    print(f"total P0:          {p0}")
    print(f"critical paths:    {paths}")
    print(f"posture median:    {statistics.median(scores):.0f}   "
          f"min {min(scores)}   max {max(scores)}")
    print(f"slowest scan:      {max(r['seconds'] for r in results):.2f}s")
    print(f"any truncated:     {any(r['truncated'] for r in results)}")

    rules = Counter()
    for r in results:
        rules.update(r["byRule"])
    print("\nrule frequency across the corpus:")
    for rule_id, count in sorted(rules.items(), key=lambda kv: (-kv[1], kv[0])):
        spec = catalog.RULES_BY_ID.get(rule_id)
        charts_hit = sum(1 for r in results if rule_id in r["byRule"])
        print(f"  {rule_id:<4} {count:>5} finding(s) across {charts_hit}/{len(results)} charts"
              f"   {spec.title if spec else ''}")

    never = sorted({s.id for s in catalog.ALL_RULES} - set(rules))
    if never:
        print(f"\nrules that never fired: {', '.join(never)}")


if __name__ == "__main__":
    raise SystemExit(main())
