"""Canonical JSON output.

This is the format other tools consume, so it is the one with the strongest
determinism contract: same input, byte-identical bytes, including the order of
``escalationPaths`` and the order of edges inside each path.
"""

from __future__ import annotations

import json
from typing import Any

from bastion.core.graph import describe_terminals
from bastion.core.models import Report
from bastion.core.redaction import redact_value
from bastion.rules import catalog

SCHEMA_VERSION = "bastion-report/1"


def build_document(report: Report) -> dict[str, Any]:
    """The report as a plain, ordered, JSON-shaped dictionary."""
    report.sort()
    critical_paths = report.critical_paths()
    headline = report.headline_path()

    document: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "tool": {
            "name": "bastion",
            "version": report.version,
            "mode": "offline static analysis of manifests; no cluster access",
        },
        "scan": {
            "target": report.target,
            "timestamp": report.timestamp,
            "maxDepth": report.max_depth,
            "stats": report.stats.to_dict(),
        },
        "summary": {
            "postureScore": report.posture_score,
            "postureFormula": report.posture_formula,
            "findingCount": len(report.findings),
            "findingsByPriority": report.counts_by_priority(),
            "findingsBySeverity": report.counts_by_severity(),
            "pathCount": len(report.paths),
            "criticalPathCount": len(critical_paths),
            "pathsByTerminal": describe_terminals(report.paths),
            "headlinePath": headline.to_dict() if headline else None,
            "headlineSentence": headline_sentence(report),
        },
        "escalationPaths": [p.to_dict() for p in report.paths],
        "findings": [f.to_dict() for f in report.findings],
        "warnings": list(report.warnings),
        "assumptions": list(report.assumptions),
        "rules": [
            {
                "id": spec.id,
                "family": spec.family,
                "title": spec.title,
                "description": spec.description,
                "defaultSeverity": spec.severity.value,
                "defaultConfidence": spec.confidence.value,
                "remediation": spec.remediation,
                "falsePositiveNote": spec.false_positive_note,
            }
            for spec in catalog.ALL_RULES
        ],
    }
    return redact_value(document)  # type: ignore[return-value]


def headline_sentence(report: Report) -> str:
    """One plain-English sentence a non-expert can act on."""
    headline = report.headline_path()
    if headline is None:
        if report.findings:
            return (
                "No complete escalation path to cluster-admin, node access or cluster-wide "
                f"secrets was found in the scanned manifests; {len(report.findings)} other "
                "finding(s) are reported."
            )
        return "No escalation paths and no findings in the scanned manifests."
    source = headline.source.label()
    terminal = headline.terminal.label()
    return (
        f"{source} can reach {terminal} in {headline.length} "
        f"step{'s' if headline.length != 1 else ''}."
    )


def render_json(report: Report, indent: int = 2) -> str:
    """Serialise the report. Trailing newline included, for clean diffs."""
    document = build_document(report)
    return json.dumps(document, indent=indent, ensure_ascii=False, sort_keys=False) + "\n"
