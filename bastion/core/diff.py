"""Comparing two manifest snapshots: what did this change *introduce*?

This is the highest-value signal Bastion produces in CI, and the one no
live-cluster tool can give you: a live scanner tells you what your cluster looks
like now, but by then the change is already deployed. Comparing the base branch
to the pull request answers the question a reviewer actually has -

    "does this change create a new route to cluster-admin?"

Identity is by fingerprint, not by file and line. Adding a comment above a Role
shifts every line beneath it, and a diff that reported those as new findings
would be noise a team learns to ignore within a week.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from bastion.core.models import Finding, Path, Priority, Report


@dataclass
class DiffReport:
    """What changed between a baseline scan and a candidate scan."""

    baseline_target: str
    candidate_target: str
    timestamp: str
    version: str

    introduced_paths: list[Path] = field(default_factory=list)
    resolved_paths: list[Path] = field(default_factory=list)
    unchanged_path_count: int = 0

    introduced_findings: list[Finding] = field(default_factory=list)
    resolved_findings: list[Finding] = field(default_factory=list)
    unchanged_finding_count: int = 0

    baseline_score: int = 100
    candidate_score: int = 100

    @property
    def score_delta(self) -> int:
        """Positive means the change improved posture."""
        return self.candidate_score - self.baseline_score

    @property
    def introduced_critical_paths(self) -> list[Path]:
        return [p for p in self.introduced_paths if _is_critical(p)]

    def worst_introduced(self) -> Priority | None:
        if not self.introduced_findings:
            return None
        return min((f.priority for f in self.introduced_findings), key=lambda p: p.rank)

    def is_regression(self, threshold: Priority | None = None) -> bool:
        """Did this change make things worse at or above ``threshold``?

        With no threshold, any newly introduced critical path or finding counts.
        """
        if threshold is None:
            return bool(self.introduced_findings or self.introduced_critical_paths)
        return any(f.priority.rank <= threshold.rank for f in self.introduced_findings)

    def headline(self) -> str:
        """One sentence for a pull-request comment."""
        new_critical = self.introduced_critical_paths
        if new_critical:
            shortest = min(new_critical, key=lambda p: p.sort_key)
            return (
                f"This change introduces {len(new_critical)} new escalation path(s). "
                f"The shortest: {shortest.source.label()} can reach "
                f"{shortest.terminal.label()} in {shortest.length} step(s)."
            )
        worst = self.worst_introduced()
        if worst is not None:
            return (
                f"This change introduces {len(self.introduced_findings)} new finding(s), "
                f"the most serious at {worst.value}, but no new escalation path to a "
                "critical terminal."
            )
        if self.resolved_paths or self.resolved_findings:
            return (
                f"This change removes {len(self.resolved_paths)} escalation path(s) and "
                f"{len(self.resolved_findings)} finding(s), and introduces none."
            )
        return "No change to escalation paths or findings."

    def to_dict(self) -> dict[str, Any]:
        worst = self.worst_introduced()
        return {
            "schema": "bastion-diff/1",
            "tool": {"name": "bastion", "version": self.version},
            "comparison": {
                "baseline": self.baseline_target,
                "candidate": self.candidate_target,
                "timestamp": self.timestamp,
            },
            "summary": {
                "headline": self.headline(),
                "postureScoreBaseline": self.baseline_score,
                "postureScoreCandidate": self.candidate_score,
                "postureScoreDelta": self.score_delta,
                "introducedPathCount": len(self.introduced_paths),
                "introducedCriticalPathCount": len(self.introduced_critical_paths),
                "resolvedPathCount": len(self.resolved_paths),
                "unchangedPathCount": self.unchanged_path_count,
                "introducedFindingCount": len(self.introduced_findings),
                "resolvedFindingCount": len(self.resolved_findings),
                "unchangedFindingCount": self.unchanged_finding_count,
                "worstIntroducedPriority": worst.value if worst is not None else None,
            },
            "introducedPaths": [p.to_dict() for p in self.introduced_paths],
            "resolvedPaths": [p.to_dict() for p in self.resolved_paths],
            "introducedFindings": [f.to_dict() for f in self.introduced_findings],
            "resolvedFindings": [f.to_dict() for f in self.resolved_findings],
        }


def _is_critical(path: Path) -> bool:
    from bastion.core.graph import is_critical_terminal

    return is_critical_terminal(path.terminal)


def compare(baseline: Report, candidate: Report, timestamp: str | None = None) -> DiffReport:
    """Compare two reports. Deterministic, and order-independent by construction."""
    baseline.sort()
    candidate.sort()

    baseline_paths = {p.id: p for p in baseline.paths}
    candidate_paths = {p.id: p for p in candidate.paths}
    baseline_findings = _by_fingerprint(baseline.findings)
    candidate_findings = _by_fingerprint(candidate.findings)

    introduced_paths = [candidate_paths[k] for k in sorted(candidate_paths.keys() - baseline_paths)]
    resolved_paths = [baseline_paths[k] for k in sorted(baseline_paths.keys() - candidate_paths)]
    introduced_findings = [
        candidate_findings[k] for k in sorted(candidate_findings.keys() - baseline_findings)
    ]
    resolved_findings = [
        baseline_findings[k] for k in sorted(baseline_findings.keys() - candidate_findings)
    ]

    introduced_paths.sort(key=lambda p: p.sort_key)
    resolved_paths.sort(key=lambda p: p.sort_key)
    introduced_findings.sort(key=lambda f: f.sort_key)
    resolved_findings.sort(key=lambda f: f.sort_key)

    return DiffReport(
        baseline_target=baseline.target,
        candidate_target=candidate.target,
        timestamp=timestamp or candidate.timestamp,
        version=candidate.version,
        introduced_paths=introduced_paths,
        resolved_paths=resolved_paths,
        unchanged_path_count=len(candidate_paths.keys() & baseline_paths.keys()),
        introduced_findings=introduced_findings,
        resolved_findings=resolved_findings,
        unchanged_finding_count=len(candidate_findings.keys() & baseline_findings.keys()),
        baseline_score=baseline.posture_score,
        candidate_score=candidate.posture_score,
    )


def _by_fingerprint(findings: list[Finding]) -> dict[str, Finding]:
    """Keep the first finding per fingerprint, in already-sorted order.

    Two findings sharing a fingerprint are the same problem reported at two
    locations; for diff purposes they are one thing.
    """
    result: dict[str, Finding] = {}
    for finding in findings:
        result.setdefault(finding.fingerprint, finding)
    return result
