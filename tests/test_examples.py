"""The examples must stay true: the vulnerable manifest must produce the path the
README describes, the hardened one must not, and every example script must run.

An example that no longer works is worse than no example — it teaches the wrong
thing and signals an unmaintained project.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from bastion.core import engine
from bastion.rules.context import AnalysisOptions

REPO = Path(__file__).resolve().parent.parent
EXAMPLES = REPO / "examples"


def _scan(manifest: Path):
    return engine.scan(
        engine.ScanOptions(
            target=manifest,
            analysis=AnalysisOptions(include_system=False),
            timestamp="2026-01-01T00:00:00Z",
        )
    ).report


def _reaches_secrets(report, subject: str) -> bool:
    return any(
        p.source.name == subject and "secret" in (p.terminal.name or "").lower()
        for p in report.paths
    )


def test_vulnerable_manifest_has_the_documented_two_hop_path():
    report = _scan(EXAMPLES / "manifests" / "vulnerable.yaml")
    assert _reaches_secrets(report, "ci-runner"), (
        "the README claims ci-runner reaches cluster secrets in 2 hops"
    )
    two_hop = [
        p
        for p in report.paths
        if p.source.name == "ci-runner" and "secret" in (p.terminal.name or "").lower()
    ]
    assert any(p.length == 2 for p in two_hop)


def test_hardened_manifest_has_no_path_to_secrets():
    report = _scan(EXAMPLES / "manifests" / "hardened.yaml")
    assert not _reaches_secrets(report, "ci-runner")
    assert not _reaches_secrets(report, "deployer")


@pytest.mark.parametrize("script", ["python_api.py", "find_paths.py", "diff_gate.py"])
def test_example_scripts_run(script):
    """Each example script executes without error (diff_gate exits 1 by design)."""
    proc = subprocess.run(  # noqa: S603 - fixed argv, repo-local script
        [sys.executable, str(EXAMPLES / script)],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=120,
    )
    expected = {"diff_gate.py": 1}.get(script, 0)
    assert proc.returncode == expected, f"{script} failed: {proc.stderr[-500:]}"
    assert proc.stdout.strip(), f"{script} produced no output"
