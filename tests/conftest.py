"""Shared test helpers.

Scans are cached per (fixture, options) because most tests only read the result,
and re-parsing the same tree twenty times makes the suite slow for no benefit.
The cache is keyed on everything that can change the output, so a test that
varies an option still gets its own scan.
"""

from __future__ import annotations

from functools import cache
from pathlib import Path

import pytest

from bastion.core import engine
from bastion.core.models import Edge, Finding, Report
from bastion.rules.context import AnalysisOptions

FIXTURES = Path(__file__).parent / "fixtures"

#: Frozen so emitter output is byte-comparable across scans in a single test.
FIXED_TIMESTAMP = "2026-01-01T00:00:00Z"


def fixture(name: str) -> Path:
    path = FIXTURES / name
    assert path.exists(), f"missing fixture: {name}"
    return path


@cache
def _cached_scan(
    name: str,
    include_system: bool,
    namespaces: tuple[str, ...],
    max_depth: int,
    alternates: int,
    fan_out_cap: int,
) -> engine.ScanResult:
    return engine.scan(
        engine.ScanOptions(
            target=fixture(name),
            analysis=AnalysisOptions(
                include_system=include_system,
                namespaces=namespaces,
                max_depth=max_depth,
                alternates=alternates,
                fan_out_cap=fan_out_cap,
            ),
            timestamp=FIXED_TIMESTAMP,
        )
    )


def scan(name: str, **options) -> engine.ScanResult:
    """Scan a fixture directory with a frozen timestamp."""
    result = _cached_scan(
        name,
        options.pop("include_system", False),
        tuple(options.pop("namespaces", ())),
        options.pop("max_depth", 6),
        options.pop("alternates", 2),
        options.pop("fan_out_cap", 25),
    )
    assert not options, f"unexpected options: {sorted(options)}"
    return result


def report(name: str, **options) -> Report:
    return scan(name, **options).report


def graph_edges(name: str, **options) -> list[Edge]:
    """Every edge in the graph, including the ones path finding does not walk."""
    return scan(name, **options).graph.edges()


def rule_ids(rep: Report) -> set[str]:
    return {f.rule_id for f in rep.findings}


def findings_for(rep: Report, rule_id: str) -> list[Finding]:
    return [f for f in rep.findings if f.rule_id == rule_id]


@pytest.fixture(scope="session")
def escalation_report() -> Report:
    return report("escalation")


@pytest.fixture(scope="session")
def chain_report() -> Report:
    return report("chain")


@pytest.fixture(scope="session")
def hardened_report() -> Report:
    return report("hardened")
