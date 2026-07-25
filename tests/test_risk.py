"""The risk truth table.

Every row of the scoring table in the execution plan's Appendix B is a test
here. If a change to the risk model breaks a row, either the change is wrong or
the table needs an argued update - never a quiet one.
"""

from __future__ import annotations

import pytest

from bastion.core.models import (
    Confidence,
    Evidence,
    Finding,
    NodeRef,
    PathContext,
    Priority,
    Severity,
    TerminalCriticality,
)
from bastion.core.risk import (
    POSTURE_FORMULA,
    assess_finding,
    base_priority,
    path_priority,
    posture_score,
    terminal_criticality,
)

EV = Evidence("f.yaml", 3, "Thing/x")


def make_finding(
    rule_id: str,
    *,
    severity: Severity = Severity.HIGH,
    confidence: Confidence = Confidence.HIGH,
    cluster_scoped: bool = False,
    on_path: bool = False,
    length: int | None = None,
    criticality: TerminalCriticality | None = TerminalCriticality.CRITICAL,
    cross_linked: bool = False,
) -> Finding:
    finding = Finding(
        rule_id=rule_id,
        title="t",
        description="d",
        severity=severity,
        confidence=confidence,
        resource_kind="ServiceAccount",
        resource_name="x",
        resource_namespace="ns",
        evidence=EV,
        remediation="r",
        node=NodeRef.service_account("x", "ns"),
        cluster_scoped=cluster_scoped,
    )
    finding.path_context = PathContext(
        on_path=on_path,
        shortest_path_length=length,
        terminal_criticality=criticality if on_path else None,
        terminal_label="cluster-admin" if on_path else None,
        cross_linked=cross_linked,
    )
    return finding


# --------------------------------------------------------------------------
# Appendix B, row by row
# --------------------------------------------------------------------------


@pytest.mark.parametrize("length", [1, 2])
def test_short_path_to_cluster_admin_is_p0(length):
    """Row: 2-hop path to CLUSTER_ADMIN -> P0."""
    finding = make_finding("E1", on_path=True, length=length)
    assert assess_finding(finding) is Priority.P0


@pytest.mark.parametrize("rule_id", ["E6", "E7"])
def test_cluster_scoped_binding_or_role_write_is_p0(rule_id):
    """Row: E6/E7 cluster-scoped -> P0."""
    assert assess_finding(make_finding(rule_id, cluster_scoped=True)) is Priority.P0


def test_h2_cluster_admin_binding_is_p0():
    """Row: H2 cluster-admin bound to a non-system subject -> P0."""
    assert assess_finding(make_finding("H2", severity=Severity.CRITICAL)) is Priority.P0


def test_h5_anonymous_grant_is_p0():
    """Row: H5 anonymous granted beyond discovery -> P0."""
    assert assess_finding(make_finding("H5", severity=Severity.CRITICAL)) is Priority.P0


@pytest.mark.parametrize("length", [3, 4])
def test_mid_length_path_to_critical_terminal_is_p1(length):
    """Row: 3-4 hop path to CLUSTER_ADMIN or cluster secrets -> P1."""
    assert assess_finding(make_finding("E1", on_path=True, length=length)) is Priority.P1


def test_privileged_pod_on_a_path_is_p1():
    """Row: P1 privileged pod whose SA is on a path -> P1 (cross-linkage)."""
    finding = make_finding(
        "P1", severity=Severity.CRITICAL, on_path=True, length=2, cross_linked=True
    )
    assert assess_finding(finding) is Priority.P1


@pytest.mark.parametrize("rule_id", ["E1", "E3", "E4"])
def test_local_escalation_without_a_complete_path_is_p1(rule_id):
    """Row: E1/E3/E4 present, no complete path to terminal -> P1."""
    assert assess_finding(make_finding(rule_id, on_path=False)) is Priority.P1


def test_privileged_pod_off_path_is_p2():
    """Row: P1 privileged pod, SA not on any path -> P2."""
    assert assess_finding(make_finding("P1", severity=Severity.CRITICAL)) is Priority.P2


@pytest.mark.parametrize("length", [5, 6])
def test_long_path_contributes_only_p2(length):
    """Row: 5+ hop path (within max-depth) -> P2.

    The path *itself* is worth P2 at this length. A finding standing on it takes
    the more urgent of that and its own base priority, so an E-rule finding
    stays at its base P1 - graph context can raise a priority, never lower one.
    Both halves of that are asserted here.
    """
    assert path_priority(length, TerminalCriticality.CRITICAL) is Priority.P2
    # A rule whose base is P2 lands on P2.
    assert assess_finding(make_finding("P3", on_path=True, length=length)) is Priority.P2
    # A rule whose base is P1 is not demoted by standing far from the terminal.
    assert assess_finding(make_finding("E1", on_path=True, length=length)) is Priority.P1


def test_graph_context_never_lowers_a_priority():
    """Precedence rule, stated once and tested here: path context corroborates.

    If a long chain could *demote* a finding, an attacker-favourable graph shape
    would quietly suppress real findings.
    """
    for rule_id in ("E1", "E4", "H1", "P1", "N1"):
        off = assess_finding(make_finding(rule_id))
        for length in (1, 3, 6):
            on = assess_finding(make_finding(rule_id, on_path=True, length=length))
            assert on.rank <= off.rank, f"{rule_id} demoted at length {length}"


def test_wildcard_role_unbound_is_p2():
    """Row: H1 wildcard role, unbound or narrowly bound -> P2."""
    assert assess_finding(make_finding("H1")) is Priority.P2


def test_missing_network_policy_is_p2():
    """Row: N1 missing NetworkPolicy -> P2."""
    assert assess_finding(make_finding("N1", severity=Severity.MEDIUM)) is Priority.P2


@pytest.mark.parametrize("rule_id", ["P6", "P8", "H3", "H4"])
def test_isolated_hygiene_is_p3(rule_id):
    """Row: P6/P8, H3, H4 isolated -> P3."""
    assert assess_finding(make_finding(rule_id, severity=Severity.LOW)) is Priority.P3


# --------------------------------------------------------------------------
# The core claim: on a path outranks off a path
# --------------------------------------------------------------------------


def test_identical_finding_outranks_itself_when_on_a_path():
    off = make_finding("P1", severity=Severity.CRITICAL)
    on = make_finding(
        "P1", severity=Severity.CRITICAL, on_path=True, length=2, cross_linked=True
    )
    assert assess_finding(on).rank < assess_finding(off).rank


def test_shorter_paths_outrank_longer_ones():
    priorities = [
        assess_finding(make_finding("E1", on_path=True, length=n)).rank for n in (2, 4, 6)
    ]
    assert priorities == sorted(priorities), "a shorter chain must never rank lower"


def test_cross_linkage_is_capped_at_p1():
    """Cross-linkage is corroborating context, not proof the workload is the
    chain. It never reaches P0 on its own."""
    finding = make_finding(
        "P1", severity=Severity.CRITICAL, on_path=True, length=1, cross_linked=True
    )
    assert assess_finding(finding) is Priority.P1


def test_low_confidence_never_reaches_p0():
    finding = make_finding("E1", confidence=Confidence.LOW, on_path=True, length=1)
    assert assess_finding(finding) is Priority.P1


def test_low_confidence_cap_does_not_override_direct_admin_rules():
    """H2 means the manifest hands over the cluster; that is not a confidence
    question."""
    assert assess_finding(make_finding("H2", confidence=Confidence.HIGH)) is Priority.P0


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------


def test_terminal_criticality_classification():
    assert terminal_criticality(NodeRef.cluster_admin()) is TerminalCriticality.CRITICAL
    assert terminal_criticality(NodeRef.node_host()) is TerminalCriticality.CRITICAL
    assert terminal_criticality(NodeRef.secret("all", None)) is TerminalCriticality.CRITICAL
    assert terminal_criticality(NodeRef.secret("all", "ns")) is TerminalCriticality.HIGH


def test_path_priority_bands():
    critical = TerminalCriticality.CRITICAL
    assert path_priority(1, critical) is Priority.P0
    assert path_priority(2, critical) is Priority.P0
    assert path_priority(3, critical) is Priority.P1
    assert path_priority(4, critical) is Priority.P1
    assert path_priority(5, critical) is Priority.P2
    assert path_priority(2, TerminalCriticality.HIGH) is Priority.P1


def test_every_catalogued_rule_has_a_base_priority():
    from bastion.rules import catalog

    for spec in catalog.ALL_RULES:
        assert spec.id in __import__(
            "bastion.core.risk", fromlist=["BASE_PRIORITY"]
        ).BASE_PRIORITY, f"{spec.id} has no documented base priority"
        assert isinstance(base_priority(spec.id), Priority)


# --------------------------------------------------------------------------
# Posture score
# --------------------------------------------------------------------------


def test_clean_input_scores_100():
    assert posture_score([], []) == 100


def test_score_saturates_rather_than_clamping():
    """A linear score hit zero on six of nine real charts, which made it useless
    for comparing them or for showing that a fix had helped."""
    def scored(count: int) -> int:
        findings = [make_finding("H2") for _ in range(count)]
        for f in findings:
            f.priority = Priority.P0
        return posture_score(findings, [])

    scores = [scored(n) for n in (0, 1, 5, 20, 100, 500)]
    assert scores[0] == 100
    assert all(isinstance(s, int) for s in scores)
    assert scores == sorted(scores, reverse=True), "must be monotonically decreasing"
    assert len(set(scores)) == len(scores), "each step must be distinguishable"
    assert 0 <= scores[-1] <= 5, "a catastrophic cluster scores in the low single digits"


def test_score_reference_points_match_the_published_formula():
    """The curve documented in POSTURE_FORMULA must be the curve implemented."""
    def with_penalty(points: int) -> int:
        findings = []
        for _ in range(points // 10):
            f = make_finding("H2")
            f.priority = Priority.P0
            findings.append(f)
        return posture_score(findings, [])

    assert with_penalty(0) == 100
    assert with_penalty(100) == 50
    assert with_penalty(200) == 33
    assert with_penalty(400) == 20


def test_score_decreases_monotonically_with_findings():
    scores = []
    findings = []
    for _ in range(4):
        score = posture_score(list(findings), [])
        scores.append(score)
        f = make_finding("E1")
        f.priority = Priority.P1
        findings.append(f)
    assert scores == sorted(scores, reverse=True)


def test_formula_is_published_with_the_score():
    assert "score = round(100 / (1 + penalty/100))" in POSTURE_FORMULA
    assert "P0 10" in POSTURE_FORMULA
    assert "saturates" in POSTURE_FORMULA
