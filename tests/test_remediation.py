"""Remediation synthesis: the suggested least-privilege replacement.

These pin what Bastion may and may not claim. It narrows what it can *prove* is
over-broad (a wildcard, an escalation verb, a missing resourceNames) and labels
the result a suggestion; it never fabricates a complete Role, because manifests
do not reveal what a workload actually uses.
"""

from __future__ import annotations

from bastion.parsers.rbac import PolicyRule
from bastion.rules import remediation

from .conftest import findings_for, report


def _rule(**kw) -> PolicyRule:
    return PolicyRule(
        api_groups=tuple(kw.get("api_groups", ("",))),
        resources=tuple(kw.get("resources", ())),
        verbs=tuple(kw.get("verbs", ())),
        resource_names=tuple(kw.get("resource_names", ())),
    )


def test_wildcard_verb_is_flagged_for_narrowing():
    tips = remediation.suggest_narrowing(_rule(resources=["secrets"], verbs=["*"]))
    assert any("wildcard verb" in t for t in tips)


def test_escalation_verb_is_flagged():
    tips = remediation.suggest_narrowing(
        _rule(api_groups=["rbac.authorization.k8s.io"], resources=["clusterroles"], verbs=["escalate"])
    )
    assert any("escalate" in t and "privilege-escalation prevention" in t for t in tips)


def test_unnarrowed_secret_read_suggests_resource_names():
    tips = remediation.suggest_narrowing(_rule(resources=["secrets"], verbs=["get", "list"]))
    assert any("resourceNames" in t for t in tips)


def test_already_narrowed_secret_read_needs_no_further_narrowing():
    tips = remediation.suggest_narrowing(
        _rule(resources=["secrets"], verbs=["get"], resource_names=["db-creds"])
    )
    assert not any("resourceNames" in t for t in tips)


def test_render_suggested_rule_strips_escalation_verbs_and_marks_placeholders():
    snippet = remediation.render_suggested_rule(
        _rule(api_groups=["rbac.authorization.k8s.io"], resources=["clusterroles"], verbs=["*"])
    )
    assert snippet is not None
    assert "escalate" not in snippet and "bind" not in snippet  # dangerous verbs never suggested
    assert "get, list, watch" in snippet  # wildcard verb becomes concrete safe defaults


def test_render_suggested_rule_none_when_nothing_to_narrow():
    # A specific, already-narrowed rule has no structural over-breadth to render.
    assert remediation.render_suggested_rule(
        _rule(resources=["pods"], verbs=["get"], resource_names=["x"])
    ) is None
    # An empty rule yields nothing either.
    assert remediation.render_suggested_rule(_rule()) is None
    # But a create-clusterrolebindings rule (RBAC write) also renders nothing:
    # the remedy is removal, not a narrower rule.
    assert remediation.render_suggested_rule(
        _rule(api_groups=["rbac.authorization.k8s.io"], resources=["clusterrolebindings"], verbs=["create"])
    ) is None


def test_escalation_findings_carry_a_suggested_change_end_to_end():
    """Every escalation finding on the chain fixture should now carry a labelled
    suggestion in its details, not only a 'delete this' hint."""
    rep = report("chain")
    e6 = findings_for(rep, "E6")
    assert e6, "the chain fixture must produce an E6 finding"
    joined = "\n".join(e6[0].details)
    assert "Suggested least-privilege change" in joined
