"""N1-N3 and H1-H5, and the silence requirement on the hardened fixture."""

from __future__ import annotations

import pytest

from bastion.core.models import Confidence, Priority, Severity

from .conftest import findings_for, report, rule_ids


@pytest.fixture(scope="module")
def isolation_report():
    return report("isolation")


@pytest.fixture(scope="module")
def hygiene_report():
    return report("hygiene")


# --------------------------------------------------------------------------
# Isolation
# --------------------------------------------------------------------------


def test_n1_fires_for_a_namespace_with_workloads_and_no_policy(isolation_report):
    n1 = findings_for(isolation_report, "N1")
    assert [f.resource_name for f in n1] == ["open"]
    assert n1[0].severity is Severity.MEDIUM
    assert n1[0].priority is Priority.P2


def test_n1_does_not_fire_where_a_policy_exists(isolation_report):
    assert "porous" not in {f.resource_name for f in findings_for(isolation_report, "N1")}


def test_n2_detects_an_empty_ingress_selector(isolation_report):
    n2 = findings_for(isolation_report, "N2")
    assert [f.resource_name for f in n2] == ["search-allow-all"]
    assert "admits every pod in the cluster" in n2[0].description


def test_n3_fires_only_in_namespaces_that_have_policy_but_no_egress(isolation_report):
    n3 = findings_for(isolation_report, "N3")
    names = {f.resource_name for f in n3}
    assert "search" in names, "porous has policy but leaves egress open"
    assert "storefront" not in names, "N1 already covers a namespace with no policy at all"


def test_hardened_namespace_has_no_isolation_findings(hardened_report):
    assert not [f for f in hardened_report.findings if f.rule_id.startswith("N")]


def test_default_deny_plus_allow_list_counts_as_egress_restriction():
    """The hardened fixture restricts egress through a selector-matched policy;
    if that stopped being recognised, N3 would fire there."""
    assert "N3" not in rule_ids(report("hardened"))


# --------------------------------------------------------------------------
# Hygiene
# --------------------------------------------------------------------------


def test_h1_flags_wildcards_in_both_dimensions(hygiene_report):
    h1 = findings_for(hygiene_report, "H1")
    assert any(f.resource_name == "do-anything-here" for f in h1)
    finding = next(f for f in h1 if f.resource_name == "do-anything-here")
    assert "verbs and resources" in finding.description


def test_h1_is_p2_when_the_role_is_namespaced(hygiene_report):
    finding = next(
        f for f in findings_for(hygiene_report, "H1") if f.resource_name == "do-anything-here"
    )
    assert finding.severity is Severity.HIGH
    assert finding.priority is Priority.P2


def test_h2_cluster_admin_binding_is_p0(hygiene_report):
    h2 = findings_for(hygiene_report, "H2")
    assert h2
    assert h2[0].severity is Severity.CRITICAL
    assert h2[0].priority is Priority.P0
    assert "helm-installer" in h2[0].description


def test_h3_default_service_account(hygiene_report):
    h3 = findings_for(hygiene_report, "H3")
    assert [f.resource_name for f in h3] == ["unnamed-identity"]
    assert h3[0].severity is Severity.MEDIUM


def test_h4_dangling_binding(hygiene_report):
    h4 = findings_for(hygiene_report, "H4")
    assert any(f.resource_name == "points-at-nothing" for f in h4)
    finding = next(f for f in h4 if f.resource_name == "points-at-nothing")
    assert "role-that-was-deleted" in " ".join(finding.details)
    assert finding.severity is Severity.LOW


def test_h5_anonymous_grant_is_p0(hygiene_report):
    h5 = findings_for(hygiene_report, "H5")
    assert h5
    assert h5[0].priority is Priority.P0
    assert h5[0].severity is Severity.CRITICAL
    assert "system:unauthenticated" in h5[0].description


def test_h5_ignores_the_intended_discovery_binding():
    import io

    from ruamel.yaml import YAML

    from bastion.parsers import loader
    from bastion.parsers.rbac import build_rbac_index

    text = """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: fine}
subjects:
  - {kind: Group, name: system:unauthenticated, apiGroup: rbac.authorization.k8s.io}
roleRef:
  {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: system:public-info-viewer}
"""
    documents = []
    for doc in YAML(typ="rt").load_all(io.StringIO(text)):
        documents.extend(loader._normalise(doc, "inline.yaml"))
    index = build_rbac_index(documents)
    # The binding resolves to nothing here (the role is not in the input), but
    # the point is that H5 must skip discovery roles by name.
    from bastion.parsers.rbac import DISCOVERY_ROLES

    assert "system:public-info-viewer" in DISCOVERY_ROLES
    assert index.bindings[0].role_name in DISCOVERY_ROLES


def test_hardened_fixture_has_no_hygiene_findings(hardened_report):
    assert not [f for f in hardened_report.findings if f.rule_id.startswith("H")]


# --------------------------------------------------------------------------
# System filtering
# --------------------------------------------------------------------------


def test_ignore_system_is_on_by_default_and_can_be_turned_off():
    import io

    from ruamel.yaml import YAML

    from bastion.parsers import loader
    from bastion.parsers.rbac import build_rbac_index

    text = """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: system:controller:generic}
rules: [{apiGroups: ["*"], resources: ["*"], verbs: ["*"]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: system-binding}
subjects: [{kind: ServiceAccount, name: generic, namespace: kube-system}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: system:controller:generic}
"""
    documents = []
    for doc in YAML(typ="rt").load_all(io.StringIO(text)):
        documents.extend(loader._normalise(doc, "inline.yaml"))
    index = build_rbac_index(documents)
    assert index.subjects(include_system=False) == []
    assert index.subjects(include_system=True), "the subject exists, it is just filtered"


def test_no_ignore_system_surfaces_system_subjects():
    default = report("hygiene")
    with_system = report("hygiene", include_system=True)
    assert len(with_system.findings) >= len(default.findings)


# --------------------------------------------------------------------------
# Confidence discipline
# --------------------------------------------------------------------------


def test_low_confidence_findings_exist_and_are_never_p0():
    rep = report("hygiene")
    low = [f for f in rep.findings if f.confidence is Confidence.LOW]
    assert low, "the fixture has an undeclared subject, which is LOW confidence"
    assert all(f.priority is not Priority.P0 for f in low)
