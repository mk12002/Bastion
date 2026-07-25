"""E10-E14, and the namespaced-binding scope rule they depend on.

The scope rule is the correctness property here: a RoleBinding naming a
wildcard ClusterRole is extremely common, and a tool that reads the rule without
checking the binding's scope will confidently report that the subject can proxy
to nodes and approve certificates. It cannot. Reporting that would be a
fabricated escalation path, which is worse than reporting nothing.
"""

from __future__ import annotations

import pytest

from bastion.core.models import Confidence, EdgeType, NodeType, Priority, Severity
from bastion.parsers.rbac import CLUSTER_SCOPED_RESOURCES, Grant, PolicyRule, SubjectRef
from bastion.rules import catalog

from .conftest import findings_for, graph_edges, report, rule_ids

CLUSTER_RULES = ["E10", "E11", "E12", "E13", "E14"]


@pytest.fixture(scope="module")
def cluster_report():
    return report("rules/e10-e14")


# --------------------------------------------------------------------------
# The scope rule
# --------------------------------------------------------------------------


def _grant(namespace: str | None) -> Grant:
    from bastion.core.models import Evidence

    return Grant(
        subject=SubjectRef("ServiceAccount", "sa", "ns"),
        namespace=namespace,
        rule=PolicyRule(api_groups=("*",), resources=("*",), verbs=("*",)),
        role_kind="ClusterRole",
        role_name="everything",
        binding_kind="RoleBinding" if namespace else "ClusterRoleBinding",
        binding_name="b",
        evidence=Evidence("f.yaml", 1, "x"),
    )


@pytest.mark.parametrize("resource", sorted(CLUSTER_SCOPED_RESOURCES))
def test_namespaced_grant_never_reaches_a_cluster_scoped_resource(resource):
    assert _grant("ns").matches("get", resource, "*") is False
    assert _grant(None).matches("get", resource, "*") is True


@pytest.mark.parametrize("resource", ["pods", "secrets", "deployments", "serviceaccounts"])
def test_namespaced_grant_still_reaches_namespaced_resources(resource):
    assert _grant("ns").matches("get", resource, "*") is True


def test_serviceaccount_impersonation_stays_namespaced():
    """Users and groups are cluster-scoped; ServiceAccounts are not."""
    assert "serviceaccounts" not in CLUSTER_SCOPED_RESOURCES
    assert "users" in CLUSTER_SCOPED_RESOURCES
    assert "groups" in CLUSTER_SCOPED_RESOURCES


def test_namespaced_wildcard_role_reports_only_namespaced_escalations():
    rep = report("scope")
    fired = rule_ids(rep)
    assert "E1" in fired, "a namespaced wildcard really does grant pod creation there"
    for rule_id in CLUSTER_RULES:
        assert rule_id not in fired, (
            f"{rule_id} fired from a RoleBinding; a namespaced binding cannot reach a "
            "cluster-scoped resource"
        )


def test_namespaced_wildcard_role_does_not_reach_cluster_admin():
    rep = report("scope")
    admin = [p for p in rep.paths if p.terminal.node_type is NodeType.CLUSTER_ADMIN]
    assert admin == [], "namespace-scoped power is not cluster-admin"


# --------------------------------------------------------------------------
# E10 - nodes/proxy
# --------------------------------------------------------------------------


def test_e10_reaches_the_node(cluster_report):
    e10 = findings_for(cluster_report, "E10")
    assert [f.resource_name for f in e10] == ["metrics-legacy"]
    assert e10[0].severity is Severity.CRITICAL
    assert e10[0].priority is Priority.P0

    edges = [e for e in graph_edges("rules/e10-e14") if e.rule_id == "E10"]
    assert edges and edges[0].target.node_type is NodeType.NODE
    assert edges[0].edge_type is EdgeType.CAN_EXEC
    assert "kubelet" in edges[0].justification


# --------------------------------------------------------------------------
# E11 - CSR approval
# --------------------------------------------------------------------------


def test_e11_is_high_confidence_when_create_and_approve_are_both_held(cluster_report):
    e11 = findings_for(cluster_report, "E11")
    assert e11
    assert all(f.resource_name == "cert-issuer" for f in e11)
    assert any(f.confidence is Confidence.HIGH for f in e11)
    assert any("holds both halves" in d for f in e11 for d in f.details)


def test_e11_reaches_cluster_admin_and_explains_the_mechanism(cluster_report):
    edges = [e for e in graph_edges("rules/e10-e14") if e.rule_id == "E11"]
    assert edges
    assert edges[0].target.node_type is NodeType.CLUSTER_ADMIN
    assert "system:masters" in edges[0].justification
    assert "signed by the cluster CA" in edges[0].justification


def test_e11_lowers_confidence_without_the_create_half(tmp_path):
    (tmp_path / "approve-only.yaml").write_text(
        """
apiVersion: v1
kind: ServiceAccount
metadata: {name: approver, namespace: ns}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: approver-role}
rules:
  - apiGroups: ["certificates.k8s.io"]
    resources: ["certificatesigningrequests/approval"]
    verbs: ["update"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: approver-binding}
subjects: [{kind: ServiceAccount, name: approver, namespace: ns}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: approver-role}
""",
        encoding="utf-8",
    )
    from .test_edgecases import scan_path

    rep = scan_path(tmp_path)
    e11 = [f for f in rep.findings if f.rule_id == "E11"]
    assert e11
    assert e11[0].confidence is Confidence.MEDIUM
    assert any("did not find a matching create grant" in d for d in e11[0].details)


# --------------------------------------------------------------------------
# E12 - admission webhooks
# --------------------------------------------------------------------------


def test_e12_unnarrowed_webhook_control_is_p0(cluster_report):
    e12 = findings_for(cluster_report, "E12")
    assert [f.resource_name for f in e12] == ["mesh-injector"]
    assert e12[0].confidence is Confidence.HIGH
    assert e12[0].priority is Priority.P0
    assert e12[0].cluster_scoped is True


def test_e12_explains_the_mutation_mechanism_and_its_precondition(cluster_report):
    edges = [e for e in graph_edges("rules/e10-e14") if e.rule_id == "E12"]
    assert edges
    assert "consulted on every matching write" in edges[0].justification
    assert "requires the subject to run a service" in edges[0].justification


def test_e12_drops_confidence_when_narrowed_by_resource_names(tmp_path):
    (tmp_path / "narrow-webhook.yaml").write_text(
        """
apiVersion: v1
kind: ServiceAccount
metadata: {name: certmgr, namespace: ns}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: own-webhook-only}
rules:
  - apiGroups: ["admissionregistration.k8s.io"]
    resources: ["mutatingwebhookconfigurations"]
    resourceNames: ["certmgr-webhook"]
    verbs: ["update", "patch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: certmgr-binding}
subjects: [{kind: ServiceAccount, name: certmgr, namespace: ns}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: own-webhook-only}
""",
        encoding="utf-8",
    )
    from .test_edgecases import scan_path

    rep = scan_path(tmp_path)
    e12 = [f for f in rep.findings if f.rule_id == "E12"]
    assert e12
    assert e12[0].confidence is Confidence.MEDIUM
    assert any("narrowed by resourceNames" in d for d in e12[0].details)


# --------------------------------------------------------------------------
# E13 - provider identity-mapping ConfigMap
# --------------------------------------------------------------------------


def test_e13_fires_for_kube_system_configmap_writes(cluster_report):
    e13 = findings_for(cluster_report, "E13")
    assert [f.resource_name for f in e13] == ["cluster-bootstrap"]
    assert e13[0].confidence is Confidence.MEDIUM, "provider-dependent, so never HIGH"
    assert any("aws-auth" in d for d in e13[0].details) or "aws-auth" in e13[0].description


def test_e13_states_its_precondition_honestly(cluster_report):
    edges = [e for e in graph_edges("rules/e10-e14") if e.rule_id == "E13"]
    assert edges
    assert "only applies if the cluster runs on a provider" in edges[0].justification


def test_e13_does_not_fire_for_configmap_writes_elsewhere(tmp_path):
    (tmp_path / "app-configmaps.yaml").write_text(
        """
apiVersion: v1
kind: Namespace
metadata: {name: app}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: reloader, namespace: app}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: cm-writer, namespace: app}
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["update", "patch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: reloader-binding, namespace: app}
subjects: [{kind: ServiceAccount, name: reloader, namespace: app}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: cm-writer}
""",
        encoding="utf-8",
    )
    from .test_edgecases import scan_path

    assert not [f for f in scan_path(tmp_path).findings if f.rule_id == "E13"]


def test_e13_does_not_fire_when_narrowed_away_from_auth_configmaps(tmp_path):
    (tmp_path / "narrow.yaml").write_text(
        """
apiVersion: v1
kind: Namespace
metadata: {name: kube-system}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: tuner, namespace: kube-system}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: coredns-tuner}
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    resourceNames: ["coredns"]
    verbs: ["update"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: tuner-binding}
subjects: [{kind: ServiceAccount, name: tuner, namespace: kube-system}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: coredns-tuner}
""",
        encoding="utf-8",
    )
    from .test_edgecases import scan_path

    rep = scan_path(tmp_path, include_system=True)
    assert not [f for f in rep.findings if f.rule_id == "E13"]


# --------------------------------------------------------------------------
# E14 - PersistentVolume creation
# --------------------------------------------------------------------------


def test_e14_is_low_confidence_without_pod_creation(cluster_report):
    e14 = findings_for(cluster_report, "E14")
    assert [f.resource_name for f in e14] == ["storage-operator"]
    assert e14[0].confidence is Confidence.LOW
    assert any("did not find a pod-creation grant" in d for d in e14[0].details)


def test_e14_low_confidence_is_never_p0(cluster_report):
    e14 = findings_for(cluster_report, "E14")
    assert e14[0].priority is not Priority.P0


def test_e14_rises_to_medium_when_the_subject_can_also_schedule_pods(tmp_path):
    (tmp_path / "pv-and-pods.yaml").write_text(
        """
apiVersion: v1
kind: Namespace
metadata: {name: ops}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: installer, namespace: ops}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: pv-and-pods}
rules:
  - apiGroups: [""]
    resources: ["persistentvolumes"]
    verbs: ["create"]
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["create"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: installer-binding}
subjects: [{kind: ServiceAccount, name: installer, namespace: ops}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: pv-and-pods}
""",
        encoding="utf-8",
    )
    from .test_edgecases import scan_path

    rep = scan_path(tmp_path)
    e14 = [f for f in rep.findings if f.rule_id == "E14"]
    assert e14
    assert e14[0].confidence is Confidence.MEDIUM
    assert any("can also create pods" in d for d in e14[0].details)


# --------------------------------------------------------------------------
# Catalog and remediation completeness
# --------------------------------------------------------------------------


@pytest.mark.parametrize("rule_id", CLUSTER_RULES)
def test_new_rules_are_in_the_catalog_with_a_false_positive_note(rule_id):
    spec = catalog.rule(rule_id)
    assert spec.false_positive_note.strip()
    assert spec.remediation.strip()
    assert spec.family == "escalation"


@pytest.mark.parametrize("rule_id", CLUSTER_RULES)
def test_new_rules_have_a_documented_base_priority(rule_id):
    from bastion.core.risk import BASE_PRIORITY

    assert rule_id in BASE_PRIORITY


def test_every_escalation_finding_names_the_exact_edit_that_removes_it(cluster_report):
    """A finding that does not tell you what to delete makes the reader do the
    RBAC archaeology Bastion just did."""
    escalation = [f for f in cluster_report.findings if f.rule_id.startswith("E")]
    assert escalation
    for finding in escalation:
        hints = [d for d in finding.details if d.startswith("To remove this edge:")]
        assert hints, f"{finding.rule_id} on {finding.resource_name} has no fix hint"
        assert "delete the rule" in hints[0]
        assert "or remove" in hints[0]


def test_fix_hints_name_a_real_role_and_binding(cluster_report):
    finding = findings_for(cluster_report, "E10")[0]
    hint = next(d for d in finding.details if d.startswith("To remove this edge:"))
    assert "ClusterRole kubelet-scraper" in hint
    assert "ClusterRoleBinding metrics-legacy-scrapes-kubelets" in hint


def test_hardened_fixture_is_still_silent_after_the_new_rules(hardened_report):
    assert hardened_report.findings == []
    assert hardened_report.posture_score == 100


# --------------------------------------------------------------------------
# Redundancy: escalation findings on a subject that is already cluster-admin
#
# Found by scanning the real argo-cd chart. Its application controller is bound
# to a `*`/`*`/`*` ClusterRole, so every escalation rule fires on it and buries
# the one finding worth acting on: the binding itself.
# --------------------------------------------------------------------------


ADMIN_BOUND = """
apiVersion: v1
kind: Namespace
metadata: {name: platform-ops}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: gitops-controller, namespace: platform-ops}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: gitops-everything}
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: gitops-is-admin}
subjects: [{kind: ServiceAccount, name: gitops-controller, namespace: platform-ops}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: gitops-everything}
"""


@pytest.fixture(scope="module")
def admin_bound_report(tmp_path_factory):
    from .test_edgecases import scan_path

    directory = tmp_path_factory.mktemp("admin-bound")
    (directory / "rbac.yaml").write_text(ADMIN_BOUND, encoding="utf-8")
    return scan_path(directory)


def test_the_binding_itself_stays_p0(admin_bound_report):
    """H2 is the finding to act on, so it must not be demoted."""
    h2 = [f for f in admin_bound_report.findings if f.rule_id == "H2"]
    assert h2, "a cluster-admin binding must be reported"
    assert h2[0].priority is Priority.P0


def test_escalation_findings_on_an_admin_subject_are_demoted(admin_bound_report):
    escalations = [f for f in admin_bound_report.findings if f.rule_id.startswith("E")]
    assert len(escalations) >= 8, "a wildcard ClusterRole trips most escalation rules"
    assert all(f.priority is Priority.P3 for f in escalations), (
        "a subject that already holds cluster-admin has nothing to escalate to; "
        f"still at P0/P1: {[f.rule_id for f in escalations if f.priority.rank < 3]}"
    )


def test_cluster_scoped_p0_shortcut_does_not_bypass_the_demotion(admin_bound_report):
    """Regression: E5/E6/E7/E11/E12 took the cluster-scoped P0 exit before the
    redundancy check ran, so nine of them survived on the real argo-cd chart."""
    shortcut_rules = {"E5", "E6", "E7", "E11", "E12"}
    fired = [f for f in admin_bound_report.findings if f.rule_id in shortcut_rules]
    assert fired, "the wildcard role must trip the cluster-scoped rules"
    assert all(f.priority is Priority.P3 for f in fired)


def test_demoted_findings_explain_why(admin_bound_report):
    """Demoted, never silently suppressed."""
    escalations = [f for f in admin_bound_report.findings if f.rule_id.startswith("E")]
    for finding in escalations:
        assert finding.path_context.already_admin is True
        assert any("already bound to a role granting cluster-admin" in d for d in finding.details)


def test_demotion_does_not_apply_to_ordinary_subjects():
    """The demotion must not leak into subjects that are not admin."""
    rep = report("chain")
    escalations = [f for f in rep.findings if f.rule_id.startswith("E")]
    assert escalations
    assert not any(f.path_context.already_admin for f in escalations)
    assert any(f.priority.rank <= 1 for f in escalations), "real escalations still rank high"
