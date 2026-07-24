"""RBAC parsing and matching semantics.

These are unit tests on the matcher itself, not just end-to-end assertions,
because a verb-matching bug invents escalation paths that do not exist and an
end-to-end test would report that as a feature.
"""

from __future__ import annotations

import io

import pytest
from ruamel.yaml import YAML

from bastion.parsers import loader, rbac
from bastion.parsers.rbac import PolicyRule, build_rbac_index

from .conftest import fixture, report


def parse(text: str) -> list[loader.LoadedDocument]:
    """Parse an inline manifest string, preserving line numbers."""
    documents: list[loader.LoadedDocument] = []
    for doc in YAML(typ="rt").load_all(io.StringIO(text)):
        documents.extend(loader._normalise(doc, "inline.yaml"))
    return documents


# --------------------------------------------------------------------------
# PolicyRule matching
# --------------------------------------------------------------------------


def rule(**kwargs) -> PolicyRule:
    return PolicyRule(
        api_groups=tuple(kwargs.get("groups", ("",))),
        resources=tuple(kwargs.get("resources", ())),
        verbs=tuple(kwargs.get("verbs", ())),
        resource_names=tuple(kwargs.get("names", ())),
    )


def test_exact_verb_and_resource_match():
    r = rule(verbs=["create"], resources=["pods"])
    assert r.matches("create", "pods") is True
    assert r.matches("delete", "pods") is False
    assert r.matches("create", "secrets") is False


def test_wildcard_verb_matches_everything():
    r = rule(verbs=["*"], resources=["pods"])
    assert r.matches("create", "pods") is True
    assert r.matches("anything-at-all", "pods") is True


def test_wildcard_resource_matches_everything_including_subresources():
    r = rule(verbs=["get"], resources=["*"])
    assert r.matches("get", "pods") is True
    assert r.matches("get", "pods/exec") is True


def test_pods_does_not_match_pods_exec():
    """Subresources are distinct resources. Getting this wrong invents paths."""
    r = rule(verbs=["create"], resources=["pods"])
    assert r.matches("create", "pods/exec") is False


def test_pods_exec_does_not_match_pods():
    r = rule(verbs=["create"], resources=["pods/exec"])
    assert r.matches("create", "pods") is False


def test_api_group_must_match():
    r = rule(verbs=["create"], resources=["deployments"], groups=["apps"])
    assert r.matches("create", "deployments", "apps") is True
    assert r.matches("create", "deployments", "") is False


def test_wildcard_api_group_matches():
    r = rule(verbs=["create"], resources=["deployments"], groups=["*"])
    assert r.matches("create", "deployments", "apps") is True


def test_rule_with_no_api_groups_grants_no_resource_access():
    r = rule(verbs=["get"], resources=["secrets"], groups=[])
    assert r.matches("get", "secrets") is False


def test_resource_names_are_recorded_as_narrowing():
    assert rule(verbs=["get"], resources=["secrets"], names=["a"]).is_narrowed is True
    assert rule(verbs=["get"], resources=["secrets"]).is_narrowed is False


def test_non_standard_subresource_glob_is_honoured():
    """`pods/*` is not standard Kubernetes, but generators emit it and honouring
    it is strictly safer than ignoring it."""
    r = rule(verbs=["create"], resources=["pods/*"])
    assert r.matches("create", "pods/exec") is True


def test_describe_is_stable_and_readable():
    text = rule(verbs=["get", "list"], resources=["secrets"], names=["db"]).describe()
    assert "verbs=[get,list]" in text
    assert "resourceNames=[db]" in text


# --------------------------------------------------------------------------
# Binding scope
# --------------------------------------------------------------------------

ROLEBINDING_TO_CLUSTERROLE = """
apiVersion: v1
kind: Namespace
metadata: {name: team-a}
---
apiVersion: v1
kind: Namespace
metadata: {name: team-b}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: reader, namespace: team-a}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: secret-reader}
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: reader-in-team-a, namespace: team-a}
subjects:
  - {kind: ServiceAccount, name: reader, namespace: team-a}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: secret-reader}
"""


def test_rolebinding_to_clusterrole_is_namespace_scoped():
    """The single most misunderstood rule in Kubernetes RBAC."""
    index = build_rbac_index(parse(ROLEBINDING_TO_CLUSTERROLE))
    grants = [g for g in index.grants if g.subject.name == "reader"]
    assert len(grants) == 1
    assert grants[0].namespace == "team-a", "must not be cluster-wide"
    assert grants[0].cluster_wide is False
    assert index.scope_namespaces(grants[0]) == ["team-a"]


CLUSTERROLEBINDING = ROLEBINDING_TO_CLUSTERROLE.replace(
    "kind: RoleBinding\nmetadata: {name: reader-in-team-a, namespace: team-a}",
    "kind: ClusterRoleBinding\nmetadata: {name: reader-everywhere}",
)


def test_clusterrolebinding_is_cluster_scoped():
    index = build_rbac_index(parse(CLUSTERROLEBINDING))
    grants = [g for g in index.grants if g.subject.name == "reader"]
    assert grants[0].namespace is None
    assert grants[0].cluster_wide is True
    assert set(index.scope_namespaces(grants[0])) == {"team-a", "team-b"}


def test_service_account_subject_inherits_the_binding_namespace():
    text = """
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: r, namespace: here}
rules: [{apiGroups: [""], resources: ["pods"], verbs: ["get"]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: b, namespace: here}
subjects:
  - {kind: ServiceAccount, name: implicit}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: r}
"""
    index = build_rbac_index(parse(text))
    assert index.grants[0].subject.namespace == "here"


def test_clusterrolebinding_to_a_namespaced_role_is_dangling():
    text = """
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: r, namespace: ns}
rules: [{apiGroups: [""], resources: ["pods"], verbs: ["get"]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: invalid}
subjects: [{kind: ServiceAccount, name: a, namespace: ns}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: r}
"""
    index = build_rbac_index(parse(text))
    assert index.grants == []
    assert len(index.dangling) == 1
    assert "cannot reference a namespaced Role" in index.dangling[0][1]


def test_missing_role_is_dangling_not_a_crash():
    text = """
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: b, namespace: ns}
subjects: [{kind: ServiceAccount, name: a, namespace: ns}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: gone}
"""
    index = build_rbac_index(parse(text))
    assert index.grants == []
    assert "not defined in the scanned manifests" in index.dangling[0][1]


# --------------------------------------------------------------------------
# Aggregation, defaults, system detection
# --------------------------------------------------------------------------


def test_aggregated_clusterrole_unions_matching_roles():
    documents = loader.load_documents(
        [fixture("edgecases/aggregation.yaml")], fixture("edgecases")
    ).documents
    index = build_rbac_index(documents)
    aggregate = index.roles[("ClusterRole", "", "tenant-aggregate")]
    resources = {r for rule_ in aggregate.aggregated_rules for r in rule_.resources}
    assert resources == {"secrets", "configmaps"}
    assert aggregate.rules == () or all(not r.resources for r in aggregate.rules)


def test_aggregated_rules_produce_real_grants():
    rep = report("edgecases")
    e4 = [f for f in rep.findings if f.rule_id == "E4"]
    assert any(f.resource_name == "tenant-controller" for f in e4), (
        "a subject bound to an aggregated ClusterRole must inherit its rules"
    )


def test_default_service_account_is_synthesised_for_every_namespace():
    index = build_rbac_index(parse(ROLEBINDING_TO_CLUSTERROLE))
    assert ("team-a", "default") in index.service_accounts
    assert index.service_accounts[("team-a", "default")].synthetic is True


@pytest.mark.parametrize(
    "kind,name,namespace,expected",
    [
        ("ServiceAccount", "app", "default", False),
        ("ServiceAccount", "coredns", "kube-system", True),
        ("User", "system:kube-controller-manager", None, True),
        ("Group", "system:masters", None, True),
        ("User", "alice", None, False),
    ],
)
def test_system_subject_detection(kind, name, namespace, expected):
    assert rbac.SubjectRef(kind, name, namespace).is_system is expected


def test_cluster_admin_detected_by_rules_not_only_by_name():
    text = """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: totally-not-admin}
rules: [{apiGroups: ["*"], resources: ["*"], verbs: ["*"]}]
"""
    index = build_rbac_index(parse(text))
    role = index.roles[("ClusterRole", "", "totally-not-admin")]
    assert rbac.is_cluster_admin_role(role) is True


def test_sa_token_secret_is_linked_to_its_account():
    documents = loader.load_documents([fixture("rules/e4/e4.yaml")], fixture("rules/e4")).documents
    index = build_rbac_index(documents)
    assert index.sa_token_secrets[("vault-users", "legacy-token")] == "narrow-reader"


# --------------------------------------------------------------------------
# Evidence
# --------------------------------------------------------------------------


def test_every_grant_points_at_a_real_line():
    root = fixture("escalation")
    documents = loader.load_documents(loader.discover_manifests(root), root).documents
    index = build_rbac_index(documents)
    assert index.grants
    for grant in index.grants:
        assert grant.evidence.line >= 1
        assert grant.evidence.file.endswith(".yaml")
        source = (root / grant.evidence.file).read_text(encoding="utf-8").splitlines()
        assert grant.evidence.line <= len(source), "evidence points past end of file"


def test_rule_line_numbers_are_per_rule():
    text = """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: multi}
rules:
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["get"]
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["list"]
"""
    index = build_rbac_index(parse(text))
    lines = [r.line for r in index.roles[("ClusterRole", "", "multi")].rules]
    assert lines[0] < lines[1], "each rule must carry its own line"
