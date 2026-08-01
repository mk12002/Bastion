"""Property-based tests for the RBAC matcher — the single most correctness-
critical function in Bastion.

Example-based tests (``test_rbac_parser.py``) prove the matcher gets specific
cases right. These prove *invariants* hold across thousands of generated inputs,
because a matching bug does not merely miss a finding — it invents an escalation
path that cannot happen, and an example test only covers the examples someone
thought to write. The invariant that matters most is the cluster-scope
chokepoint: no namespaced binding, however permissive the ClusterRole it names,
may ever grant a cluster-scoped resource.
"""

from __future__ import annotations

import pytest

hypothesis = pytest.importorskip("hypothesis")
from hypothesis import given, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

from bastion.parsers.rbac import (  # noqa: E402
    CLUSTER_SCOPED_RESOURCES,
    CORE_GROUP,
    WILDCARD,
    Evidence,
    Grant,
    PolicyRule,
    SubjectRef,
)

# -- strategies -------------------------------------------------------------

VERBS = ["get", "list", "watch", "create", "update", "patch", "delete", "impersonate"]
RESOURCES = [
    "pods", "pods/exec", "pods/log", "secrets", "serviceaccounts",
    "serviceaccounts/token", "deployments", "nodes", "nodes/proxy",
    "clusterrolebindings", "configmaps", "persistentvolumes",
]
GROUPS = [CORE_GROUP, "apps", "batch", "rbac.authorization.k8s.io", "policy"]

verbs_st = st.lists(st.sampled_from([*VERBS, WILDCARD]), max_size=4, unique=True)
resources_st = st.lists(st.sampled_from([*RESOURCES, WILDCARD]), max_size=4, unique=True)
groups_st = st.lists(st.sampled_from([*GROUPS, WILDCARD]), max_size=3, unique=True)
names_st = st.lists(st.text(min_size=1, max_size=6), max_size=3, unique=True)


@st.composite
def rules(draw) -> PolicyRule:
    return PolicyRule(
        api_groups=tuple(draw(groups_st)),
        resources=tuple(draw(resources_st)),
        verbs=tuple(draw(verbs_st)),
        resource_names=tuple(draw(names_st)),
    )


def _subject() -> SubjectRef:
    return SubjectRef(kind="ServiceAccount", name="sa", namespace="app")


def _grant(rule: PolicyRule, namespace: str | None) -> Grant:
    return Grant(
        subject=_subject(),
        namespace=namespace,
        rule=rule,
        role_kind="ClusterRole",
        role_name="r",
        binding_kind="RoleBinding",
        binding_name="b",
        evidence=Evidence(file="inline", line=1, resource_ref="Role/r"),
    )


# -- the crown jewel: the cluster-scope chokepoint --------------------------


@given(
    rule=rules(),
    namespace=st.text(min_size=1, max_size=8),
    resource=st.sampled_from(sorted(CLUSTER_SCOPED_RESOURCES)),
    verb=st.sampled_from([*VERBS, WILDCARD]),
    group=st.sampled_from([*GROUPS, WILDCARD]),
)
@settings(max_examples=400)
def test_namespaced_grant_never_reaches_a_cluster_scoped_resource(
    rule, namespace, resource, verb, group
):
    """No namespaced binding grants a cluster-scoped resource — even one that
    names a `*`/`*`/`*` ClusterRole. This is what stops invented paths."""
    grant = _grant(rule, namespace=namespace)
    assert grant.matches(verb, resource, group) is False


@given(
    rule=rules(),
    resource=st.sampled_from(RESOURCES),
    verb=st.sampled_from([*VERBS, WILDCARD]),
    group=st.sampled_from([*GROUPS, WILDCARD]),
)
def test_cluster_wide_grant_is_transparent_to_the_rule(rule, resource, verb, group):
    """A cluster-wide grant (namespace None) matches exactly when its rule does:
    the scope guard must never block a legitimately cluster-scoped grant."""
    grant = _grant(rule, namespace=None)
    assert grant.matches(verb, resource, group) == rule.matches(verb, resource, group)


# -- rule-level invariants --------------------------------------------------


@given(
    verb=st.sampled_from([*VERBS, WILDCARD]),
    resource=st.sampled_from([*RESOURCES, WILDCARD]),
    group=st.sampled_from([*GROUPS, WILDCARD]),
)
def test_a_rule_with_no_api_groups_grants_nothing(verb, resource, group):
    """A rule that omits apiGroups grants no resource permission, however broad
    its verbs and resources — only nonResourceURLs rules legitimately omit it."""
    rule = PolicyRule(api_groups=(), resources=("*",), verbs=("*",))
    assert rule.matches(verb, resource, group) is False


@given(
    verb=st.sampled_from(VERBS),
    resource=st.sampled_from(RESOURCES),
    group=st.sampled_from(GROUPS),
)
def test_the_triple_wildcard_matches_everything(verb, resource, group):
    rule = PolicyRule(api_groups=(WILDCARD,), resources=(WILDCARD,), verbs=(WILDCARD,))
    assert rule.matches(verb, resource, group) is True


@given(
    verb=st.sampled_from([*VERBS, WILDCARD]),
    group=st.sampled_from([*GROUPS, WILDCARD]),
)
def test_a_bare_resource_does_not_match_its_subresource(verb, group):
    """`pods` and `pods/exec` are distinct resources; a bare-`pods` rule must not
    silently grant exec, or Bastion invents an exec-based path."""
    rule = PolicyRule(api_groups=(WILDCARD,), resources=("pods",), verbs=(WILDCARD,))
    assert rule.matches(verb, "pods", group) is True
    assert rule.matches(verb, "pods/exec", group) is False


@given(
    verb=st.sampled_from([*VERBS, WILDCARD]),
    group=st.sampled_from([*GROUPS, WILDCARD]),
)
def test_subresource_wildcard_matches_children_not_the_parent(verb, group):
    rule = PolicyRule(api_groups=(WILDCARD,), resources=("pods/*",), verbs=(WILDCARD,))
    assert rule.matches(verb, "pods/exec", group) is True
    assert rule.matches(verb, "pods/log", group) is True
    assert rule.matches(verb, "pods", group) is False


@given(
    rule=rules(),
    verb=st.sampled_from(VERBS),
    resource=st.sampled_from(RESOURCES),
    group=st.sampled_from(GROUPS),
    extra_names=names_st,
)
def test_matching_is_independent_of_resource_names(rule, verb, resource, group, extra_names):
    """resourceNames narrows *which objects* a grant touches; it never changes
    whether the (verb, resource, group) triple matches. Narrowing is applied
    separately, so matches() must ignore names entirely."""
    without = PolicyRule(rule.api_groups, rule.resources, rule.verbs, resource_names=())
    with_names = PolicyRule(rule.api_groups, rule.resources, rule.verbs, tuple(extra_names))
    assert without.matches(verb, resource, group) == with_names.matches(verb, resource, group)


@st.composite
def _rule_and_matching_triple(draw):
    """A rule together with a (verb, resource, group) it is built to permit, so
    the monotonicity check never has to filter for a match."""
    verb = draw(st.sampled_from(VERBS))
    resource = draw(st.sampled_from(RESOURCES))
    group = draw(st.sampled_from(GROUPS))
    verbs = draw(st.lists(st.sampled_from([*VERBS, WILDCARD]), max_size=3))
    resources = draw(st.lists(st.sampled_from([*RESOURCES, WILDCARD]), max_size=3))
    groups = draw(st.lists(st.sampled_from([*GROUPS, WILDCARD]), max_size=2))
    # Guarantee the triple is granted (a concrete token or a wildcard).
    verbs.append(draw(st.sampled_from([verb, WILDCARD])))
    resources.append(draw(st.sampled_from([resource, WILDCARD])))
    groups.append(draw(st.sampled_from([group, WILDCARD])))
    rule = PolicyRule(tuple(groups), tuple(resources), tuple(verbs))
    return rule, verb, resource, group


@given(
    data=_rule_and_matching_triple(),
    more_verbs=verbs_st,
    more_resources=resources_st,
    more_groups=groups_st,
)
@settings(max_examples=300)
def test_adding_permissions_never_removes_a_match(
    data, more_verbs, more_resources, more_groups
):
    """Monotonicity: if a rule permits an operation, a superset rule still does.
    A matcher that loses a match when permissions are *added* is inverted."""
    rule, verb, resource, group = data
    assert rule.matches(verb, resource, group) is True  # by construction
    superset = PolicyRule(
        api_groups=tuple(set(rule.api_groups) | set(more_groups)),
        resources=tuple(set(rule.resources) | set(more_resources)),
        verbs=tuple(set(rule.verbs) | set(more_verbs)),
    )
    assert superset.matches(verb, resource, group) is True
