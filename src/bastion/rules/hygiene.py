"""H1-H5: over-permission, dead config and unsafe defaults.

These rules read the RBAC index directly rather than the graph, because they are
about the *shape* of a grant rather than what it composes into. H2 and H5 are
the exceptions in importance: both hand out administrative reach with no
escalation required, and both are P0 by definition in the risk truth table.
"""

from __future__ import annotations

from bastion.core.models import Confidence, Evidence, NodeRef, Severity
from bastion.parsers.rbac import (
    ANONYMOUS_SUBJECTS,
    DISCOVERY_ROLES,
    is_cluster_admin_role,
)
from bastion.rules import catalog
from bastion.rules.context import AnalysisContext


def h1_wildcards(ctx: AnalysisContext) -> None:
    spec = catalog.rule("H1")
    for key in sorted(ctx.rbac.roles):
        role = ctx.rbac.roles[key]
        if role.is_system and not ctx.options.include_system:
            continue
        if not ctx.options.in_scope(role.namespace):
            continue
        for rule in role.rules:
            if not (rule.has_wildcard_verb or rule.has_wildcard_resource):
                continue
            dimensions = []
            if rule.has_wildcard_verb:
                dimensions.append("verbs")
            if rule.has_wildcard_resource:
                dimensions.append("resources")
            both = len(dimensions) == 2
            ctx.add_finding(
                spec.finding(
                    resource_kind=role.kind,
                    resource_name=role.name,
                    resource_namespace=role.namespace,
                    evidence=Evidence(
                        role.evidence.file, rule.line, role.evidence.resource_ref
                    ),
                    severity=Severity.CRITICAL if both and role.is_cluster_role else Severity.HIGH,
                    description=(
                        f"{role.kind} {role.name} has a rule with a wildcard in "
                        f"{' and '.join(dimensions)}: {rule.describe()}. It grants everything in "
                        "that dimension, including resources and verbs that do not exist yet."
                    ),
                    node=role.to_node(),
                    cluster_scoped=role.is_cluster_role,
                    details=(f"Rule: {rule.describe()}",),
                )
            )


def h2_cluster_admin_bindings(ctx: AnalysisContext) -> None:
    spec = catalog.rule("H2")
    for binding in sorted(
        ctx.rbac.bindings, key=lambda b: (b.evidence.file, b.evidence.line, b.name)
    ):
        role = ctx.rbac.role(binding.role_kind, binding.role_name, binding.namespace)
        if role is None or not is_cluster_admin_role(role):
            continue
        for subject in binding.subjects:
            if not ctx.subject_in_scope(subject):
                continue
            scope = "cluster-wide" if binding.is_cluster_binding else f"in namespace {binding.namespace}"
            ctx.add_finding(
                spec.finding(
                    resource_kind=binding.kind,
                    resource_name=binding.name,
                    resource_namespace=binding.namespace,
                    evidence=binding.evidence,
                    description=(
                        f"{binding.kind} {binding.name} grants {role.kind} {role.name} - which "
                        f"permits every verb on every resource - to {subject.label()} {scope}. "
                        "The subject already holds full administrative rights; there is nothing "
                        "left to escalate to."
                    ),
                    node=subject.to_node(),
                    cluster_scoped=binding.is_cluster_binding,
                    details=(
                        f"Subject: {subject.label()}",
                        f"Role: {role.kind} {role.name}",
                    ),
                )
            )


def h3_default_service_account(ctx: AnalysisContext) -> None:
    spec = catalog.rule("H3")
    for workload in ctx.workloads:
        if not ctx.options.in_scope(workload.namespace):
            continue
        if workload.service_account_name != "default":
            continue
        sa_node = NodeRef.service_account("default", workload.namespace)
        sa_has_permissions = any(
            grant.subject.kind == "ServiceAccount"
            and grant.subject.name == "default"
            and (grant.subject.namespace or "default") == workload.namespace
            for grant in ctx.rbac.grants
        )
        ctx.add_finding(
            spec.finding(
                resource_kind=workload.kind,
                resource_name=workload.name,
                resource_namespace=workload.namespace,
                evidence=workload.evidence_for("serviceAccountName"),
                severity=Severity.HIGH if sa_has_permissions else Severity.MEDIUM,
                description=(
                    f"{workload.kind} {workload.namespace}/{workload.name} does not set "
                    "serviceAccountName, so it runs as the namespace's default ServiceAccount, "
                    "shared with every other workload that does the same."
                    + (
                        " That account has RBAC permissions bound to it, so all of those "
                        "workloads share them."
                        if sa_has_permissions
                        else ""
                    )
                ),
                node=workload.to_node(),
                details=(f"ServiceAccount: {sa_node.label()}",),
            )
        )


def h4_dangling_bindings(ctx: AnalysisContext) -> None:
    spec = catalog.rule("H4")
    for binding, reason in sorted(
        ctx.rbac.dangling, key=lambda pair: (pair[0].evidence.file, pair[0].evidence.line)
    ):
        if not ctx.options.in_scope(binding.namespace):
            continue
        ctx.add_finding(
            spec.finding(
                resource_kind=binding.kind,
                resource_name=binding.name,
                resource_namespace=binding.namespace,
                evidence=binding.evidence,
                description=(
                    f"{binding.kind} {binding.name} does not resolve: {reason}. It either grants "
                    "nothing, or grants something Bastion cannot see and therefore cannot analyse."
                ),
                details=(f"roleRef: {binding.role_kind}/{binding.role_name}", reason),
            )
        )

    # Subjects that no ServiceAccount manifest declares are a softer signal:
    # they may simply live outside the scan path.
    declared = set(ctx.rbac.service_accounts)
    reported: set[tuple[str, str, str]] = set()
    for binding in sorted(
        ctx.rbac.bindings, key=lambda b: (b.evidence.file, b.evidence.line, b.name)
    ):
        for subject in binding.subjects:
            if subject.kind != "ServiceAccount":
                continue
            key = (subject.namespace or "default", subject.name)
            if key in declared or subject.key in reported:
                continue
            if not ctx.subject_in_scope(subject):
                continue
            reported.add(subject.key)
            ctx.add_finding(
                spec.finding(
                    resource_kind=binding.kind,
                    resource_name=binding.name,
                    resource_namespace=binding.namespace,
                    evidence=binding.evidence,
                    confidence=Confidence.LOW,
                    description=(
                        f"{binding.kind} {binding.name} grants permissions to "
                        f"{subject.label()}, which is not declared in the scanned manifests. The "
                        "account may exist in the cluster, or the binding may be dead config."
                    ),
                    details=(f"Subject: {subject.label()}",),
                )
            )


def h5_anonymous_grants(ctx: AnalysisContext) -> None:
    spec = catalog.rule("H5")
    for binding in sorted(
        ctx.rbac.bindings, key=lambda b: (b.evidence.file, b.evidence.line, b.name)
    ):
        for subject in binding.subjects:
            if subject.name not in ANONYMOUS_SUBJECTS:
                continue
            if binding.role_name in DISCOVERY_ROLES:
                continue
            role = ctx.rbac.role(binding.role_kind, binding.role_name, binding.namespace)
            rule_summary = (
                "; ".join(r.describe() for r in role.all_rules[:3])
                if role
                else "role not present in the scanned manifests"
            )
            ctx.add_finding(
                spec.finding(
                    resource_kind=binding.kind,
                    resource_name=binding.name,
                    resource_namespace=binding.namespace,
                    evidence=binding.evidence,
                    description=(
                        f"{binding.kind} {binding.name} grants {binding.role_kind} "
                        f"{binding.role_name} to {subject.name}. Every request that reaches the "
                        "API server without credentials carries that identity, so this grant is "
                        "open to anyone who can reach the endpoint."
                    ),
                    node=subject.to_node(),
                    cluster_scoped=binding.is_cluster_binding,
                    details=(f"Granted rules: {rule_summary}",),
                )
            )


HYGIENE_RULE_FUNCTIONS = (
    h1_wildcards,
    h2_cluster_admin_bindings,
    h3_default_service_account,
    h4_dangling_bindings,
    h5_anonymous_grants,
)


def derive_all(ctx: AnalysisContext) -> None:
    for rule_fn in HYGIENE_RULE_FUNCTIONS:
        rule_fn(ctx)
