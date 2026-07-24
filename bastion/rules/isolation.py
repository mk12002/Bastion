"""N1-N3: network isolation.

Kubernetes networking is default-allow. Until a NetworkPolicy selects a pod,
every pod in the cluster can open a connection to it - which is why "no policy"
is a finding rather than an absence of one.
"""

from __future__ import annotations

from bastion.core.models import Evidence, Severity
from bastion.rules import catalog
from bastion.rules.context import AnalysisContext


def n1_missing_network_policy(ctx: AnalysisContext) -> None:
    spec = catalog.rule("N1")
    for namespace in ctx.coverage.namespaces_without_policy():
        if not ctx.options.in_scope(namespace):
            continue
        workloads = ctx.workloads_in(namespace)
        if not workloads:
            continue
        first = workloads[0]
        ctx.add_finding(
            spec.finding(
                resource_kind="Namespace",
                resource_name=namespace,
                resource_namespace=namespace,
                evidence=Evidence(
                    file=first.evidence.file,
                    line=first.evidence.line,
                    resource_ref=f"Namespace/{namespace}",
                ),
                description=(
                    f"Namespace {namespace} contains {len(workloads)} workload(s) and no "
                    "NetworkPolicy. Every pod in the cluster can open a connection to them, so a "
                    "foothold in any namespace is a foothold here."
                ),
                details=(
                    "Workloads: "
                    + ", ".join(f"{w.kind}/{w.name}" for w in workloads[:5])
                    + ("" if len(workloads) <= 5 else f" (+{len(workloads) - 5} more)"),
                ),
            )
        )


def n2_allow_all_policy(ctx: AnalysisContext) -> None:
    spec = catalog.rule("N2")
    for policy in ctx.policies:
        if not ctx.options.in_scope(policy.namespace):
            continue
        if not policy.allows_all_ingress():
            continue
        line = policy.ingress_line or policy.evidence.line
        ctx.add_finding(
            spec.finding(
                resource_kind="NetworkPolicy",
                resource_name=policy.name,
                resource_namespace=policy.namespace,
                evidence=Evidence(policy.evidence.file, line, policy.evidence.resource_ref),
                description=(
                    f"NetworkPolicy {policy.namespace}/{policy.name} has an ingress rule with an "
                    "empty or absent 'from' selector, which admits every pod in the cluster. The "
                    "policy's presence suggests isolation that is not there."
                ),
                details=(
                    f"podSelector: {'all pods' if policy.selects_all_pods else policy.pod_selector}",
                ),
            )
        )


def n3_unrestricted_egress(ctx: AnalysisContext) -> None:
    spec = catalog.rule("N3")
    reported: set[str] = set()
    for workload in ctx.workloads:
        if not ctx.options.in_scope(workload.namespace):
            continue
        if ctx.coverage.egress_restricted(workload):
            continue
        key = f"{workload.namespace}/{workload.kind}/{workload.name}"
        if key in reported:
            continue
        reported.add(key)
        has_any_policy = bool(ctx.coverage.policies_by_namespace.get(workload.namespace))
        # N1 already covers namespaces with no policy at all; N3 is about
        # namespaces that have policy but leave egress open.
        if not has_any_policy:
            continue
        ctx.add_finding(
            spec.finding(
                resource_kind=workload.kind,
                resource_name=workload.name,
                resource_namespace=workload.namespace,
                evidence=workload.evidence,
                severity=Severity.LOW,
                description=(
                    f"{workload.kind} {workload.namespace}/{workload.name} is not selected by any "
                    "NetworkPolicy that restricts egress, so a process inside it can reach any "
                    "internal service and any external host."
                ),
                node=workload.to_node(),
                details=(
                    f"Namespace {workload.namespace} has "
                    f"{len(ctx.coverage.policies_by_namespace.get(workload.namespace, []))} "
                    "NetworkPolicy resource(s), none restricting this workload's egress.",
                ),
            )
        )


ISOLATION_RULE_FUNCTIONS = (n1_missing_network_policy, n2_allow_all_policy, n3_unrestricted_egress)


def derive_all(ctx: AnalysisContext) -> None:
    for rule_fn in ISOLATION_RULE_FUNCTIONS:
        rule_fn(ctx)
