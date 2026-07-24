"""P1-P8: dangerous pod and container configuration.

These are per-resource checks, and on their own they are what every other
Kubernetes linter already gives you. What makes them useful here is the
``REACHES_NODE`` edge they contribute: a privileged pod is a node-breakout
primitive, and once that primitive is a *node* in the graph, a subject that can
exec into the pod has a two-hop path to the host.

The priority multiplier - a pod-security finding on a workload whose
ServiceAccount lies on an escalation path outranks the identical finding on an
isolated workload - is applied later, in :mod:`bastion.core.risk`, once path
finding has run.
"""

from __future__ import annotations

from bastion.core.models import Confidence, Edge, EdgeType, Evidence, NodeRef, Severity
from bastion.parsers.workloads import ContainerSpec, WorkloadDef, _is_critical_host_path
from bastion.rules import catalog
from bastion.rules.context import AnalysisContext

#: What each host-namespace flag actually exposes, in plain language.
_FLAG_MEANING = {
    "hostPID": "the host's process namespace",
    "hostIPC": "the host's IPC namespace",
    "hostNetwork": "the host's network namespace",
    "shareProcessNamespace": "one process namespace across every container in the pod",
}


def _effective(container: ContainerSpec, workload: WorkloadDef, attr: str) -> object:
    """Container securityContext wins; the pod's is the fallback."""
    value = getattr(container.security_context, attr)
    if value is not None:
        return value
    return getattr(workload.pod_security_context, attr)


def p1_privileged(ctx: AnalysisContext, workload: WorkloadDef) -> None:
    spec = catalog.rule("P1")
    for container in workload.containers:
        if container.security_context.privileged is not True:
            continue
        ctx.add_finding(
            spec.finding(
                resource_kind=workload.kind,
                resource_name=workload.name,
                resource_namespace=workload.namespace,
                evidence=container.evidence_for("privileged"),
                description=(
                    f"Container {container.name} of {workload.kind} "
                    f"{workload.namespace}/{workload.name} sets privileged: true. The container "
                    "shares the host's device access and effectively runs without the isolation "
                    "the runtime would otherwise apply."
                ),
                node=workload.to_node(),
                details=(f"Container: {container.name}", f"Image: {container.image or 'unset'}"),
            )
        )


def p2_host_namespaces(ctx: AnalysisContext, workload: WorkloadDef) -> None:
    spec = catalog.rule("P2")
    flags = workload.host_namespaces()
    if not flags:
        return
    severity = Severity.HIGH if "hostPID" in flags or "hostIPC" in flags else Severity.MEDIUM
    if workload.host_pid:
        key = "hostPID"
    elif workload.host_ipc:
        key = "hostIPC"
    elif workload.host_network:
        key = "hostNetwork"
    else:
        key = "shareProcessNamespace"
    ctx.add_finding(
        spec.finding(
            resource_kind=workload.kind,
            resource_name=workload.name,
            resource_namespace=workload.namespace,
            evidence=workload.evidence_for(key),
            severity=severity,
            description=(
                f"{workload.kind} {workload.namespace}/{workload.name} sets "
                f"{', '.join(flags)}. The pod shares the host's "
                + ", ".join(_FLAG_MEANING[flag] for flag in flags)
                + ". Sharing a namespace removes the isolation that namespace provides: a "
                "process in this pod can see, and in some cases signal or inspect the memory "
                "of, everything else in it."
            ),
            node=workload.to_node(),
            details=tuple(flags),
        )
    )


def p3_host_path(ctx: AnalysisContext, workload: WorkloadDef) -> None:
    spec = catalog.rule("P3")
    for volume in workload.host_path_volumes():
        critical = _is_critical_host_path(volume.host_path or "")
        ctx.add_finding(
            spec.finding(
                resource_kind=workload.kind,
                resource_name=workload.name,
                resource_namespace=workload.namespace,
                evidence=volume.evidence,
                severity=Severity.CRITICAL if critical else Severity.HIGH,
                description=(
                    f"{workload.kind} {workload.namespace}/{workload.name} mounts host path "
                    f"{volume.host_path} as volume {volume.name}."
                    + (
                        " That path exposes the node itself - its filesystem, its container "
                        "runtime socket, or the kubelet's credentials."
                        if critical
                        else " Any host path couples the pod to the node it lands on."
                    )
                ),
                node=workload.to_node(),
                details=(f"Volume: {volume.name}", f"Host path: {volume.host_path}"),
            )
        )


def p4_privilege_escalation(ctx: AnalysisContext, workload: WorkloadDef) -> None:
    spec = catalog.rule("P4")
    for container in workload.containers:
        security_context = container.security_context
        if security_context.privileged is True:
            continue  # P1 already says something much worse about this container.
        allows = security_context.allow_privilege_escalation
        non_root = _effective(container, workload, "run_as_non_root")
        run_as_user = _effective(container, workload, "run_as_user")
        problems: list[str] = []
        if allows is not False:
            problems.append(
                "allowPrivilegeEscalation is "
                + ("explicitly true" if allows is True else "unset, which defaults to true")
            )
        if non_root is not True and not (isinstance(run_as_user, int) and run_as_user > 0):
            problems.append("runAsNonRoot is not set and no non-zero runAsUser is given")
        if not problems:
            continue
        severity = Severity.HIGH if len(problems) == 2 else Severity.MEDIUM
        ctx.add_finding(
            spec.finding(
                resource_kind=workload.kind,
                resource_name=workload.name,
                resource_namespace=workload.namespace,
                evidence=container.evidence_for("allowPrivilegeEscalation"),
                severity=severity,
                description=(
                    f"Container {container.name} of {workload.kind} "
                    f"{workload.namespace}/{workload.name}: " + "; ".join(problems) + "."
                ),
                node=workload.to_node(),
                details=(f"Container: {container.name}",) + tuple(problems),
            )
        )


def p5_capabilities(ctx: AnalysisContext, workload: WorkloadDef) -> None:
    spec = catalog.rule("P5")
    for container in workload.containers:
        security_context = container.security_context
        if security_context.privileged is True:
            continue
        dangerous = security_context.dangerous_capabilities()
        drops_all = security_context.drops_all() or workload.pod_security_context.drops_all()
        if not dangerous and drops_all:
            continue
        if not dangerous and not security_context.capabilities_drop:
            severity = Severity.MEDIUM
            description = (
                f"Container {container.name} of {workload.kind} "
                f"{workload.namespace}/{workload.name} does not drop any capabilities, so it "
                "keeps the container runtime's default set."
            )
        elif dangerous:
            severity = Severity.HIGH
            description = (
                f"Container {container.name} of {workload.kind} "
                f"{workload.namespace}/{workload.name} adds capability "
                f"{', '.join(dangerous)}, restoring powers the runtime removes by default."
            )
        else:
            continue
        ctx.add_finding(
            spec.finding(
                resource_kind=workload.kind,
                resource_name=workload.name,
                resource_namespace=workload.namespace,
                evidence=container.evidence_for("capabilities"),
                severity=severity,
                description=description,
                node=workload.to_node(),
                details=(
                    f"Container: {container.name}",
                    f"add: {', '.join(security_context.capabilities_add) or 'none'}",
                    f"drop: {', '.join(security_context.capabilities_drop) or 'none'}",
                ),
            )
        )


def p6_writable_root(ctx: AnalysisContext, workload: WorkloadDef) -> None:
    spec = catalog.rule("P6")
    for container in workload.containers:
        if _effective(container, workload, "read_only_root_filesystem") is True:
            continue
        ctx.add_finding(
            spec.finding(
                resource_kind=workload.kind,
                resource_name=workload.name,
                resource_namespace=workload.namespace,
                evidence=container.evidence_for("securityContext"),
                description=(
                    f"Container {container.name} of {workload.kind} "
                    f"{workload.namespace}/{workload.name} does not set "
                    "readOnlyRootFilesystem: true, so its filesystem is writable at runtime."
                ),
                node=workload.to_node(),
                details=(f"Container: {container.name}",),
            )
        )


def p7_token_automount(ctx: AnalysisContext, workload: WorkloadDef) -> None:
    spec = catalog.rule("P7")
    if workload.automount_token is False:
        return
    sa_node = workload.service_account_node()
    sa_has_permissions = any(
        grant.subject.kind == "ServiceAccount"
        and grant.subject.name == workload.service_account_name
        and (grant.subject.namespace or "default") == workload.namespace
        for grant in ctx.rbac.grants
    )
    severity = Severity.MEDIUM if sa_has_permissions else Severity.LOW
    ctx.add_finding(
        spec.finding(
            resource_kind=workload.kind,
            resource_name=workload.name,
            resource_namespace=workload.namespace,
            evidence=workload.evidence_for("serviceAccountName"),
            severity=severity,
            description=(
                f"{workload.kind} {workload.namespace}/{workload.name} does not set "
                "automountServiceAccountToken: false, so every container mounts the API token of "
                f"{sa_node.label()}."
                + (
                    " That account holds RBAC permissions, so the token is a usable credential."
                    if sa_has_permissions
                    else " That account holds no permissions in the scanned manifests, so the "
                    "token is currently of limited use."
                )
            ),
            node=workload.to_node(),
            details=(f"ServiceAccount: {sa_node.label()}",),
        )
    )


def p8_resource_limits(ctx: AnalysisContext, workload: WorkloadDef) -> None:
    spec = catalog.rule("P8")
    for container in workload.containers:
        if container.has_limits:
            continue
        missing = []
        if not container.has_cpu_limit:
            missing.append("cpu")
        if not container.has_memory_limit:
            missing.append("memory")
        ctx.add_finding(
            spec.finding(
                resource_kind=workload.kind,
                resource_name=workload.name,
                resource_namespace=workload.namespace,
                evidence=container.evidence_for("resources"),
                description=(
                    f"Container {container.name} of {workload.kind} "
                    f"{workload.namespace}/{workload.name} has no "
                    f"{' or '.join(missing)} limit."
                ),
                node=workload.to_node(),
                details=(f"Container: {container.name}", f"Missing: {', '.join(missing)}"),
            )
        )


def derive_node_reachability_edges(ctx: AnalysisContext, workload: WorkloadDef) -> None:
    """REACHES_NODE - the edge that turns a pod-security finding into a path."""
    reasons = workload.reaches_node()
    if not reasons:
        return
    evidence: Evidence = workload.evidence
    if workload.is_privileged():
        for container in workload.containers:
            if container.security_context.privileged is True:
                evidence = container.evidence_for("privileged")
                break
    elif workload.host_path_volumes():
        evidence = workload.host_path_volumes()[0].evidence
    elif workload.host_pid:
        evidence = workload.evidence_for("hostPID")

    ctx.add_edge(
        Edge(
            source=workload.to_node(),
            target=NodeRef.node_host(),
            edge_type=EdgeType.REACHES_NODE,
            justification=(
                f"{workload.kind} {workload.namespace}/{workload.name} can reach the node it runs "
                f"on because {'; '.join(reasons)}. A process inside this pod can therefore read "
                "the node filesystem, which holds the kubelet's credentials and the projected "
                "ServiceAccount tokens of every other pod scheduled there."
            ),
            confidence=Confidence.HIGH if workload.is_privileged() else Confidence.MEDIUM,
            evidence=evidence,
            rule_id="P1" if workload.is_privileged() else "P3",
        )
    )


#: Fixed order, so findings are generated identically on every run.
PODSEC_RULE_FUNCTIONS = (
    p1_privileged,
    p2_host_namespaces,
    p3_host_path,
    p4_privilege_escalation,
    p5_capabilities,
    p6_writable_root,
    p7_token_automount,
    p8_resource_limits,
)


def derive_all(ctx: AnalysisContext) -> None:
    """Run every pod-security rule over every in-scope workload."""
    for workload in ctx.workloads:
        if not ctx.options.in_scope(workload.namespace):
            continue
        for rule_fn in PODSEC_RULE_FUNCTIONS:
            rule_fn(ctx, workload)
        derive_node_reachability_edges(ctx, workload)
