"""NetworkPolicy parsing and coverage analysis.

Kubernetes networking is default-allow: until a NetworkPolicy selects a pod,
every other pod in the cluster can reach it. Coverage - which pods are selected
by at least one policy - is therefore the question worth answering, and it is
what :func:`policy_coverage` computes.

Admission-policy resources (PodSecurity configuration, Kyverno, Gatekeeper) are
also detected here, because rule E2's confidence depends on whether anything in
the input would actually stop a privileged pod.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

from bastion.core.models import Evidence
from bastion.parsers.loader import LoadedDocument, deep_get, line_of
from bastion.parsers.workloads import WorkloadDef

#: Kinds that, if present, mean *something* in the input enforces pod security.
ADMISSION_POLICY_KINDS = frozenset(
    {
        "ClusterPolicy",  # Kyverno
        "Policy",  # Kyverno (namespaced)
        "K8sPSPPrivilegedContainer",  # Gatekeeper constraint
        "ConstraintTemplate",  # Gatekeeper
        "PodSecurityPolicy",  # removed in 1.25, still found in older exports
        "ValidatingAdmissionPolicy",
        "ValidatingAdmissionPolicyBinding",
        "ValidatingWebhookConfiguration",
    }
)

#: Namespace label that switches on built-in PodSecurity admission.
POD_SECURITY_ENFORCE_LABEL = "pod-security.kubernetes.io/enforce"

#: Enforce levels that actually block privileged pods.
RESTRICTIVE_LEVELS = frozenset({"baseline", "restricted"})


@dataclass(frozen=True)
class NetworkPolicyDef:
    """A NetworkPolicy, reduced to selector and rule shape."""

    name: str
    namespace: str
    evidence: Evidence
    pod_selector: dict[str, str]
    selects_all_pods: bool
    policy_types: tuple[str, ...]
    ingress_rules: tuple[dict, ...] = ()
    egress_rules: tuple[dict, ...] = ()
    ingress_line: int | None = None
    egress_line: int | None = None

    @property
    def has_ingress_type(self) -> bool:
        return "Ingress" in self.policy_types or not self.policy_types

    @property
    def has_egress_type(self) -> bool:
        return "Egress" in self.policy_types

    def allows_all_ingress(self) -> bool:
        """An ingress rule with no ``from`` clause admits the entire cluster."""
        if not self.has_ingress_type:
            return False
        for rule in self.ingress_rules:
            if not isinstance(rule, dict):
                continue
            sources = rule.get("from")
            if sources is None or (isinstance(sources, list) and len(sources) == 0):
                return True
            if isinstance(sources, list):
                for source in sources:
                    if isinstance(source, dict) and _is_empty_selector(source):
                        return True
        return False

    def allows_all_egress(self) -> bool:
        if not self.has_egress_type:
            return False
        for rule in self.egress_rules:
            if not isinstance(rule, dict):
                continue
            destinations = rule.get("to")
            if destinations is None or (
                isinstance(destinations, list) and len(destinations) == 0
            ):
                return True
            if isinstance(destinations, list):
                for destination in destinations:
                    if isinstance(destination, dict) and _is_empty_selector(destination):
                        return True
        return False

    def restricts_egress(self) -> bool:
        return self.has_egress_type and not self.allows_all_egress()

    def matches(self, labels: dict[str, str]) -> bool:
        if self.selects_all_pods:
            return True
        return all(labels.get(k) == v for k, v in self.pod_selector.items())


def _is_empty_selector(source: dict) -> bool:
    """``{podSelector: {}}`` or ``{namespaceSelector: {}}`` means "everything"."""
    for key in ("podSelector", "namespaceSelector"):
        if key in source:
            selector = source[key]
            if isinstance(selector, dict) and not selector:
                return True
            if isinstance(selector, dict):
                match_labels = selector.get("matchLabels")
                match_expressions = selector.get("matchExpressions")
                if not match_labels and not match_expressions:
                    return True
    return False


def parse_network_policy(doc: LoadedDocument) -> NetworkPolicyDef:
    spec = doc.body.get("spec")
    spec = spec if isinstance(spec, dict) else {}
    selector = spec.get("podSelector")
    selector = selector if isinstance(selector, dict) else {}
    match_labels = selector.get("matchLabels")
    match_labels = match_labels if isinstance(match_labels, dict) else {}
    match_expressions = selector.get("matchExpressions")

    ingress = spec.get("ingress")
    egress = spec.get("egress")

    return NetworkPolicyDef(
        name=doc.name,
        namespace=doc.namespace or "default",
        evidence=doc.evidence,
        pod_selector={str(k): str(v) for k, v in match_labels.items()},
        selects_all_pods=not match_labels and not match_expressions,
        policy_types=tuple(str(t) for t in (spec.get("policyTypes") or []) if t),
        ingress_rules=tuple(r for r in (ingress or []) if isinstance(r, dict)),
        egress_rules=tuple(r for r in (egress or []) if isinstance(r, dict)),
        ingress_line=line_of(doc.body, "spec", "ingress"),
        egress_line=line_of(doc.body, "spec", "egress"),
    )


def parse_network_policies(documents: Sequence[LoadedDocument]) -> list[NetworkPolicyDef]:
    policies = [parse_network_policy(d) for d in documents if d.kind == "NetworkPolicy"]
    policies.sort(key=lambda p: (p.namespace, p.name, p.evidence.file, p.evidence.line))
    return policies


@dataclass
class NetworkCoverage:
    """Which namespaces and workloads any NetworkPolicy actually selects."""

    policies_by_namespace: dict[str, list[NetworkPolicyDef]] = field(default_factory=dict)
    namespaces_with_workloads: set[str] = field(default_factory=set)

    def namespaces_without_policy(self) -> list[str]:
        return sorted(
            ns
            for ns in self.namespaces_with_workloads
            if not self.policies_by_namespace.get(ns)
        )

    def workload_is_selected(self, workload: WorkloadDef) -> bool:
        for policy in self.policies_by_namespace.get(workload.namespace, []):
            if policy.matches(workload.labels):
                return True
        return False

    def egress_restricted(self, workload: WorkloadDef) -> bool:
        for policy in self.policies_by_namespace.get(workload.namespace, []):
            if policy.matches(workload.labels) and policy.restricts_egress():
                return True
        return False


def policy_coverage(
    policies: Sequence[NetworkPolicyDef], workloads: Sequence[WorkloadDef]
) -> NetworkCoverage:
    coverage = NetworkCoverage()
    for policy in policies:
        coverage.policies_by_namespace.setdefault(policy.namespace, []).append(policy)
    for workload in workloads:
        coverage.namespaces_with_workloads.add(workload.namespace)
    return coverage


# --------------------------------------------------------------------------
# Admission enforcement detection (feeds rule E2's confidence)
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class AdmissionEnforcement:
    """What, if anything, in the input would stop a privileged pod."""

    enforcing_namespaces: frozenset[str] = frozenset()
    policy_kinds: tuple[str, ...] = ()

    @property
    def any_enforcement(self) -> bool:
        return bool(self.enforcing_namespaces or self.policy_kinds)

    def enforces(self, namespace: str | None) -> bool:
        if self.policy_kinds:
            return True
        if namespace is None:
            return False
        return namespace in self.enforcing_namespaces

    def describe(self) -> str:
        if not self.any_enforcement:
            return "no admission enforcement was found in the scanned manifests"
        parts = []
        if self.enforcing_namespaces:
            parts.append(
                "PodSecurity enforce labels on namespace(s) "
                + ", ".join(sorted(self.enforcing_namespaces))
            )
        if self.policy_kinds:
            parts.append("admission policy resources: " + ", ".join(self.policy_kinds))
        return "; ".join(parts)


def detect_admission_enforcement(documents: Sequence[LoadedDocument]) -> AdmissionEnforcement:
    """Find PodSecurity labels and admission-policy resources in the input.

    Bastion cannot see a cluster's real admission chain, so absence of evidence
    here is reported as an *assumption*, never as a fact.
    """
    enforcing: set[str] = set()
    kinds: set[str] = set()
    for doc in documents:
        if doc.kind in ADMISSION_POLICY_KINDS:
            kinds.add(doc.kind)
            continue
        if doc.kind != "Namespace":
            continue
        labels = doc.labels
        level = labels.get(POD_SECURITY_ENFORCE_LABEL)
        if level and level.lower() in RESTRICTIVE_LEVELS:
            enforcing.add(doc.name)
    return AdmissionEnforcement(frozenset(enforcing), tuple(sorted(kinds)))


def namespace_labels(documents: Sequence[LoadedDocument]) -> dict[str, dict[str, str]]:
    """Labels of every declared Namespace, for isolation reporting."""
    result: dict[str, dict[str, str]] = {}
    for doc in documents:
        if doc.kind == "Namespace":
            result[doc.name] = doc.labels
    return result


def secret_names(documents: Sequence[LoadedDocument]) -> dict[str, list[str]]:
    """Secret names per namespace. Values are never read, only names."""
    result: dict[str, list[str]] = {}
    for doc in documents:
        if doc.kind != "Secret":
            continue
        result.setdefault(doc.namespace or "default", []).append(doc.name)
    for names in result.values():
        names.sort()
    return result


def secret_type(doc: LoadedDocument) -> str:
    return str(deep_get(doc.body, ("type",), "") or "")
