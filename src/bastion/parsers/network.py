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
from typing import Any

from bastion.core.models import Evidence
from bastion.parsers.loader import LoadedDocument, deep_get, line_of
from bastion.parsers.workloads import WorkloadDef

#: Namespace label that switches on built-in PodSecurity admission.
POD_SECURITY_ENFORCE_LABEL = "pod-security.kubernetes.io/enforce"

#: Enforce levels that actually block privileged pods.
RESTRICTIVE_LEVELS = frozenset({"baseline", "restricted"})

#: Kyverno stores its policies as these kinds under a ``kyverno.io`` API group.
#: The kind "Policy" is generic, so the group is checked too.
KYVERNO_KINDS = frozenset({"ClusterPolicy", "Policy"})

#: Gatekeeper Constraint *instances* live under this API group; the concrete
#: kind (K8sPSPPrivilegedContainer, ...) is user-defined by the constraint
#: template, so the group is the reliable signal, not an enumerated kind list.
GATEKEEPER_CONSTRAINT_GROUP = "constraints.gatekeeper.sh"

#: Admission-related kinds Bastion can see but cannot *prove* enforce pod
#: security from the manifest alone: an external webhook whose logic it cannot
#: read, a CEL policy needing a separate Deny binding, a deprecated PSP whose
#: effect depends on the admission plugin and RBAC, or a Gatekeeper template
#: with no bound constraint. Recorded for the report, but they never silence E2.
ADMISSION_PRESENT_KINDS = frozenset(
    {
        "PodSecurityPolicy",
        "ValidatingAdmissionPolicy",
        "ValidatingAdmissionPolicyBinding",
        "ValidatingWebhookConfiguration",
        "ConstraintTemplate",
    }
)

#: Tokens whose presence in a policy rule means it constrains *pod security*
#: (privilege, host namespaces, host paths, capabilities) rather than something
#: unrelated like resource limits or required labels. Matched case-folded with
#: separators removed, so "hostPID", "host_pid" and "hostpid" all hit.
POD_SECURITY_TOKENS = frozenset(
    {
        "privileged",
        "allowprivilegeescalation",
        "hostpid",
        "hostipc",
        "hostnetwork",
        "hostpath",
        "hostprocess",
        "hostports",
        "capabilities",
        "procmount",
        "sysctls",
        "seccompprofile",
        "apparmor",
        "runasnonroot",
        "readonlyrootfilesystem",
        "securitycontext",
        "podsecurity",
    }
)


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
class AdmissionPolicy:
    """One admission-policy resource, reduced to the three facts E2 needs.

    ``enforcing`` — the policy is in a *blocking* mode (Kyverno ``Enforce``,
    Gatekeeper ``deny``), not audit/warn/dryrun. ``pod_security`` — it actually
    constrains privilege / host access, not something unrelated. ``namespaces``
    — the namespaces it covers (empty means cluster-wide). A policy silences E2
    for a namespace only when it is enforcing *and* pod-security *and* covers it.
    """

    kind: str
    name: str
    enforcing: bool
    pod_security: bool
    #: Namespaces this policy covers. ``None`` means cluster-wide (all
    #: namespaces); a frozenset means exactly those — and an *empty* frozenset
    #: means it covers none (e.g. a rule restricted only by an unresolvable
    #: label ``namespaceSelector``), which is distinct from cluster-wide.
    namespaces: frozenset[str] | None
    mode: str
    #: Namespaces explicitly excluded (Kyverno/Gatekeeper ``exclude`` blocks).
    #: Meaningful when ``namespaces`` is ``None`` (otherwise cluster-wide).
    excluded_namespaces: frozenset[str] = frozenset()

    @property
    def silences_e2(self) -> bool:
        return self.enforcing and self.pod_security

    def covers(self, namespace: str | None) -> bool:
        if namespace is not None and namespace in self.excluded_namespaces:
            return False
        if self.namespaces is None:  # cluster-wide
            if namespace is None:
                # a cluster-wide grant is fully covered only if nothing is excluded
                return not self.excluded_namespaces
            return True
        if namespace is None:
            return False
        return namespace in self.namespaces


@dataclass(frozen=True)
class AdmissionEnforcement:
    """What, if anything, in the scanned input would stop a privileged pod.

    Bastion cannot see a cluster's real admission chain, so it is deliberately
    conservative: an audit-mode policy, an unrelated policy, or one whose logic
    it cannot read (an external webhook, a deprecated PSP) does *not* count as
    enforcement, and E2 keeps firing. Only a policy Bastion can prove blocks a
    privileged pod silences the rule.
    """

    enforcing_namespaces: frozenset[str] = frozenset()
    policies: tuple[AdmissionPolicy, ...] = ()

    @property
    def policy_kinds(self) -> tuple[str, ...]:
        return tuple(sorted({p.kind for p in self.policies}))

    @property
    def any_enforcement(self) -> bool:
        return bool(
            self.enforcing_namespaces or any(p.silences_e2 for p in self.policies)
        )

    def enforces(self, namespace: str | None) -> bool:
        """True only when pod security is *provably* enforced for this namespace."""
        if namespace is not None and namespace in self.enforcing_namespaces:
            return True
        return any(p.silences_e2 and p.covers(namespace) for p in self.policies)

    def absence_note(self, namespaces: Sequence[str]) -> str:
        """Why pod security is not enforced for these specific namespaces."""
        named = ", ".join(sorted({n for n in namespaces if n})[:5])
        if self.policies or self.enforcing_namespaces:
            detail = "no enforcing pod-security policy in the scanned input covers"
            return f"{detail} namespace(s) {named}" if named else detail.replace(" covers", " was found")
        return "no admission enforcement was found in the scanned manifests"

    def describe(self) -> str:
        if not self.any_enforcement:
            if self.policies:
                return (
                    "admission policy resources are present but none is a pod-security "
                    "policy in enforce mode (audit/warn or unrelated), so none blocks a "
                    "privileged pod"
                )
            return "no admission enforcement was found in the scanned manifests"
        parts = []
        if self.enforcing_namespaces:
            parts.append(
                "PodSecurity enforce labels on namespace(s) "
                + ", ".join(sorted(self.enforcing_namespaces))
            )
        blocking = sorted({p.kind for p in self.policies if p.silences_e2})
        if blocking:
            parts.append("enforcing pod-security policies: " + ", ".join(blocking))
        return "; ".join(parts)


def _norm(text: str) -> str:
    """Case-fold and drop separators so token matching is spelling-agnostic."""
    return "".join(ch for ch in text.lower() if ch.isalnum())


def _pod_security_blob(nodes: Sequence[Any]) -> str:
    """Every string anywhere in ``nodes``, normalised and ``|``-separated.

    Each original string becomes one ``|``-bounded token, so a match can never
    span two unrelated strings. Iterative and step/depth-bounded, so a hostile
    policy cannot exhaust the stack or hang the scan.
    """
    out: list[str] = []
    stack: list[tuple[Any, int]] = [(n, 0) for n in nodes]
    steps = 0
    while stack and steps < 100_000:
        node, depth = stack.pop()
        steps += 1
        if depth > 60:
            continue
        if isinstance(node, dict):
            for key, value in node.items():
                if isinstance(key, str):
                    out.append(_norm(key))
                stack.append((value, depth + 1))
        elif isinstance(node, (list, tuple)):
            for item in node:
                stack.append((item, depth + 1))
        elif isinstance(node, str):
            out.append(_norm(node))
    return "|".join(t for t in out if t)


def _has_pod_security(blob: str) -> bool:
    return any(token in blob for token in POD_SECURITY_TOKENS)


def _is_enforce(value: Any) -> bool:
    return isinstance(value, str) and value.strip().lower() == "enforce"


def _kyverno_namespaces(block: Any) -> set[str]:
    """Namespaces named in a Kyverno ``match``/``exclude`` block, across the
    ``any``/``all`` conditions and the legacy flat ``resources`` form."""
    out: set[str] = set()
    if not isinstance(block, dict):
        return out
    conditions: list[dict] = []
    for key in ("any", "all"):
        seq = block.get(key)
        if isinstance(seq, list):
            conditions.extend(c for c in seq if isinstance(c, dict))
    if "resources" in block:  # legacy flat form
        conditions.append(block)
    for cond in conditions:
        res = cond.get("resources")
        if isinstance(res, dict):
            ns = res.get("namespaces")
            if isinstance(ns, list):
                out.update(str(n) for n in ns if isinstance(n, str))
    return out


def _kyverno_has_namespace_selector(block: Any) -> bool:
    """True if a match block restricts by ``namespaceSelector`` (label-based).
    Bastion cannot resolve labels to concrete namespaces, so such a rule is
    treated as restricted-to-an-unknown-set — it never establishes cluster-wide
    coverage, which keeps E2 firing where coverage is unproven (the safe side)."""
    if not isinstance(block, dict):
        return False
    conditions: list[dict] = []
    for key in ("any", "all"):
        seq = block.get(key)
        if isinstance(seq, list):
            conditions.extend(c for c in seq if isinstance(c, dict))
    if "resources" in block:
        conditions.append(block)
    return any(
        isinstance(c.get("resources"), dict) and "namespaceSelector" in c["resources"]
        for c in conditions
    )


def _parse_kyverno(doc: LoadedDocument, spec: dict) -> AdmissionPolicy:
    """A Kyverno (Cluster)Policy blocks only in ``Enforce`` mode with a validate
    rule that references pod security. Default mode is Audit, so an unspecified
    action does not silence E2. A ClusterPolicy's rules may narrow coverage with
    ``match``/``exclude`` namespaces, which is honoured; a ``namespaceSelector``
    (label-based) cannot be resolved offline, so it does not widen coverage."""
    rules = spec.get("rules")
    rules = rules if isinstance(rules, list) else []
    top_enforce = _is_enforce(spec.get("validationFailureAction"))  # deprecated top-level
    policy_enforcing = False
    policy_pod_security = False
    covered: set[str] = set()  # match namespaces of enforcing pod-security rules
    excluded: set[str] = set()
    cluster_wide_ps = False  # an enforcing pod-security rule with no namespace restriction
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        validate = rule.get("validate")
        if not isinstance(validate, dict):
            continue  # only a validate rule blocks admission
        rule_enforce = (
            top_enforce
            or _is_enforce(validate.get("failureAction"))  # Kyverno 1.10+ per-rule
            or _is_enforce(rule.get("failureAction"))
        )
        rule_ps = _has_pod_security(_pod_security_blob([validate]))
        policy_enforcing = policy_enforcing or rule_enforce
        policy_pod_security = policy_pod_security or rule_ps
        if rule_enforce and rule_ps:
            match = rule.get("match")
            excluded |= _kyverno_namespaces(rule.get("exclude"))
            match_ns = _kyverno_namespaces(match)
            if match_ns:
                covered |= match_ns
            elif not _kyverno_has_namespace_selector(match):
                cluster_wide_ps = True  # no namespace restriction at all
    covered -= excluded
    namespaces: frozenset[str] | None
    if doc.kind == "Policy":
        namespaces = frozenset({doc.namespace or "default"})
        excluded_ns: frozenset[str] = frozenset()
    elif cluster_wide_ps:
        namespaces = None  # cluster-wide, minus any explicit excludes
        excluded_ns = frozenset(excluded)
    else:
        namespaces = frozenset(covered)  # limited to matched namespaces (may be empty)
        excluded_ns = frozenset()
    return AdmissionPolicy(
        doc.kind, doc.name, policy_enforcing, policy_pod_security, namespaces,
        "enforce" if policy_enforcing else "audit/warn (or unspecified)",
        excluded_ns,
    )


def _parse_gatekeeper(doc: LoadedDocument, spec: dict) -> AdmissionPolicy:
    """A Gatekeeper Constraint denies by default; ``dryrun``/``warn`` do not.
    Pod-security relevance comes from the constraint kind (K8sPSP...) or its
    parameters."""
    action = spec.get("enforcementAction")
    enforcing = not isinstance(action, str) or action.strip().lower() == "deny"
    norm_kind = _norm(doc.kind)
    pod_security = (
        "psp" in norm_kind
        or "podsecurity" in norm_kind
        or _has_pod_security(norm_kind)
        or _has_pod_security(_pod_security_blob([spec]))
    )
    raw_match = spec.get("match")
    match = raw_match if isinstance(raw_match, dict) else {}
    ns = match.get("namespaces")
    namespaces: frozenset[str] | None = (
        frozenset(str(n) for n in ns) if isinstance(ns, list) and ns else None
    )
    excl = match.get("excludedNamespaces")
    excluded_ns = (
        frozenset(str(n) for n in excl) if isinstance(excl, list) and excl else frozenset()
    )
    mode = f"enforcementAction={action}" if isinstance(action, str) else "deny (default)"
    return AdmissionPolicy(
        doc.kind, doc.name, enforcing, pod_security, namespaces, mode, excluded_ns
    )


def _parse_admission_policy(doc: LoadedDocument) -> AdmissionPolicy | None:
    body = doc.body if isinstance(doc.body, dict) else {}
    spec = body.get("spec")
    spec = spec if isinstance(spec, dict) else {}
    if doc.kind in KYVERNO_KINDS and "kyverno" in doc.api_version.lower():
        return _parse_kyverno(doc, spec)
    if doc.api_version.startswith(GATEKEEPER_CONSTRAINT_GROUP):
        return _parse_gatekeeper(doc, spec)
    if doc.kind in ADMISSION_PRESENT_KINDS:
        return AdmissionPolicy(
            doc.kind,
            doc.name,
            enforcing=False,  # cannot be proven from the manifest alone
            pod_security=_has_pod_security(_pod_security_blob([body])),
            namespaces=None,
            mode="present; enforcement not provable from manifest",
        )
    return None


def detect_admission_enforcement(documents: Sequence[LoadedDocument]) -> AdmissionEnforcement:
    """Find PodSecurity labels and admission policies, parsing each policy's mode
    and target so only a policy that *provably* blocks a privileged pod counts.

    Bastion cannot see a cluster's real admission chain, so absence of provable
    enforcement here is reported as an *assumption*, never as a fact.
    """
    enforcing: set[str] = set()
    policies: list[AdmissionPolicy] = []
    for doc in documents:
        if doc.kind == "Namespace":
            level = doc.labels.get(POD_SECURITY_ENFORCE_LABEL)
            if level and level.lower() in RESTRICTIVE_LEVELS:
                enforcing.add(doc.name)
            continue
        policy = _parse_admission_policy(doc)
        if policy is not None:
            policies.append(policy)
    policies.sort(key=lambda p: (p.kind, p.name))
    return AdmissionEnforcement(frozenset(enforcing), tuple(policies))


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
