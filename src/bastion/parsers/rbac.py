"""RBAC parsing and resolution - where correctness actually lives.

The subtle parts, each of which has a dedicated unit test:

* **Scope.** A ``RoleBinding`` in namespace *N* grants its role's rules *inside N
  only*, and that is true whether the ``roleRef`` names a ``Role`` or a
  ``ClusterRole``. Only a ``ClusterRoleBinding`` grants cluster-wide.
* **Wildcards.** ``*`` in ``verbs``/``resources``/``apiGroups`` matches
  everything. ``pods`` does **not** match ``pods/exec`` - subresources are
  distinct resources, and getting that wrong invents escalation paths that do
  not exist.
* **resourceNames.** A rule narrowed to specific object names is genuinely
  narrower, and the escalation rules must honour it or they over-report.
* **Aggregation.** ``aggregationRule`` unions in rules from matching
  ClusterRoles - but only from ClusterRoles present in the provided manifests,
  which is stated as an assumption in every report.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from bastion.core.models import Evidence, NodeRef
from bastion.parsers.loader import LoadedDocument, index_line, line_of

CORE_GROUP = ""
WILDCARD = "*"

#: Namespaces whose contents are cluster infrastructure rather than workload.
SYSTEM_NAMESPACES = frozenset({"kube-system", "kube-public", "kube-node-lease"})

#: Built-in ClusterRole that is exactly cluster-admin.
CLUSTER_ADMIN_ROLE = "cluster-admin"

#: Subjects that represent unauthenticated or anonymous access.
ANONYMOUS_SUBJECTS = frozenset({"system:anonymous", "system:unauthenticated"})

#: Built-in roles it is normal (and safe) for anonymous subjects to hold.
DISCOVERY_ROLES = frozenset({"system:public-info-viewer", "system:discovery"})

#: Resources that exist outside any namespace.
#:
#: A RoleBinding can name a ClusterRole containing rules about these, and it is
#: a common way to write RBAC, but the resulting grant is *inert*: the API server
#: only applies a namespaced binding to namespaced resources. Treating such a
#: grant as real is how a static analyser invents escalation paths that cannot
#: happen, so :meth:`Grant.matches` refuses them.
CLUSTER_SCOPED_RESOURCES: frozenset[str] = frozenset(
    {
        "nodes",
        "nodes/proxy",
        "nodes/status",
        "nodes/metrics",
        "nodes/stats",
        "nodes/log",
        "persistentvolumes",
        "namespaces",
        "namespaces/status",
        "namespaces/finalize",
        "clusterroles",
        "clusterrolebindings",
        "certificatesigningrequests",
        "certificatesigningrequests/approval",
        "certificatesigningrequests/status",
        "signers",
        "mutatingwebhookconfigurations",
        "validatingwebhookconfigurations",
        "validatingadmissionpolicies",
        "validatingadmissionpolicybindings",
        "customresourcedefinitions",
        "apiservices",
        "storageclasses",
        "volumeattachments",
        "csidrivers",
        "csinodes",
        "priorityclasses",
        "runtimeclasses",
        "ingressclasses",
        "podsecuritypolicies",
        # Impersonating a user or a group is not a namespaced operation;
        # impersonating a ServiceAccount is, so it is deliberately absent here.
        "users",
        "groups",
    }
)

#: Workload controller resources whose podSpec a subject can supply.
POD_CONTROLLER_RESOURCES = frozenset(
    {
        "deployments",
        "statefulsets",
        "daemonsets",
        "replicasets",
        "replicationcontrollers",
        "jobs",
        "cronjobs",
    }
)


# --------------------------------------------------------------------------
# Value objects
# --------------------------------------------------------------------------


def _str_list(value: object) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, (list, tuple)):
        return tuple(str(v) for v in value)
    return ()


@dataclass(frozen=True)
class PolicyRule:
    """One entry in a Role's or ClusterRole's ``rules`` list."""

    api_groups: tuple[str, ...] = ()
    resources: tuple[str, ...] = ()
    verbs: tuple[str, ...] = ()
    resource_names: tuple[str, ...] = ()
    non_resource_urls: tuple[str, ...] = ()
    line: int = 1

    @staticmethod
    def from_mapping(raw: object, line: int) -> PolicyRule:
        if not isinstance(raw, dict):
            return PolicyRule(line=line)
        return PolicyRule(
            api_groups=_str_list(raw.get("apiGroups")),
            resources=_str_list(raw.get("resources")),
            verbs=_str_list(raw.get("verbs")),
            resource_names=_str_list(raw.get("resourceNames")),
            non_resource_urls=_str_list(raw.get("nonResourceURLs")),
            line=line,
        )

    # -- matching ---------------------------------------------------------

    def matches_verb(self, verb: str) -> bool:
        return WILDCARD in self.verbs or verb in self.verbs

    def matches_resource(self, resource: str) -> bool:
        for pattern in self.resources:
            if pattern in (WILDCARD, resource):
                return True
            # Not standard Kubernetes, but some generators emit `pods/*`.
            # Honouring it is strictly safer than ignoring it.
            if pattern.endswith("/*") and resource.startswith(pattern[:-1]):
                return True
        return False

    def matches_api_group(self, api_group: str) -> bool:
        if not self.api_groups:
            # A rule with no apiGroups grants nothing on resources; only
            # nonResourceURLs rules legitimately omit it.
            return False
        return WILDCARD in self.api_groups or api_group in self.api_groups

    def matches(self, verb: str, resource: str, api_group: str = CORE_GROUP) -> bool:
        return (
            self.matches_verb(verb)
            and self.matches_resource(resource)
            and self.matches_api_group(api_group)
        )

    @property
    def is_narrowed(self) -> bool:
        """True when ``resourceNames`` restricts this rule to named objects."""
        return bool(self.resource_names)

    @property
    def has_wildcard_verb(self) -> bool:
        return WILDCARD in self.verbs

    @property
    def has_wildcard_resource(self) -> bool:
        return WILDCARD in self.resources

    def describe(self) -> str:
        verbs = ",".join(self.verbs) or "-"
        resources = ",".join(self.resources) or "-"
        groups = ",".join(g or '""' for g in self.api_groups) or "-"
        text = f"verbs=[{verbs}] resources=[{resources}] apiGroups=[{groups}]"
        if self.resource_names:
            text += f" resourceNames=[{','.join(self.resource_names)}]"
        return text


@dataclass(frozen=True)
class SubjectRef:
    """A ServiceAccount, User or Group named by a binding."""

    kind: str
    name: str
    namespace: str | None = None

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.kind, self.namespace or "", self.name)

    @property
    def is_system(self) -> bool:
        if self.name.startswith("system:"):
            return True
        return self.kind == "ServiceAccount" and (self.namespace or "") in SYSTEM_NAMESPACES

    @property
    def is_anonymous(self) -> bool:
        return self.name in ANONYMOUS_SUBJECTS

    def to_node(self) -> NodeRef:
        if self.kind == "ServiceAccount":
            return NodeRef.service_account(self.name, self.namespace or "default")
        if self.kind == "Group":
            return NodeRef.group(self.name)
        return NodeRef.user(self.name)

    def label(self) -> str:
        if self.kind == "ServiceAccount":
            return f"ServiceAccount {self.namespace or 'default'}/{self.name}"
        return f"{self.kind} {self.name}"


@dataclass
class RoleDef:
    """A Role or ClusterRole."""

    name: str
    namespace: str | None  # None => ClusterRole
    rules: tuple[PolicyRule, ...]
    evidence: Evidence
    is_cluster_role: bool
    labels: dict[str, str] = field(default_factory=dict)
    aggregation_selectors: tuple[dict[str, str], ...] = ()
    #: Rules pulled in by an ``aggregationRule``, kept separate for reporting.
    aggregated_rules: tuple[PolicyRule, ...] = ()

    @property
    def kind(self) -> str:
        return "ClusterRole" if self.is_cluster_role else "Role"

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.kind, "" if self.is_cluster_role else (self.namespace or ""), self.name)

    @property
    def all_rules(self) -> tuple[PolicyRule, ...]:
        return self.rules + self.aggregated_rules

    @property
    def is_system(self) -> bool:
        return self.name.startswith("system:")

    def to_node(self) -> NodeRef:
        return NodeRef.role(self.name, self.namespace, self.is_cluster_role)

    def grants_everything(self) -> bool:
        """True when this role is cluster-admin in all but name."""
        return any(
            rule.has_wildcard_verb and rule.has_wildcard_resource and WILDCARD in rule.api_groups
            for rule in self.all_rules
        )


@dataclass
class BindingDef:
    """A RoleBinding or ClusterRoleBinding."""

    name: str
    namespace: str | None  # None => ClusterRoleBinding
    role_kind: str
    role_name: str
    subjects: tuple[SubjectRef, ...]
    evidence: Evidence
    is_cluster_binding: bool

    @property
    def kind(self) -> str:
        return "ClusterRoleBinding" if self.is_cluster_binding else "RoleBinding"

    @property
    def scope(self) -> str | None:
        """Namespace the granted rules apply in; None means cluster-wide."""
        return None if self.is_cluster_binding else self.namespace


@dataclass
class ServiceAccountDef:
    """A ServiceAccount, real or implied."""

    name: str
    namespace: str
    evidence: Evidence
    automount_token: bool | None = None
    #: True for the ``default`` ServiceAccount Kubernetes creates in every
    #: namespace, which is not usually present in a manifest set but always
    #: exists in the cluster.
    synthetic: bool = False

    def to_node(self) -> NodeRef:
        return NodeRef.service_account(self.name, self.namespace)

    def to_ref(self) -> SubjectRef:
        return SubjectRef("ServiceAccount", self.name, self.namespace)

    @property
    def is_system(self) -> bool:
        return self.namespace in SYSTEM_NAMESPACES


@dataclass(frozen=True)
class Grant:
    """One PolicyRule, granted to one subject, in one scope.

    This is the flattened form the escalation rules query. ``namespace`` is the
    namespace the permission applies in; ``None`` means cluster-wide.
    """

    subject: SubjectRef
    namespace: str | None
    rule: PolicyRule
    role_kind: str
    role_name: str
    binding_kind: str
    binding_name: str
    evidence: Evidence

    @property
    def cluster_wide(self) -> bool:
        return self.namespace is None

    def matches(self, verb: str, resource: str, api_group: str = CORE_GROUP) -> bool:
        """Does this grant actually permit the operation *in its own scope*?

        A namespaced binding never grants access to a cluster-scoped resource,
        however permissive the ClusterRole it references. Enforcing that here
        rather than in each rule means no rule can forget it.
        """
        if self.namespace is not None and resource in CLUSTER_SCOPED_RESOURCES:
            return False
        return self.rule.matches(verb, resource, api_group)

    def scope_label(self) -> str:
        return "cluster-wide" if self.cluster_wide else f"namespace {self.namespace}"

    def provenance(self) -> str:
        return f"{self.role_kind} {self.role_name} via {self.binding_kind} {self.binding_name}"


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------


def parse_policy_rules(doc: LoadedDocument) -> tuple[PolicyRule, ...]:
    raw_rules = doc.body.get("rules")
    if not isinstance(raw_rules, list):
        return ()
    fallback = line_of(doc.body, "rules") or doc.line
    return tuple(
        PolicyRule.from_mapping(raw, index_line(raw_rules, i, fallback))
        for i, raw in enumerate(raw_rules)
    )


def parse_role(doc: LoadedDocument) -> RoleDef:
    is_cluster_role = doc.kind == "ClusterRole"
    aggregation = doc.body.get("aggregationRule")
    selectors: list[dict[str, str]] = []
    if isinstance(aggregation, dict):
        for selector in aggregation.get("clusterRoleSelectors") or []:
            if isinstance(selector, dict):
                match_labels = selector.get("matchLabels")
                if isinstance(match_labels, dict):
                    selectors.append({str(k): str(v) for k, v in match_labels.items()})
    return RoleDef(
        name=doc.name,
        namespace=None if is_cluster_role else (doc.namespace or "default"),
        rules=parse_policy_rules(doc),
        evidence=doc.evidence,
        is_cluster_role=is_cluster_role,
        labels=doc.labels,
        aggregation_selectors=tuple(selectors),
    )


def parse_subjects(doc: LoadedDocument) -> tuple[SubjectRef, ...]:
    raw = doc.body.get("subjects")
    if not isinstance(raw, list):
        return ()
    subjects: list[SubjectRef] = []
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        kind = str(entry.get("kind", "")).strip()
        name = str(entry.get("name", "")).strip()
        if not kind or not name:
            continue
        namespace_raw = entry.get("namespace")
        namespace = str(namespace_raw) if namespace_raw else None
        if kind == "ServiceAccount" and namespace is None:
            namespace = doc.namespace or "default"
        subjects.append(SubjectRef(kind, name, namespace))
    return tuple(subjects)


def parse_binding(doc: LoadedDocument) -> BindingDef:
    is_cluster_binding = doc.kind == "ClusterRoleBinding"
    role_ref = doc.body.get("roleRef")
    role_ref = role_ref if isinstance(role_ref, dict) else {}
    return BindingDef(
        name=doc.name,
        namespace=None if is_cluster_binding else (doc.namespace or "default"),
        role_kind=str(role_ref.get("kind", "")) or "ClusterRole",
        role_name=str(role_ref.get("name", "")),
        subjects=parse_subjects(doc),
        evidence=doc.evidence,
        is_cluster_binding=is_cluster_binding,
    )


def parse_service_account(doc: LoadedDocument) -> ServiceAccountDef:
    automount = doc.body.get("automountServiceAccountToken")
    return ServiceAccountDef(
        name=doc.name,
        namespace=doc.namespace or "default",
        evidence=doc.evidence,
        automount_token=bool(automount) if isinstance(automount, bool) else None,
    )


# --------------------------------------------------------------------------
# The resolved index
# --------------------------------------------------------------------------


@dataclass
class RBACIndex:
    """Parsed RBAC, resolved into flat :class:`Grant` records."""

    roles: dict[tuple[str, str, str], RoleDef] = field(default_factory=dict)
    bindings: list[BindingDef] = field(default_factory=list)
    service_accounts: dict[tuple[str, str], ServiceAccountDef] = field(default_factory=dict)
    grants: list[Grant] = field(default_factory=list)
    namespaces: set[str] = field(default_factory=set)
    #: Bindings whose roleRef or subject does not resolve - rule H4.
    dangling: list[tuple[BindingDef, str]] = field(default_factory=list)
    #: Secrets of type kubernetes.io/service-account-token, mapping to their SA.
    sa_token_secrets: dict[tuple[str, str], str] = field(default_factory=dict)

    # -- lookups ----------------------------------------------------------

    def role(self, kind: str, name: str, namespace: str | None) -> RoleDef | None:
        if kind == "ClusterRole":
            return self.roles.get(("ClusterRole", "", name))
        return self.roles.get(("Role", namespace or "", name))

    def subjects(self, include_system: bool = False) -> list[SubjectRef]:
        seen: dict[tuple[str, str, str], SubjectRef] = {}
        for grant in self.grants:
            seen.setdefault(grant.subject.key, grant.subject)
        for sa in self.service_accounts.values():
            ref = sa.to_ref()
            seen.setdefault(ref.key, ref)
        subjects = list(seen.values())
        if not include_system:
            subjects = [s for s in subjects if not s.is_system]
        return sorted(subjects, key=lambda s: s.key)

    def service_accounts_in(self, namespace: str) -> list[ServiceAccountDef]:
        return sorted(
            (sa for (ns, _), sa in self.service_accounts.items() if ns == namespace),
            key=lambda sa: sa.name,
        )

    def all_service_accounts(self, include_system: bool = False) -> list[ServiceAccountDef]:
        accounts = sorted(self.service_accounts.values(), key=lambda sa: (sa.namespace, sa.name))
        if not include_system:
            accounts = [sa for sa in accounts if not sa.is_system]
        return accounts

    def grants_for(self, subject: SubjectRef) -> list[Grant]:
        return [g for g in self.grants if g.subject.key == subject.key]

    def matching_grants(
        self,
        verbs: Iterable[str],
        resources: Iterable[str],
        api_groups: Iterable[str] = (CORE_GROUP,),
        include_system: bool = False,
        namespaces: Sequence[str] | None = None,
    ) -> list[Grant]:
        """Every grant that permits any (verb, resource, apiGroup) combination.

        Deterministically ordered by subject then evidence location.
        """
        verbs = tuple(verbs)
        resources = tuple(resources)
        api_groups = tuple(api_groups)
        matched: list[Grant] = []
        for grant in self.grants:
            if not include_system and grant.subject.is_system:
                continue
            if namespaces and grant.namespace is not None and grant.namespace not in namespaces:
                continue
            if any(
                grant.matches(verb, resource, group)
                for verb in verbs
                for resource in resources
                for group in api_groups
            ):
                matched.append(grant)
        matched.sort(
            key=lambda g: (
                g.subject.key,
                g.namespace or "",
                g.evidence.file,
                g.evidence.line,
                g.role_name,
            )
        )
        return matched

    def scope_namespaces(self, grant: Grant) -> list[str]:
        """Namespaces a grant reaches: its own, or all known ones if cluster-wide."""
        if grant.namespace is not None:
            return [grant.namespace]
        return sorted(self.namespaces)


def build_rbac_index(
    documents: Sequence[LoadedDocument],
    extra_namespaces: Iterable[str] = (),
) -> RBACIndex:
    """Parse RBAC documents and resolve every binding into flat grants."""
    index = RBACIndex()

    for doc in documents:
        if doc.namespace:
            index.namespaces.add(doc.namespace)
    index.namespaces.update(extra_namespaces)

    for doc in documents:
        if doc.kind == "Namespace":
            index.namespaces.add(doc.name)
        elif doc.kind in ("Role", "ClusterRole"):
            role = parse_role(doc)
            key = (
                ("ClusterRole", "", role.name)
                if role.is_cluster_role
                else ("Role", role.namespace or "", role.name)
            )
            index.roles[key] = role
        elif doc.kind in ("RoleBinding", "ClusterRoleBinding"):
            index.bindings.append(parse_binding(doc))
        elif doc.kind == "ServiceAccount":
            sa = parse_service_account(doc)
            index.service_accounts[(sa.namespace, sa.name)] = sa
        elif doc.kind == "Secret":
            _record_sa_token_secret(doc, index)

    _resolve_aggregation(index)
    _synthesise_default_service_accounts(index)
    _resolve_bindings(index)
    index.grants.sort(
        key=lambda g: (
            g.subject.key,
            g.namespace or "",
            g.role_kind,
            g.role_name,
            g.evidence.file,
            g.evidence.line,
            g.rule.line,
        )
    )
    return index


def _record_sa_token_secret(doc: LoadedDocument, index: RBACIndex) -> None:
    if str(doc.body.get("type", "")) != "kubernetes.io/service-account-token":
        return
    metadata = doc.body.get("metadata")
    annotations = metadata.get("annotations") if isinstance(metadata, dict) else None
    sa_name = ""
    if isinstance(annotations, dict):
        sa_name = str(annotations.get("kubernetes.io/service-account.name", ""))
    if sa_name:
        index.sa_token_secrets[(doc.namespace or "default", doc.name)] = sa_name


def _resolve_aggregation(index: RBACIndex) -> None:
    """Union rules from ClusterRoles matching an aggregationRule's selectors.

    Resolved only from ClusterRoles present in the input - stated as an
    assumption in every report, because in a live cluster the controller sees
    ClusterRoles Bastion cannot.
    """
    cluster_roles = [r for r in index.roles.values() if r.is_cluster_role]
    for role in cluster_roles:
        if not role.aggregation_selectors:
            continue
        collected: list[PolicyRule] = []
        for candidate in sorted(cluster_roles, key=lambda r: r.name):
            if candidate.name == role.name or not candidate.labels:
                continue
            for selector in role.aggregation_selectors:
                if all(candidate.labels.get(k) == v for k, v in selector.items()):
                    collected.extend(candidate.rules)
                    break
        role.aggregated_rules = tuple(collected)


def _synthesise_default_service_accounts(index: RBACIndex) -> None:
    """Every namespace has a ``default`` ServiceAccount, declared or not."""
    for namespace in sorted(index.namespaces):
        key = (namespace, "default")
        if key in index.service_accounts:
            continue
        index.service_accounts[key] = ServiceAccountDef(
            name="default",
            namespace=namespace,
            evidence=Evidence(
                file="<implied>",
                line=1,
                resource_ref=f"ServiceAccount/{namespace}/default",
            ),
            synthetic=True,
        )


def _resolve_bindings(index: RBACIndex) -> None:
    for binding in sorted(
        index.bindings, key=lambda b: (b.evidence.file, b.evidence.line, b.name)
    ):
        # Checked before the lookup: the combination is invalid regardless of
        # whether the named Role happens to exist somewhere.
        if binding.is_cluster_binding and binding.role_kind == "Role":
            # Kubernetes rejects this; a manifest containing it is dead config.
            index.dangling.append(
                (binding, "a ClusterRoleBinding cannot reference a namespaced Role")
            )
            continue
        role = index.role(binding.role_kind, binding.role_name, binding.namespace)
        if role is None:
            index.dangling.append(
                (
                    binding,
                    f"roleRef {binding.role_kind}/{binding.role_name} is not defined in the "
                    "scanned manifests",
                )
            )
            continue
        if not binding.subjects:
            index.dangling.append((binding, "binding has no subjects"))
            continue

        scope = binding.scope
        for subject in binding.subjects:
            for rule in role.all_rules:
                index.grants.append(
                    Grant(
                        subject=subject,
                        namespace=scope,
                        rule=rule,
                        role_kind=role.kind,
                        role_name=role.name,
                        binding_kind=binding.kind,
                        binding_name=binding.name,
                        evidence=binding.evidence,
                    )
                )


def is_cluster_admin_role(role: RoleDef) -> bool:
    """cluster-admin by name, or by granting ``*`` on ``*`` in ``*``."""
    return (role.is_cluster_role and role.name == CLUSTER_ADMIN_ROLE) or role.grants_everything()
