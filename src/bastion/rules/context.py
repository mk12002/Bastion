"""The shared analysis context every rule receives.

One object holds the parsed resources, the graph under construction, the scan
options and a set of pre-built indices. Rules read from it and append edges and
findings to it; they never re-parse and never reach outside it.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from bastion.core.graph import PrivilegeGraph
from bastion.core.models import Edge, Finding, NodeRef
from bastion.parsers.loader import LoadedDocument
from bastion.parsers.network import (
    AdmissionEnforcement,
    NetworkCoverage,
    NetworkPolicyDef,
)
from bastion.parsers.rbac import Grant, RBACIndex, SubjectRef
from bastion.parsers.workloads import WorkloadDef


@dataclass(frozen=True)
class AnalysisOptions:
    """Scan-time knobs. All defaults are the CLI defaults."""

    #: ``--ignore-system`` is on by default, i.e. system subjects are excluded.
    include_system: bool = False
    #: Empty means every namespace.
    namespaces: tuple[str, ...] = ()
    max_depth: int = 6
    alternates: int = 2
    #: Cap on derived edges from one grant. A ``create pods`` grant in a
    #: namespace with 400 ServiceAccounts should not add 400 edges; the shortest
    #: path is what matters and the finding records the full count.
    fan_out_cap: int = 25

    def in_scope(self, namespace: str | None) -> bool:
        if not self.namespaces:
            return True
        if namespace is None:
            return True  # cluster-scoped resources are always in scope
        return namespace in self.namespaces


@dataclass
class AnalysisContext:
    """Everything a rule needs, and nothing it does not."""

    graph: PrivilegeGraph
    rbac: RBACIndex
    workloads: list[WorkloadDef]
    policies: list[NetworkPolicyDef]
    coverage: NetworkCoverage
    admission: AdmissionEnforcement
    documents: list[LoadedDocument]
    options: AnalysisOptions = field(default_factory=AnalysisOptions)
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    # -- derived indices, built once in __post_init__ ----------------------
    workloads_by_namespace: dict[str, list[WorkloadDef]] = field(default_factory=dict)
    workloads_by_sa: dict[str, list[WorkloadDef]] = field(default_factory=dict)
    sa_of_workload: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for workload in self.workloads:
            self.workloads_by_namespace.setdefault(workload.namespace, []).append(workload)
            sa_node = workload.service_account_node()
            self.workloads_by_sa.setdefault(sa_node.id, []).append(workload)
            self.sa_of_workload[workload.to_node().id] = sa_node.id
        for bucket in self.workloads_by_namespace.values():
            bucket.sort(key=lambda w: (w.kind, w.name))
        for bucket in self.workloads_by_sa.values():
            bucket.sort(key=lambda w: (w.namespace, w.kind, w.name))

    # -- helpers -----------------------------------------------------------

    def add_edge(self, edge: Edge) -> bool:
        return self.graph.add_edge(edge)

    def add_finding(self, finding: Finding) -> None:
        self.findings.append(finding)

    def scoped_namespaces(self, grant: Grant) -> list[str]:
        """Namespaces a grant reaches, filtered by ``--namespace``."""
        namespaces = self.rbac.scope_namespaces(grant)
        if self.options.namespaces:
            namespaces = [ns for ns in namespaces if ns in self.options.namespaces]
        return namespaces

    def subject_in_scope(self, subject: SubjectRef) -> bool:
        if not self.options.include_system and subject.is_system:
            return False
        if subject.kind == "ServiceAccount":
            return self.options.in_scope(subject.namespace)
        return True

    def grant_in_scope(self, grant: Grant) -> bool:
        if not self.subject_in_scope(grant.subject):
            return False
        return grant.namespace is None or self.options.in_scope(grant.namespace)

    def matching_grants(
        self,
        verbs: Iterable[str],
        resources: Iterable[str],
        api_groups: Iterable[str] = ("",),
    ) -> list[Grant]:
        """In-scope grants permitting any of the given (verb, resource, group)."""
        return [
            g
            for g in self.rbac.matching_grants(
                verbs, resources, api_groups, include_system=self.options.include_system
            )
            if self.grant_in_scope(g)
        ]

    def service_accounts_in(self, namespace: str) -> list[NodeRef]:
        accounts = self.rbac.service_accounts_in(namespace)
        if not self.options.include_system:
            accounts = [sa for sa in accounts if not sa.is_system]
        return [sa.to_node() for sa in accounts]

    def workloads_in(self, namespace: str) -> list[WorkloadDef]:
        return self.workloads_by_namespace.get(namespace, [])

    def cap(self, items: Sequence[object]) -> tuple[Sequence[object], int]:
        """Apply the fan-out cap, returning the kept slice and the total count."""
        total = len(items)
        return items[: self.options.fan_out_cap], total

    def source_subjects(self) -> list[NodeRef]:
        """Every subject worth starting a path search from."""
        nodes: dict[str, NodeRef] = {}
        for subject in self.rbac.subjects(include_system=self.options.include_system):
            if not self.subject_in_scope(subject):
                continue
            node = subject.to_node()
            nodes[node.id] = node
        for sa in self.rbac.all_service_accounts(include_system=self.options.include_system):
            if not self.options.in_scope(sa.namespace):
                continue
            node = sa.to_node()
            nodes[node.id] = node
        return sorted(nodes.values(), key=lambda n: n.sort_key)
