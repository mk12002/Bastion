"""Orchestration: files -> parsed model -> graph -> rules -> paths -> report.

The engine is deliberately the only place that knows the order of operations,
and both ``bastion scan`` and ``bastion paths`` go through it. A second path
implementation would eventually disagree with the first, and the whole value of
the tool rests on the graph and the report describing the same cluster.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path as FsPath

from bastion import __version__
from bastion.core.graph import (
    PrivilegeGraph,
    TerminalPredicate,
    is_critical_terminal,
)
from bastion.core.models import NodeRef, NodeType, Path, Report, ScanStats
from bastion.core.risk import assess_report
from bastion.parsers import loader, network, rbac, workloads
from bastion.rules import escalation, hygiene, isolation, podsec
from bastion.rules.context import AnalysisContext, AnalysisOptions


@dataclass
class ScanOptions:
    """Everything ``bastion scan`` can be told to do."""

    target: FsPath
    analysis: AnalysisOptions = field(default_factory=AnalysisOptions)
    respect_gitignore: bool = True
    #: Overridden in tests to make output byte-comparable across runs.
    timestamp: str | None = None


@dataclass
class ScanResult:
    """The report plus the artefacts that produced it, for the paths command."""

    report: Report
    graph: PrivilegeGraph
    context: AnalysisContext


def _utc_timestamp() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def scan(options: ScanOptions) -> ScanResult:
    """Run a full analysis. This is the only entry point that matters."""
    target = options.target.resolve()
    root = target if target.is_dir() else target.parent

    files = loader.discover_manifests(target, respect_gitignore=options.respect_gitignore)
    loaded = loader.load_documents(files, root)

    documents = loaded.documents
    parsed_workloads = workloads.parse_workloads(documents)
    extra_namespaces = {w.namespace for w in parsed_workloads}
    rbac_index = rbac.build_rbac_index(documents, extra_namespaces=extra_namespaces)
    policies = network.parse_network_policies(documents)
    coverage = network.policy_coverage(policies, parsed_workloads)
    admission = network.detect_admission_enforcement(documents)

    graph = PrivilegeGraph()
    context = AnalysisContext(
        graph=graph,
        rbac=rbac_index,
        workloads=parsed_workloads,
        policies=policies,
        coverage=coverage,
        admission=admission,
        documents=documents,
        options=options.analysis,
    )

    # Seed the graph with every in-scope subject, so a subject with no
    # escalation at all still appears in the node inventory.
    for subject_node in context.source_subjects():
        graph.add_node(subject_node)

    escalation.derive_all(context)
    podsec.derive_all(context)
    isolation.derive_all(context)
    hygiene.derive_all(context)

    paths = graph.paths_to_terminals(
        context.source_subjects(),
        is_critical_terminal,
        max_depth=options.analysis.max_depth,
        alternates=options.analysis.alternates,
    )

    stats = ScanStats(
        files_scanned=loaded.files_scanned,
        documents_parsed=len(documents),
        documents_failed=loaded.documents_failed,
        resources_by_kind=_count_kinds(documents),
        unknown_kinds=_count_unknown_kinds(documents),
        nodes=graph.node_count,
        edges=graph.edge_count,
        traversal_truncated=graph.truncated,
    )

    report = Report(
        target=_display_target(options.target),
        version=__version__,
        timestamp=options.timestamp or _utc_timestamp(),
        findings=list(loaded.findings) + list(context.findings),
        paths=paths,
        stats=stats,
        warnings=list(loaded.warnings),
        max_depth=options.analysis.max_depth,
    )
    if graph.truncated:
        report.warnings.append(
            "Path search hit its expansion budget and was truncated. Reported paths are still "
            "correct; some longer alternates may be missing. Lower --max-depth for a complete "
            "search of a smaller neighbourhood."
        )

    assess_report(
        report,
        sa_of_workload=context.sa_of_workload,
        admin_equivalent=admin_equivalent_subjects(graph),
    )
    return ScanResult(report=report, graph=graph, context=context)


def admin_equivalent_subjects(graph: PrivilegeGraph) -> set[str]:
    """Node ids of subjects that already hold cluster-admin.

    Identified by the edge rule H2 emits when a subject is bound to a role
    granting every verb on every resource. Such a subject cannot escalate,
    because there is nowhere above it - and the risk model demotes escalation
    findings on it so they stop burying the binding that granted it.
    """
    return {
        edge.source.id
        for edge in graph.edges()
        if edge.rule_id == "H2" and edge.target.node_type is NodeType.CLUSTER_ADMIN
    }


def query_paths(
    result: ScanResult,
    source: str | None,
    terminal: TerminalPredicate,
    max_depth: int | None = None,
    alternates: int | None = None,
) -> list[Path]:
    """Focused path query for ``bastion paths``.

    Runs against the graph the scan already built, so ``paths`` can never
    disagree with ``scan``.
    """
    options = result.context.options
    sources = result.context.source_subjects()
    if source:
        sources = [n for n in sources if _matches_subject(n, source)]
    return result.graph.paths_to_terminals(
        sources,
        terminal,
        max_depth=max_depth if max_depth is not None else options.max_depth,
        alternates=alternates if alternates is not None else options.alternates,
    )


def _matches_subject(node: NodeRef, query: str) -> bool:
    """Match a ``--from`` argument against a subject node.

    Accepts ``name``, ``namespace/name``, ``ServiceAccount/namespace/name`` and
    the full node id, because people type whichever they have to hand.
    """
    query = query.strip()
    candidates = {
        node.id,
        node.name,
        f"{node.namespace}/{node.name}" if node.namespace else node.name,
        f"{node.subkind}/{node.namespace}/{node.name}" if node.namespace else f"{node.subkind}/{node.name}",
        node.label(),
    }
    if node.subkind == "ServiceAccount" and node.namespace:
        candidates.add(f"system:serviceaccount:{node.namespace}:{node.name}")
    return query in candidates


def _count_kinds(documents: list[loader.LoadedDocument]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for doc in documents:
        counts[doc.kind] = counts.get(doc.kind, 0) + 1
    return counts


#: Kinds Bastion reasons about. Everything else is counted and skipped, which is
#: how CRDs and unknown resources stay harmless.
KNOWN_KINDS = frozenset(
    {
        "Role",
        "ClusterRole",
        "RoleBinding",
        "ClusterRoleBinding",
        "ServiceAccount",
        "Namespace",
        "Secret",
        "NetworkPolicy",
    }
    | set(workloads.WORKLOAD_KINDS)
    | set(network.KYVERNO_KINDS)
    | set(network.ADMISSION_PRESENT_KINDS)
)


def _count_unknown_kinds(documents: list[loader.LoadedDocument]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for doc in documents:
        if doc.kind in KNOWN_KINDS:
            continue
        counts[doc.kind] = counts.get(doc.kind, 0) + 1
    return counts


def _display_target(target: FsPath) -> str:
    """A stable, relative-looking target string, so reports diff cleanly."""
    try:
        return target.resolve().relative_to(FsPath.cwd()).as_posix()
    except ValueError:
        return target.as_posix()
