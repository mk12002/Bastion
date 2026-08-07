"""The privilege graph and its deterministic, cycle-safe path finder.

Design decision (recorded because it is expensive to reverse): the graph and its
traversal are implemented **in-house on the standard library**. Two reasons.

1. *Dependency minimalism.* A security tool that people run over their
   infrastructure config should have a tiny dependency surface.
2. *Determinism.* No third-party graph library guarantees stable iteration order
   across versions. Bastion sorts nodes and outgoing edges by an explicit
   composite key **before every expansion**, so path output is byte-stable and
   CI diffs mean something.

Path finding is breadth-first over *simple* paths (a node never repeats within
one path), which makes cycles harmless without a separate cycle detector, and
returns results shortest-first. Expansion is bounded three ways - ``max_depth``,
``max_paths_per_terminal`` and a global expansion budget - so a pathological
manifest set degrades into a truncated-but-honest report rather than a hang.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Iterable, Iterator, Sequence

from bastion.core.models import Edge, NodeRef, NodeType, Path

#: Default maximum number of hops explored from any source.
DEFAULT_MAX_DEPTH = 6

#: Shortest path per (source, terminal) plus this many alternates.
DEFAULT_ALTERNATES = 2

#: Global ceiling on path expansions per source. Prevents combinatorial blowup
#: on very large manifest sets; when hit, the search reports truncation.
DEFAULT_EXPANSION_BUDGET = 50_000

TerminalPredicate = Callable[[NodeRef], bool]


class PrivilegeGraph:
    """A directed multigraph of subjects, roles, workloads and terminals."""

    def __init__(self) -> None:
        self._nodes: dict[str, NodeRef] = {}
        self._out: dict[str, dict[str, Edge]] = {}
        self._in: dict[str, dict[str, Edge]] = {}
        self._sorted_out_cache: dict[str, tuple[Edge, ...]] = {}
        self.truncated = False

    # -- construction ------------------------------------------------------

    def add_node(self, node: NodeRef) -> NodeRef:
        """Insert a node (idempotent) and return it."""
        self._nodes.setdefault(node.id, node)
        self._out.setdefault(node.id, {})
        self._in.setdefault(node.id, {})
        return node

    def add_edge(self, edge: Edge) -> bool:
        """Insert an edge, de-duplicating on :attr:`Edge.key`.

        Returns True if the edge was new. Duplicate keys keep the *first*
        insertion, so repeated derivation is stable rather than order-dependent.
        """
        self.add_node(edge.source)
        self.add_node(edge.target)
        bucket = self._out[edge.source.id]
        if edge.key in bucket:
            return False
        bucket[edge.key] = edge
        self._in[edge.target.id][edge.key] = edge
        self._sorted_out_cache.pop(edge.source.id, None)
        return True

    # -- inspection --------------------------------------------------------

    @property
    def node_count(self) -> int:
        return len(self._nodes)

    @property
    def edge_count(self) -> int:
        return sum(len(b) for b in self._out.values())

    def nodes(self) -> list[NodeRef]:
        """All nodes, in deterministic order."""
        return sorted(self._nodes.values(), key=lambda n: n.sort_key)

    def edges(self) -> list[Edge]:
        """All edges, in deterministic order."""
        return sorted(
            (e for bucket in self._out.values() for e in bucket.values()),
            key=lambda e: (e.source.sort_key, e.sort_key),
        )

    def has_node(self, node: NodeRef) -> bool:
        return node.id in self._nodes

    def get_node(self, node_id: str) -> NodeRef | None:
        return self._nodes.get(node_id)

    def nodes_of_type(self, node_type: NodeType) -> list[NodeRef]:
        return [n for n in self.nodes() if n.node_type is node_type]

    def outgoing(self, node: NodeRef | str, traversable_only: bool = False) -> tuple[Edge, ...]:
        """Outgoing edges, **sorted before expansion**. This is the determinism
        guarantee: traversal never sees insertion order."""
        node_id = node if isinstance(node, str) else node.id
        cached = self._sorted_out_cache.get(node_id)
        if cached is None:
            bucket = self._out.get(node_id, {})
            cached = tuple(sorted(bucket.values(), key=lambda e: e.sort_key))
            self._sorted_out_cache[node_id] = cached
        if traversable_only:
            return tuple(e for e in cached if e.traversable)
        return cached

    def incoming(self, node: NodeRef | str) -> tuple[Edge, ...]:
        node_id = node if isinstance(node, str) else node.id
        bucket = self._in.get(node_id, {})
        return tuple(sorted(bucket.values(), key=lambda e: (e.source.sort_key, e.sort_key)))

    # -- path finding ------------------------------------------------------

    def find_paths(
        self,
        source: NodeRef,
        is_terminal: TerminalPredicate,
        max_depth: int = DEFAULT_MAX_DEPTH,
        alternates: int = DEFAULT_ALTERNATES,
        expansion_budget: int = DEFAULT_EXPANSION_BUDGET,
    ) -> list[Path]:
        """Shortest path per reachable terminal, plus up to ``alternates`` more.

        Breadth-first over simple paths, so results arrive shortest-first and a
        cyclic binding graph terminates by construction. Never enumerates every
        path - that is combinatorial noise, not signal.
        """
        if max_depth <= 0 or source.id not in self._nodes:
            return []

        per_terminal_cap = 1 + max(0, alternates)
        found: dict[str, list[Path]] = {}
        expansions = 0

        # Queue entries: (current node, edges so far, set of node ids on the path)
        queue: deque[tuple[NodeRef, tuple[Edge, ...], frozenset[str]]] = deque()
        queue.append((source, (), frozenset({source.id})))

        while queue:
            node, walked, seen = queue.popleft()
            if len(walked) >= max_depth:
                continue
            for edge in self.outgoing(node, traversable_only=True):
                target = edge.target
                if target.id in seen:
                    # Simple-path constraint: this is the cycle guard.
                    continue
                expansions += 1
                if expansions > expansion_budget:
                    self.truncated = True
                    return _finalise(found)
                extended = walked + (edge,)
                if is_terminal(target):
                    bucket = found.setdefault(target.id, [])
                    if len(bucket) < per_terminal_cap:
                        bucket.append(Path(extended))
                    # A terminal ends the chain; nothing past cluster-admin is
                    # a more interesting finding.
                    continue
                queue.append((target, extended, seen | {target.id}))

        return _finalise(found)

    def paths_to_terminals(
        self,
        sources: Iterable[NodeRef],
        is_terminal: TerminalPredicate,
        max_depth: int = DEFAULT_MAX_DEPTH,
        alternates: int = DEFAULT_ALTERNATES,
        expansion_budget: int = DEFAULT_EXPANSION_BUDGET,
    ) -> list[Path]:
        """The bulk query the engine uses: every source to every terminal."""
        results: list[Path] = []
        for source in sorted(set(sources), key=lambda n: n.sort_key):
            results.extend(
                self.find_paths(
                    source,
                    is_terminal,
                    max_depth=max_depth,
                    alternates=alternates,
                    expansion_budget=expansion_budget,
                )
            )
        results.sort(key=lambda p: p.sort_key)
        return results

    def reachable_from(
        self, source: NodeRef, max_depth: int = DEFAULT_MAX_DEPTH
    ) -> set[str]:
        """Node ids reachable from ``source`` within ``max_depth`` hops."""
        seen: set[str] = set()
        queue: deque[tuple[str, int]] = deque([(source.id, 0)])
        visited_depth: dict[str, int] = {source.id: 0}
        while queue:
            node_id, depth = queue.popleft()
            if depth >= max_depth:
                continue
            for edge in self.outgoing(node_id, traversable_only=True):
                tid = edge.target.id
                seen.add(tid)
                if visited_depth.get(tid, 1 << 30) > depth + 1:
                    visited_depth[tid] = depth + 1
                    queue.append((tid, depth + 1))
        return seen

    def __iter__(self) -> Iterator[NodeRef]:  # pragma: no cover - convenience
        return iter(self.nodes())


def _finalise(found: dict[str, list[Path]]) -> list[Path]:
    """Flatten the per-terminal buckets into one deterministically ordered list."""
    paths: list[Path] = []
    for terminal_id in sorted(found):
        paths.extend(found[terminal_id])
    paths.sort(key=lambda p: p.sort_key)
    return paths


# --------------------------------------------------------------------------
# Terminal predicates
# --------------------------------------------------------------------------


def is_critical_terminal(node: NodeRef) -> bool:
    """Total compromise: cluster-admin, the node, or cluster-wide secret access.

    A *namespaced* secret node is deliberately not a terminal. It is a real step
    - reading a namespace's secrets can yield another identity's token - but
    stopping there would truncate the chain before it reaches the thing a reader
    actually cares about, and would let a narrowly-scoped ``resourceNames`` rule
    masquerade as total compromise.
    """
    if node.node_type in (NodeType.CLUSTER_ADMIN, NodeType.NODE):
        return True
    return node.node_type is NodeType.SECRET and node.namespace is None


#: The default terminal set used by ``bastion scan``.
is_high_value_terminal = is_critical_terminal


def is_any_secret_terminal(node: NodeRef) -> bool:
    """Any secret access, namespaced or not. Used by ``bastion paths --to secrets``."""
    return node.node_type is NodeType.SECRET


def terminal_predicate_for(selector: str) -> TerminalPredicate:
    """Map a ``--to`` CLI selector onto a predicate."""
    selector = selector.strip().lower()
    if selector in ("cluster-admin", "admin", "clusteradmin"):
        return lambda n: n.node_type is NodeType.CLUSTER_ADMIN
    if selector in ("node", "nodes"):
        return lambda n: n.node_type is NodeType.NODE
    if selector in ("secret", "secrets"):
        return is_any_secret_terminal
    if selector in ("any", "all"):
        return lambda n: is_critical_terminal(n) or is_any_secret_terminal(n)
    raise ValueError(
        f"unknown terminal selector {selector!r}; expected one of: "
        "cluster-admin, node, secrets, any"
    )


def describe_terminals(paths: Sequence[Path]) -> dict[str, int]:
    """Count paths per terminal label, for report summaries."""
    counts: dict[str, int] = {}
    for p in paths:
        counts[p.terminal.label()] = counts.get(p.terminal.label(), 0) + 1
    return dict(sorted(counts.items()))
