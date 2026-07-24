"""Graph engine: determinism, cycle-safety, depth limits, shortest paths.

These tests were written before the traversal code, because nondeterministic
path ordering discovered late is expensive and discovered early is a one-line
sort.
"""

from __future__ import annotations

import random

import pytest

from bastion.core.graph import (
    PrivilegeGraph,
    is_critical_terminal,
    terminal_predicate_for,
)
from bastion.core.models import (
    Confidence,
    Edge,
    EdgeType,
    Evidence,
    NodeRef,
    Path,
)

EV = Evidence("test.yaml", 1, "Test/thing")


def edge(src: NodeRef, dst: NodeRef, kind: EdgeType = EdgeType.CAN_CREATE, rule: str = "E1") -> Edge:
    return Edge(src, dst, kind, f"{src.label()} reaches {dst.label()}", Confidence.HIGH, EV, rule)


def sa(name: str, namespace: str = "ns") -> NodeRef:
    return NodeRef.service_account(name, namespace)


# --------------------------------------------------------------------------
# Determinism
# --------------------------------------------------------------------------


def _build(edges, shuffle_seed=None):
    graph = PrivilegeGraph()
    items = list(edges)
    if shuffle_seed is not None:
        random.Random(shuffle_seed).shuffle(items)
    for e in items:
        graph.add_edge(e)
    return graph


def test_path_output_is_identical_under_shuffled_insertion():
    a, b, c, d = sa("a"), sa("b"), sa("c"), sa("d")
    admin = NodeRef.cluster_admin()
    edges = [
        edge(a, b),
        edge(a, c),
        edge(b, d),
        edge(c, d),
        edge(d, admin, EdgeType.CAN_BIND, "E6"),
        edge(b, admin, EdgeType.CAN_ESCALATE, "E7"),
    ]

    baseline = _build(edges).find_paths(a, is_critical_terminal)
    baseline_ids = [p.id for p in baseline]

    for seed in range(25):
        shuffled = _build(edges, shuffle_seed=seed).find_paths(a, is_critical_terminal)
        assert [p.id for p in shuffled] == baseline_ids, f"ordering changed with seed {seed}"


def test_node_and_edge_listings_are_sorted():
    graph = _build([edge(sa("z"), sa("a")), edge(sa("a"), sa("m")), edge(sa("m"), sa("z"))])
    names = [n.name for n in graph.nodes()]
    assert names == sorted(names)
    keys = [(e.source.sort_key, e.sort_key) for e in graph.edges()]
    assert keys == sorted(keys)


def test_duplicate_edges_are_deduplicated():
    a, b = sa("a"), sa("b")
    graph = PrivilegeGraph()
    assert graph.add_edge(edge(a, b)) is True
    assert graph.add_edge(edge(a, b)) is False
    assert graph.edge_count == 1


# --------------------------------------------------------------------------
# Cycle safety
# --------------------------------------------------------------------------


def test_cycle_terminates_and_returns_no_path_when_no_terminal_exists():
    a, b, c = sa("a"), sa("b"), sa("c")
    graph = _build([edge(a, b), edge(b, c), edge(c, a)])
    assert graph.find_paths(a, is_critical_terminal, max_depth=6) == []


def test_cycle_with_a_terminal_still_finds_the_shortest_way_out():
    a, b, c = sa("a"), sa("b"), sa("c")
    admin = NodeRef.cluster_admin()
    graph = _build([edge(a, b), edge(b, c), edge(c, a), edge(c, admin, EdgeType.CAN_BIND, "E6")])
    paths = graph.find_paths(a, is_critical_terminal, max_depth=6)
    assert len(paths) == 1
    assert paths[0].length == 3
    assert [n.name for n in paths[0].nodes] == ["a", "b", "c", "cluster-admin"]


def test_self_loop_does_not_hang():
    a = sa("a")
    graph = _build([edge(a, a)])
    assert graph.find_paths(a, is_critical_terminal) == []


def test_dense_cycle_completes_quickly():
    """A fully connected 12-node cycle has factorial-many walks; simple paths
    keep this bounded."""
    nodes = [sa(f"n{i}") for i in range(12)]
    edges = [edge(x, y) for x in nodes for y in nodes if x.id != y.id]
    admin = NodeRef.cluster_admin()
    edges.append(edge(nodes[-1], admin, EdgeType.CAN_BIND, "E6"))
    graph = _build(edges)
    paths = graph.find_paths(nodes[0], is_critical_terminal, max_depth=4, alternates=2)
    assert 1 <= len(paths) <= 3
    assert all(p.length <= 4 for p in paths)


# --------------------------------------------------------------------------
# Depth and breadth limits
# --------------------------------------------------------------------------


@pytest.mark.parametrize("max_depth,expected", [(1, 0), (2, 0), (3, 1), (6, 1)])
def test_max_depth_is_respected(max_depth, expected):
    a, b, c = sa("a"), sa("b"), sa("c")
    admin = NodeRef.cluster_admin()
    graph = _build([edge(a, b), edge(b, c), edge(c, admin, EdgeType.CAN_BIND, "E6")])
    assert len(graph.find_paths(a, is_critical_terminal, max_depth=max_depth)) == expected


def test_alternates_cap_paths_per_terminal():
    a = sa("a")
    admin = NodeRef.cluster_admin()
    mids = [sa(f"m{i}") for i in range(8)]
    edges = [edge(a, m) for m in mids] + [
        edge(m, admin, EdgeType.CAN_BIND, "E6") for m in mids
    ]
    graph = _build(edges)
    assert len(graph.find_paths(a, is_critical_terminal, alternates=2)) == 3
    assert len(graph.find_paths(a, is_critical_terminal, alternates=0)) == 1


def test_expansion_budget_truncates_rather_than_hangs():
    nodes = [sa(f"n{i}") for i in range(30)]
    edges = [edge(x, y) for x in nodes for y in nodes if x.id != y.id]
    graph = _build(edges)
    graph.find_paths(nodes[0], is_critical_terminal, max_depth=6, expansion_budget=500)
    assert graph.truncated is True


# --------------------------------------------------------------------------
# Correctness
# --------------------------------------------------------------------------


def test_shortest_path_is_returned_first():
    a, b, c = sa("a"), sa("b"), sa("c")
    admin = NodeRef.cluster_admin()
    graph = _build(
        [
            edge(a, b),
            edge(b, c),
            edge(c, admin, EdgeType.CAN_BIND, "E6"),
            edge(a, admin, EdgeType.CAN_ESCALATE, "E7"),
        ]
    )
    paths = graph.find_paths(a, is_critical_terminal)
    assert paths[0].length == 1
    assert [p.length for p in paths] == sorted(p.length for p in paths)


def test_provenance_edges_are_not_traversed():
    """BINDS_TO records where power came from; it is not an escalation step."""
    subject = sa("a")
    role = NodeRef.role("admin", None, cluster_role=True)
    graph = PrivilegeGraph()
    graph.add_edge(edge(subject, role, EdgeType.BINDS_TO, ""))
    assert graph.outgoing(subject, traversable_only=True) == ()
    assert len(graph.outgoing(subject)) == 1


def test_traversal_stops_at_a_terminal():
    a = sa("a")
    admin = NodeRef.cluster_admin()
    beyond = sa("beyond")
    graph = _build([edge(a, admin, EdgeType.CAN_BIND, "E6"), edge(admin, beyond)])
    paths = graph.find_paths(a, is_critical_terminal)
    assert len(paths) == 1
    assert paths[0].terminal == admin


def test_namespaced_secret_is_not_a_critical_terminal():
    assert is_critical_terminal(NodeRef.secret("x", None)) is True
    assert is_critical_terminal(NodeRef.secret("x", "ns")) is False


def test_terminal_selectors():
    assert terminal_predicate_for("cluster-admin")(NodeRef.cluster_admin()) is True
    assert terminal_predicate_for("node")(NodeRef.node_host()) is True
    assert terminal_predicate_for("secrets")(NodeRef.secret("x", "ns")) is True
    with pytest.raises(ValueError):
        terminal_predicate_for("nonsense")


# --------------------------------------------------------------------------
# Model invariants
# --------------------------------------------------------------------------


def test_every_edge_must_carry_a_justification():
    with pytest.raises(ValueError, match="justification"):
        Edge(sa("a"), sa("b"), EdgeType.CAN_CREATE, "   ", Confidence.HIGH, EV, "E1")


def test_path_confidence_is_the_weakest_link():
    a, b, c = sa("a"), sa("b"), sa("c")
    high = Edge(a, b, EdgeType.CAN_CREATE, "j", Confidence.HIGH, EV, "E1")
    medium = Edge(b, c, EdgeType.CAN_CREATE, "j", Confidence.MEDIUM, EV, "E1")
    assert Path((high, medium)).confidence is Confidence.MEDIUM


def test_empty_path_is_rejected():
    with pytest.raises(ValueError):
        Path(())
