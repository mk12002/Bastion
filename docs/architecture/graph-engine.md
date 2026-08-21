# The graph engine

Escalation is a reachability question — *can this identity reach cluster-admin?*
— so Bastion models the cluster as a directed property graph and answers it with
a path search. This page covers the graph, the terminals, and why the search is
deterministic.

## Nodes and edges

Nodes are the actors and assets: **subjects** (ServiceAccounts, users, groups),
**roles**, **workloads**, **namespaces**, **secrets**, **nodes**, and a synthetic
`CLUSTER_ADMIN` terminal. Edges are *capabilities*, each derived by a rule and
each carrying:

- an **edge type** (`CAN_CREATE`, `CAN_EXEC`, `RUNS_AS`, `CAN_BIND`,
  `CAN_READ_SECRET`, `REACHES_NODE`, …),
- a **plain-language justification** — the model refuses to construct an edge
  without one, so every hop in a reported path can be read as prose,
- a **confidence** level, and
- a **file:line evidence** reference.

## Terminals

Three destinations are "critical," because reaching any of them is game over:

- **`CLUSTER_ADMIN`** — full control of the cluster.
- **the node** — a privileged/hostPath pod, or `nodes/proxy`, reaches the kubelet
  and the node filesystem, which holds every pod's projected token.
- **cluster secrets** — the `<all secrets>` terminal, reachable by a cluster-wide
  secret read.

A path is *critical* when it ends at one of these.

## Deterministic, cycle-safe pathfinding

The search is breadth-first over **simple** paths (no repeated node, so cycles
terminate). Determinism is a hard requirement — unstable ordering makes CI diffs
meaningless — so the frontier is **sorted before every expansion**, and identical
input yields byte-identical path ordering.

Three bounds keep it fast on real, large charts and prevent pathological blow-up:

- **`--max-depth`** (default 6) caps path length.
- a **per-terminal alternates cap** limits how many distinct routes to the same
  terminal are reported.
- a **global expansion budget** degrades to a *truncated-but-labelled* report
  rather than hanging — the report says it was truncated, it never lies by
  omission.

On the nine-chart calibration corpus the slowest scan (kyverno, ~88k lines of
CRDs) finished in under six seconds, and nothing hit the budget.

## Why in-house, on the standard library

The graph and search are built on the standard library — no external graph
engine. This keeps the offline guarantee trivially true (nothing to phone home),
keeps the dependency surface at one runtime package (`ruamel.yaml`, for line
numbers), and keeps the traversal simple enough to prove deterministic. The graph
is small — thousands of nodes, not millions — so a hand-written bounded BFS is
both sufficient and auditable.
