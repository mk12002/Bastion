# Architecture overview

Bastion is a pipeline of pure stages: files in, a report out, nothing in between
that touches a cluster or the network. This page is the map; each stage links to
the code that implements it.

```mermaid
flowchart TD
    A[Manifest files<br/>dir / helm template / kubectl -o yaml] --> B[loader.py<br/>multi-doc YAML+JSON, line numbers,<br/>Helm-template detection]
    B --> C1[parsers/rbac.py<br/>Roles+Bindings → flat Grants<br/>the scope chokepoint]
    B --> C2[parsers/workloads.py<br/>controllers → podSpec]
    B --> C3[parsers/network.py<br/>NetworkPolicy coverage +<br/>admission mode/target/scope]
    C1 --> D[rules/*<br/>E1–E14, P1–P8, N1–N3, H1–H5]
    C2 --> D
    C3 --> D
    D --> E[core/graph.py<br/>PrivilegeGraph + deterministic BFS]
    E --> F[core/risk.py<br/>path-aware priority +<br/>saturating posture score]
    F --> G[emitters/*<br/>JSON · self-contained HTML · SARIF]
```

## The stages

**Loading** — [`parsers/loader.py`](https://github.com/mk12002/Bastion/blob/main/src/bastion/parsers/loader.py)
reads every manifest with a safe round-trip YAML parser, preserving line numbers
for evidence. It refuses unrendered Helm templates by inspecting whether a
resource's *identity* (kind/name/namespace) parsed as a scalar — a rendered
manifest with `{{ }}` only in its *values* is analysed normally.

**Parsing** — three parsers turn documents into clean model objects:

- **RBAC** ([`parsers/rbac.py`](https://github.com/mk12002/Bastion/blob/main/src/bastion/parsers/rbac.py))
  flattens Roles/ClusterRoles and their bindings into `Grant` records. All scope
  correctness lives in one method, `Grant.matches` — so **no rule can forget**
  that a namespaced binding never grants a cluster-scoped resource, however
  permissive the ClusterRole it names. See [RBAC scope](rbac-scope.md).
- **Workloads** ([`parsers/workloads.py`](https://github.com/mk12002/Bastion/blob/main/src/bastion/parsers/workloads.py))
  extracts the podSpec from every controller kind.
- **Network** ([`parsers/network.py`](https://github.com/mk12002/Bastion/blob/main/src/bastion/parsers/network.py))
  computes NetworkPolicy coverage and parses admission policies by *mode*,
  *target*, and *scope*.

**Rules** derive edges and findings from the parsed model. Each rule is a short
function over an `AnalysisContext`; each carries a false-positive note and names
the exact rule/binding to delete. See [the rule families](rules.md).

**Graph & pathfinding** — [`core/graph.py`](https://github.com/mk12002/Bastion/blob/main/src/bastion/core/graph.py)
holds the directed property graph and finds simple paths from subjects to the
critical terminals (cluster-admin, node, secrets) with a **deterministic,
cycle-safe** breadth-first search — sorted before every expansion, bounded by
`--max-depth`, a per-terminal alternates cap, and a global expansion budget that
degrades to a truncated-but-labelled report rather than hanging. See
[the graph engine](graph-engine.md).

**Risk** — [`core/risk.py`](https://github.com/mk12002/Bastion/blob/main/src/bastion/core/risk.py)
assigns priority P0–P3 as a documented function of terminal criticality, path
length, the rule's base priority, and confidence — an isolated misconfiguration
ranks below the identical one provably on a chain — and computes the saturating
0–100 posture score.

**Emitters** render the same report to canonical JSON, self-contained HTML
(inline SVG diagrams, no JavaScript, no external requests), and SARIF 2.1.0.

## The one dependency rule

`parsers`, `rules`, and `emitters` import from `core`; **`core` imports from none
of them.** The correctness-critical center depends on nothing, so it can be
tested in isolation and reasoned about without the rest of the system in scope.

## Design commitments

Files-only forever · determinism (byte-identical output) · explainability (no
edge without a plain-language justification) · honest assumptions (state what you
cannot see, and lower confidence). These are enforced by tests, not convention —
see the [threat model](../THREAT_MODEL.md).
