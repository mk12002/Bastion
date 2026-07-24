# BASTION — One-Shot Build Specification

*Paste this entire document into Fable 5 as a single build task. Read fully, plan once, build end-to-end in one sustained run. Do not pause for confirmation between components — build the complete system, then report honestly against the acceptance criteria.*

---

## MISSION

Build **Bastion**, a production-quality, open-source **Kubernetes RBAC and pod-security attack-path analyzer**. Bastion statically analyzes Kubernetes manifests and cluster resource exports (YAML/JSON), builds a **privilege graph** of subjects, permissions, and workloads, and computes **escalation paths** — concrete chains by which a low-privilege identity can reach cluster-admin or breach the node. It also flags dangerous pod security contexts and missing network isolation. Output: scored findings plus renderable attack paths as JSON, self-contained HTML, and SARIF, with a CI merge gate.

Deliverable: a working CLI with a resource-parser layer, a graph engine, an escalation-rule set, three emitters, a fixture-based test suite, CI configuration, and complete documentation. Fully offline at scan time — operates on manifest files and exports, never touches a live cluster.

---

## NON-NEGOTIABLE CONSTRAINTS

1. **Defensive tool; inert fixtures.** Bastion finds escalation paths. Fixtures are **genuinely misconfigured but harmless manifests** (a ServiceAccount that really does have `create pods` + `get secrets`), never working exploit tooling. Never generate escalation exploit scripts, container-breakout payloads, or attack automation — not as examples, not commented out. The tool *reports the path*; it never *walks* it.
2. **No live cluster access, ever.** Bastion reads files only: manifest directories, Helm-rendered output, or `kubectl get -o yaml` exports the user supplies. No kubeconfig use, no API-server calls, no network at scan time. This is both a safety property and what makes it deterministic.
3. **No fabricated threat intel.** Do not invent CVE numbers, incident names, real-cluster accusations, or statistics. Rules encode *Kubernetes permission semantics* (what `create pods` actually grants), which is legitimate and verifiable. Never invent specifics.
4. **Every finding is traceable** to a concrete resource at a real file:line (or resource kind/name/namespace). Every escalation path must be **explainable step-by-step** with each edge's justification — an unexplainable path is a defect, not a finding.
5. **Honest confidence.** Every finding and path carries confidence (HIGH/MEDIUM/LOW). Some edges are certain (a RoleBinding grants exactly what the Role says); others are conditional (an escalation may require a workload actually mounting a token). Mark them honestly.
6. **Deterministic.** Same input → byte-identical output (single top-level timestamp excepted). Graph traversal order must be stable.

---

## TARGET STACK

**Python 3.11+**, standard library first plus a YAML parser (`ruamel.yaml` preferred — preserves line numbers for the evidence model). Implement the graph and path-finding **in-house with stdlib** (adjacency structures + BFS/DFS) rather than pulling a graph framework — it's simple, dependency-light, and keeps traversal determinism under your control. `pyproject.toml`, console entry point `bastion`.

---

## ARCHITECTURE

```
bastion/
  core/
    models.py          # Subject, Role, Binding, Workload, Edge, Path, Finding, Report
    graph.py           # PrivilegeGraph: nodes, edges, deterministic BFS/DFS path-finding
    risk.py            # Scoring: path length/terminal-privilege/confidence -> priority + score
    engine.py          # Orchestrates: parse -> build graph -> run rules -> assess -> report
  parsers/
    loader.py          # Multi-doc YAML/JSON loading, kind routing, line-number capture
    rbac.py            # Role, ClusterRole, RoleBinding, ClusterRoleBinding, ServiceAccount
    workloads.py       # Pod, Deployment, StatefulSet, DaemonSet, Job, CronJob (+ podSpec extraction)
    network.py         # NetworkPolicy coverage
  rules/
    escalation.py      # E1-E9: permission-based escalation edges (the core rule set)
    podsec.py          # P1-P8: dangerous securityContext / hostNamespace / mounts
    isolation.py       # N1-N3: missing NetworkPolicy, overly-broad ingress/egress
    hygiene.py         # H1-H5: wildcard verbs/resources, default-SA usage, unused bindings
  emitters/
    json_emitter.py
    html_emitter.py    # self-contained; includes an inline path visualization (SVG, no CDN)
    sarif_emitter.py   # SARIF 2.1.0
  cli.py
tests/
  fixtures/            # misconfigured-but-inert manifest sets + one hardened clean set
  test_*.py
```

Dependency direction: `parsers`, `rules`, `emitters` depend on `core`; `core` depends on nothing internal. Rules operate on the **graph + parsed resources**, never on raw YAML.

---

## THE PRIVILEGE GRAPH (the pivotal abstraction)

Build a directed graph where paths *are* the product.

**Node types:** `Subject` (ServiceAccount, User, Group), `Role`/`ClusterRole`, `Workload` (Deployment/Pod/etc.), `Namespace`, `Secret`, `Node`, and the synthetic terminal `CLUSTER_ADMIN`.

**Edge types (each carries: justification string, confidence, source file:line):**
- `BINDS_TO` — Subject → Role/ClusterRole (from a RoleBinding/ClusterRoleBinding).
- `GRANTS` — Role → capability (verb+resource+namespace scope).
- `RUNS_AS` — Workload → ServiceAccount (from podSpec `serviceAccountName`).
- `CAN_CREATE` / `CAN_EXEC` / `CAN_READ_SECRET` / `CAN_IMPERSONATE` / `CAN_BIND` / `CAN_ESCALATE` — derived escalation edges produced by the E-rules.
- `MOUNTS` — Workload → Secret (volume/env references).
- `REACHES_NODE` — Workload → Node (via hostPath/hostPID/privileged).

**Path-finding:** from every low-privilege subject to high-value terminals (`CLUSTER_ADMIN`, secret access, node access). Deterministic traversal (sort nodes/edges by stable keys before expansion), cycle-safe, with a configurable max depth. Report the **shortest path per (source, terminal)** plus up to N alternates; never dump every path (noise).

---

## ESCALATION RULE SET (`rules/escalation.py`) — the product

Each rule derives an escalation edge from Kubernetes permission semantics. Each carries a plain-language justification that appears in the report.

- **E1 — Pod creation → ServiceAccount takeover.** `create pods` (or via Deployment/Job/CronJob/DaemonSet/StatefulSet controllers) in a namespace lets a subject run a pod as *any* ServiceAccount in that namespace, inheriting its permissions. Edge: Subject → every SA in namespace. HIGH.
- **E2 — Pod creation → node breach.** `create pods` combined with unrestricted PodSecurity admission allows privileged/hostPath pods → node filesystem → all node secrets. Edge: Subject → Node. HIGH; confidence depends on whether an enforcing PodSecurity/admission policy is present in the manifests (state the assumption honestly).
- **E3 — `pods/exec` and `pods/attach`.** Exec into a running pod inherits that pod's SA token and mounted secrets. Edge: Subject → Workload's SA. HIGH.
- **E4 — Secret read.** `get`/`list`/`watch` on `secrets` yields SA tokens and credentials → identity takeover. Edge: Subject → Secrets → the SAs whose tokens live there. HIGH.
- **E5 — Impersonation.** `impersonate` on users/groups/serviceaccounts is direct identity assumption. Edge: Subject → impersonated subject. CRITICAL when wildcard.
- **E6 — Binding creation / escalate verb.** `create` on `rolebindings`/`clusterrolebindings`, or the `escalate`/`bind` verbs, permits granting oneself more privilege. Edge: Subject → CLUSTER_ADMIN (if cluster-scoped). CRITICAL.
- **E7 — Role modification.** `update`/`patch` on `roles`/`clusterroles` lets a subject rewrite its own permissions. Edge: Subject → CLUSTER_ADMIN. CRITICAL.
- **E8 — Workload controller ownership.** `update`/`patch` on Deployments/StatefulSets/DaemonSets lets a subject alter a workload's podSpec → run as that workload's SA (and on its nodes). Edge: Subject → workload SA. HIGH.
- **E9 — Token/TokenRequest creation.** `create` on `serviceaccounts/token` mints tokens for other SAs. Edge: Subject → target SA. HIGH.

**Terminal detection:** a path ending at `CLUSTER_ADMIN`, at cluster-wide secret access, or at `Node` is a **critical escalation path**. Path length is inverse-weighted: a 2-hop path is worse than a 5-hop path.

---

## POD SECURITY RULES (`rules/podsec.py`)

- **P1** `privileged: true` — full node compromise potential. CRITICAL.
- **P2** `hostPID` / `hostIPC` / `hostNetwork` — namespace escape surface. HIGH.
- **P3** `hostPath` volume mounts (especially `/`, `/var/run/docker.sock`, `/proc`). HIGH–CRITICAL.
- **P4** `allowPrivilegeEscalation: true` or missing, plus missing `runAsNonRoot`. MEDIUM–HIGH.
- **P5** Dangerous added capabilities (`SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE`) or `capabilities.drop` absent. HIGH.
- **P6** Writable root filesystem (`readOnlyRootFilesystem` false/missing). LOW–MEDIUM.
- **P7** `automountServiceAccountToken` not disabled where the workload doesn't need API access. MEDIUM.
- **P8** Missing resource limits (DoS/noisy-neighbor surface). LOW.

**Cross-linkage (the value multiplier):** a P-rule finding on a workload whose SA sits on an escalation path escalates severity — a privileged pod is bad; a privileged pod running an SA that can create pods cluster-wide is a *path*.

---

## ISOLATION & HYGIENE RULES

- **N1** Namespace with workloads but **no NetworkPolicy** → default-allow lateral movement. MEDIUM.
- **N2** NetworkPolicy with empty/`{}` ingress selectors (allow-all). MEDIUM.
- **N3** Workload exposed cluster-wide with no egress restriction. LOW–MEDIUM.
- **H1** Wildcard verbs (`*`) or wildcard resources (`*`) in a Role/ClusterRole. HIGH.
- **H2** ClusterRoleBinding to the built-in `cluster-admin` for a non-system subject. CRITICAL.
- **H3** Workloads running as the `default` ServiceAccount. MEDIUM.
- **H4** Bindings referencing nonexistent subjects/roles (drift/dead config). LOW.
- **H5** `system:anonymous` / `system:unauthenticated` granted anything beyond discovery. CRITICAL.

---

## RISK MODEL (`core/risk.py`)

- Findings carry base severity + confidence.
- **Path-based priority (the core scoring idea):** a finding's priority is raised when it lies on an escalation path to a critical terminal, and raised further the *shorter* the path. Isolated misconfigurations rank below identical misconfigurations that are provably part of a chain.
- Priority P0–P3 = deterministic function of (terminal criticality, path length, max severity, confidence, corroborating rules on the same subject/workload).
- Cluster-level **posture score 0–100**, transparent documented formula, penalizing critical paths heavily.
- Full (scenario → expected priority) truth table in tests.

---

## OUTPUT EMITTERS

1. **JSON** — canonical: metadata, findings (rule id, resource kind/name/namespace, file:line, confidence, severity, remediation), and an `escalationPaths` array where each path is an ordered list of `{from, to, edgeType, justification, evidence}`. Deterministic ordering.
2. **HTML** — single self-contained file, inline CSS, **inline SVG path diagrams** (hand-generated SVG, no CDN, no JS libraries): executive summary (posture score + formula, critical-path count, headline path in plain English), an **attack-path section rendering each critical chain visually** (Subject → … → cluster-admin, each edge labeled with its justification), findings tables by category, methodology + limitations footer. The path visualization is the demo centerpiece — make it clean.
3. **SARIF 2.1.0** — rule per detection rule, results with physical locations. CI code-scanning ready.

`--format all`, `--out DIR`, `--fail-on P0..P3` exit-code gate.

---

## CLI CONTRACT

```
bastion scan <path> [--format json|html|sarif|all] [--out DIR]
                    [--fail-on P0|P1|P2|P3]
                    [--max-depth N]              # path search depth, default 6
                    [--ignore-system]            # skip system: subjects/roles (default on)
                    [--namespace NS]...          # restrict analysis scope
                    [--quiet]
bastion paths <path> [--from SUBJECT] [--to cluster-admin|node|secrets]   # focused path query
bastion rules list                                # print rule catalog + FP notes
bastion version
```
Defaults: scan cwd recursively for `.yaml`/`.yml`/`.json` manifests, HTML to `./bastion-report/`, respect `.gitignore`, warn-and-continue on unparseable documents (a malformed manifest is itself a LOW finding). `bastion paths` exists because "show me how SA X reaches admin" is the question people actually ask — make that a first-class command.

---

## TESTING (mandatory; fixtures misconfigured-but-inert)

- **Escalation fixtures:** a manifest set where a namespaced SA has `create pods` and another SA in that namespace has `get secrets` cluster-wide → assert Bastion finds the multi-hop path SA-A → pod-create → SA-B → secrets, with each edge's justification present.
- Per E-rule (E1–E9): a minimal fixture proving that edge derives correctly.
- Pod-security fixtures covering P1–P8; isolation fixtures for N1–N3; hygiene for H1–H5.
- **Cross-linkage test:** the same privileged pod scores higher when its SA is on a path than when it isn't.
- **Hardened clean fixture:** least-privilege roles, non-root non-privileged pods, NetworkPolicies present → zero findings above INFO, high posture score.
- **Determinism:** two runs byte-identical (including path ordering — graph traversal must be stable).
- Edge cases: multi-doc YAML, aggregated ClusterRoles, cyclic binding graphs (must not hang — max-depth + cycle detection), Helm-templated leftovers, CRDs/unknown kinds (skip gracefully), empty directory, huge manifest set.
- **Inertness guard:** automated test asserting no fixture contains exploit tooling, real credentials, or attack scripts — only misconfigured declarative manifests.

---

## DOCUMENTATION

- `README.md`: the K8s RBAC threat in three sentences (RBAC grants compose in non-obvious ways; `create pods` is effectively "become any SA here"; escalation is a graph problem, not a checklist); install; quickstart; **a worked example showing a real 3-hop path with its explanation** (this is the README's selling moment); `bastion paths` usage; extension guide; explicit **Limitations** (static manifests ≠ live cluster state — RBAC that exists in-cluster but not in your manifests is invisible; admission-controller/PodSecurity enforcement is assumed absent unless present in the input, stated as an assumption; aggregated ClusterRoles resolved only from provided manifests; a clean scan is evidence, not proof).
- `CONTRIBUTING.md`: adding an escalation rule (derive an edge + justification), adding a parser kind; the inert-fixture policy as a hard rule.
- `THREAT_MODEL.md` for Bastion itself: reads untrusted manifests → never executes, never contacts a cluster, redacts any secret values encountered.
- Apache-2.0 license.

---

## BUILD ORDER (single run)

1. Scaffold + pyproject + entry point.
2. `core/models.py`, `core/graph.py` (with determinism + cycle-safety tests), `core/risk.py` + truth-table test.
3. `parsers/loader.py` + `parsers/rbac.py`, then **the E1 + E4 escalation slice end-to-end**: parse RBAC → build graph → derive pod-create and secret-read edges → find a two-hop path → minimal JSON emitter. Prove the graph pipeline on the smallest real escalation before anything else.
4. Remaining escalation rules E2, E3, E5–E9, each with a fixture + test.
5. `parsers/workloads.py` + `rules/podsec.py` + the cross-linkage escalation logic.
6. `parsers/network.py` + `rules/isolation.py` + `rules/hygiene.py`.
7. HTML (with inline SVG path rendering) + SARIF emitters + determinism tests.
8. Full CLI including `bastion paths` + `--fail-on` + robustness.
9. Edge cases, inertness guard, and a dry run against a real public Helm chart's rendered manifests (report honestly; expect legitimate findings — that calibration note goes in the docs).
10. CI (lint, type-check, test, dogfood scan with expected exit codes), then docs.
11. Self-check against acceptance criteria; report gaps truthfully.

---

## ACCEPTANCE CRITERIA

- [ ] `pip install -e .` → `bastion scan tests/fixtures/escalation --format all` produces all three outputs with the known findings and paths.
- [ ] The multi-hop escalation fixture yields the correct ordered path with a justification on **every** edge.
- [ ] All E/P/N/H rules fire correctly on their fixtures at correct severity and confidence.
- [ ] Cross-linkage demonstrably raises a pod-security finding's priority when its SA is on a path.
- [ ] Hardened clean fixture: zero findings above INFO, high posture score.
- [ ] Cyclic binding fixture completes (no hang) and respects `--max-depth`.
- [ ] Deterministic output across two runs, all formats, including path ordering.
- [ ] `bastion paths --from <SA> --to cluster-admin` returns the expected chain.
- [ ] `--fail-on` exit codes correct; malformed manifests warn, never crash.
- [ ] Inertness guard passes; no cluster access, no network calls, secret values redacted.
- [ ] CI green including dogfood step; docs complete with honest Limitations and the worked path example.

Build the complete system now. Finish with a manifest of created files, truthful acceptance-criteria results, and exact install/run commands.
