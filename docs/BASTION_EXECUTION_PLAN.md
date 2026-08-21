# BASTION — Detailed Phased Execution Plan

*A complete, phase-by-phase build plan for the Bastion Kubernetes RBAC and pod-security attack-path analyzer. Every phase has objectives, concrete tasks, deliverables, an acceptance gate, and its risks. Appendices carry the hard detail (escalation-rule catalog, graph schema, scoring truth table, output schemas, test matrix, CI). Do not advance past a phase until its gate passes.*

---

## 0. How To Use This Plan

**Dual execution modes.** Hand Fable one phase at a time for control (recommended for the first build), or hand it `BASTION_BUILD_SPEC.md` for a single one-shot run reviewed against the gates afterward.

**You own the gates.** A gate is a hard stop; its criteria must be demonstrably true before advancing. A failed gate returns you inside the current phase, never forward.

**Graph-first, smallest-path-first.** Phases 1–2 build the privilege graph, the risk model, and prove the pipeline on the **smallest real escalation** (pod-create → SA takeover → secret read) before any other rule exists. If the graph and one true path work, everything else is adding edges to a proven engine.

**The thing that makes Bastion different:** per-resource linters tell you "this Role has a wildcard." Bastion tells you *"ServiceAccount `ci-runner` in namespace `build` can create pods → assume `deployer` SA → read cluster secrets → become cluster-admin,"* with each edge justified. **Paths are the product.** Every design decision serves path quality: derivation correctness, explainability, and determinism.

---

## Guiding Principles (apply in every phase)

1. **Explainability is non-negotiable.** An escalation path a human can't follow step-by-step is a defect, not a finding. Every edge carries a plain-language justification and its source evidence.
2. **Files only, never a cluster.** Bastion reads manifests and exports the user supplies. No kubeconfig, no API server, no network. This is a safety property *and* what makes output deterministic and CI-safe.
3. **Report the path; never walk it.** Bastion identifies escalation chains. It never generates exploit tooling, breakout payloads, or attack automation.
4. **Calibration over volume.** K8s configs generate enormous finding counts if you lint everything. Path-based prioritization is what keeps the top of the report meaningful.
5. **Honest assumptions.** Static analysis can't see admission controllers, in-cluster RBAC absent from your manifests, or runtime state. Every such assumption is stated in the output, not silently baked in.
6. **Deterministic traversal.** Graph algorithms must sort before expanding — unstable path ordering breaks CI diffs and erodes trust.
7. **The inert-fixture law.** Fixtures are genuinely misconfigured *declarative manifests*, never exploit code.

---

## Phase 0 — Foundations & Decisions

**Objective:** lock expensive-to-reverse decisions; stand up an empty-but-correct skeleton.

**Tasks**
- Repo + **Apache-2.0** license.
- `pyproject.toml`: Python `>=3.11`, entry point `bastion = "bastion.cli:main"`.
- **YAML parser decision:** `ruamel.yaml` (preserves line numbers — the evidence model needs file:line on every finding). Verify multi-document and anchor/alias handling in a Phase-0 spike.
- **Graph decision: build in-house on stdlib.** Adjacency dicts + BFS/DFS. Rationale to record: dependency minimalism for a security tool, and full control over traversal determinism (a third-party graph library's iteration order is not guaranteed stable across versions). Document this in the README's dependency justification.
- Full directory skeleton (empty modules + docstrings) per the build-spec architecture.
- Dev tooling: `black`, `ruff`, `mypy`, `pytest`, coverage.
- `VISION.md`: what it is, who it's for (platform/security engineers reviewing K8s configs, teams hardening multi-tenant clusters, auditors), **non-goals** (not a live-cluster CSPM, not an admission controller, not a runtime-security agent, not a general YAML linter — it answers *"who can become admin from here"*).

**Gate 0:** `pip install -e .` works; `bastion version` prints; `pytest` runs clean; linter + type-checker pass; the YAML spike confirms line numbers survive multi-doc parsing; license + VISION committed.

**Risks:** losing line numbers (mitigate: the spike); reaching for a graph library and inheriting nondeterminism (mitigate: decision recorded now).

---

## Phase 1 — The Spine: Models, Graph Engine, Risk Model

**Objective:** build the dependency-free core — node/edge models, the privilege graph with deterministic path-finding, and the scoring model — fully tested, before any parser or rule exists. Highest-care phase.

**Tasks**

*1a. `core/models.py`* — the node and edge vocabulary (Appendix C):
- Nodes: `Subject` (SA/User/Group), `Role`/`ClusterRole`, `Workload`, `Namespace`, `Secret`, `Node`, synthetic `CLUSTER_ADMIN`.
- `Edge`: from, to, edge_type, **justification (plain language)**, confidence, evidence (file, line, resource ref).
- `Path`: ordered edges + terminal + computed length.
- `Finding`, `RiskAssessment`, `Report` with stable sort keys.

*1b. `core/graph.py`* — the privilege graph:
- Node/edge insertion with deduplication; adjacency structures keyed for stable iteration.
- **Deterministic traversal:** sort nodes and outgoing edges by stable composite keys *before* expansion, always.
- **Cycle-safe BFS** with visited-set, configurable `max_depth` (default 6).
- `shortest_paths(source, terminal)` → shortest path plus up to N alternates; never enumerate all paths (combinatorial noise).
- `paths_to_terminals(sources, terminals)` — the bulk query the engine uses.

*1c. `core/risk.py`* — path-aware scoring (Appendix B truth table):
- Base severity + confidence per finding.
- **Path-based escalation (the core scoring idea):** a finding on a subject/workload that lies on a path to a critical terminal is raised; raised further as path length shortens (2-hop worse than 5-hop).
- Priority P0–P3 = deterministic function of (terminal criticality, path length, max severity, confidence, corroboration).
- `posture_score(report) -> 0..100`, transparent formula, heavily penalizing short critical paths.

**Tests (required for the gate):**
- Graph: determinism (build the same graph from shuffled input twice → identical path output); cycle-safety (a cyclic fixture graph terminates); max-depth respected; shortest-path correctness on hand-built graphs.
- Risk: full Appendix B truth table, including path-length weighting and the "same misconfig scores higher on a path" case.
- Models: stable sort under shuffle.

**Gate 1:** graph determinism + cycle-safety + shortest-path tests green; risk truth table 100%; **no parser or rule code exists yet.**

**Risks:** nondeterministic traversal discovered late (mitigate: determinism test written *before* the traversal code); path explosion (mitigate: shortest+N-alternates design, max-depth, tested now).

---

## Phase 2 — Walking Skeleton: The Smallest Real Escalation

**Objective:** prove parse → graph → derive edges → find path → emit, end-to-end, on **one true two-hop escalation** using only E1 (pod creation) and E4 (secret read). Nothing else.

**Tasks**
- `parsers/loader.py`: multi-doc YAML/JSON loading, kind routing, line-number capture, graceful skip of unknown kinds (CRDs).
- `parsers/rbac.py`: Role, ClusterRole, RoleBinding, ClusterRoleBinding, ServiceAccount → normalized model with namespace scoping and rule (verb/resource/apiGroup) extraction. Handle `resourceNames` narrowing and wildcard semantics correctly — this is where correctness lives.
- `rules/escalation.py` (E1 + E4 only):
  - **E1:** subject with `create` on `pods` (or controller kinds) in namespace N → edge to *every* SA in N, justified: *"can create a pod running as this ServiceAccount, inheriting its permissions."*
  - **E4:** subject with `get`/`list`/`watch` on `secrets` → edge to secret access and to SAs whose tokens reside there.
- `core/engine.py` (minimal): load → parse RBAC → build graph → derive E1/E4 edges → find paths to terminals.
- `emitters/json_emitter.py` (minimal, deterministic, includes `escalationPaths`).
- `cli.py` (minimal): `bastion scan <path> --format json`.
- **Escalation fixture** (`tests/fixtures/escalation/`): SA-A has `create pods` in namespace `build`; SA-B lives in `build` and has cluster-wide `get secrets`. Known answer: a two-hop path SA-A → SA-B → cluster secrets.

**Gate 2 (critical):** `bastion scan tests/fixtures/escalation --format json` returns exactly that ordered path, **with a human-readable justification on every edge**, deterministic across two runs. If this passes, the engine is proven and every remaining rule is an additive edge-derivation.

**Risks:** RBAC scoping subtleties (namespaced Role vs ClusterRole bound in a namespace) mis-modeled — mitigate: the fixture must include both binding shapes; wildcard/resourceNames semantics wrong (mitigate: dedicated unit tests on the rule-matching function, not just end-to-end).

---

## Phase 3 — Escalation Rule Fan-Out (E2, E3, E5–E9)

**Objective:** complete the escalation rule set against the proven engine; one rule at a time, each with a minimal fixture.

**Tasks (one sub-cycle each):** E2 (pod-create → node, with the PodSecurity-assumption caveat surfaced in the justification), E3 (`pods/exec`, `pods/attach`), E5 (impersonate), E6 (binding creation / `bind` / `escalate` verbs), E7 (role update/patch), E8 (workload controller patch → SA takeover), E9 (`serviceaccounts/token` creation). Each edge-derivation gets a unit test on the permission-matching logic *and* an end-to-end fixture test proving the edge appears in a path.

**Gate 3:** all nine E-rules derive correct edges with correct justifications; a combined fixture produces a **multi-hop chain of three or more distinct edge types**; no rule fires on the hardened clean fixture; determinism holds as the graph grows.

**Risks:** over-derivation flooding the graph (E1 fanning out to every SA in large namespaces) — mitigate: cap fan-out per node, prefer shortest paths, and mark confidence; verb-matching bugs (mitigate: unit tests per rule on the matcher).

---

## Phase 4 — Workloads, Pod Security, and Cross-Linkage

**Objective:** add workload parsing and the pod-security rule set, and wire the **cross-linkage** that multiplies their value.

**Tasks**
- `parsers/workloads.py`: Pod, Deployment, StatefulSet, DaemonSet, Job, CronJob → extract podSpec, `serviceAccountName`, containers, securityContext, volumes, `automountServiceAccountToken`. Emit `RUNS_AS` and `MOUNTS` edges into the graph.
- `rules/podsec.py`: P1–P8 (privileged, host namespaces, hostPath, privilege-escalation/runAsNonRoot, capabilities, read-only rootfs, token automount, resource limits). Emit `REACHES_NODE` edges where warranted (P1/P2/P3).
- **Cross-linkage logic:** a P-rule finding on a workload whose SA lies on an escalation path escalates in priority — *a privileged pod is a problem; a privileged pod whose SA can create pods cluster-wide is a path.* This is where per-resource linting becomes graph reasoning.

**Gate 4:** all P-rules fire correctly on fixtures; `RUNS_AS`/`MOUNTS`/`REACHES_NODE` edges appear in paths; **the cross-linkage test passes** — the identical privileged-pod manifest scores higher when its SA is on a path than when it isn't.

**Risks:** podSpec extraction differing across controller kinds (mitigate: one fixture per kind); double-counting a workload and its controller (mitigate: dedupe by owner reference where present, documented otherwise).

---

## Phase 5 — Isolation, Hygiene, and the Full Rule Catalog

**Objective:** complete the remaining rule families and the `bastion rules list` surface.

**Tasks**
- `parsers/network.py` + `rules/isolation.py`: N1 (namespace with workloads, no NetworkPolicy), N2 (allow-all selectors), N3 (unrestricted egress).
- `rules/hygiene.py`: H1 (wildcard verbs/resources), H2 (`cluster-admin` bound to a non-system subject), H3 (default SA in use), H4 (dangling bindings), H5 (anonymous/unauthenticated grants).
- `bastion rules list`: print every rule with description + false-positive note (transparency; also a genuine selling point).

**Gate 5:** every N and H rule fires on its fixture and stays silent on the hardened fixture; `rules list` prints the full catalog with FP notes; whole-tree scan yields the complete known-answer set.

**Risks:** N1 false-positive storms in manifest sets that legitimately manage policy elsewhere (mitigate: MEDIUM severity, clear FP note, and an ignore flag); H-rule noise (mitigate: `--ignore-system` default-on).

---

## Phase 6 — Emitters: HTML Path Visualization, SARIF, JSON Hardening

**Objective:** complete all three outputs — and make the HTML path rendering the demo centerpiece.

**Tasks**
- `html_emitter.py` (Appendix E): single self-contained file, inline CSS, **hand-generated inline SVG** for path diagrams (no CDN, no JS libraries). Executive summary (posture score + formula, critical-path count, **headline path stated in one plain-English sentence**), attack-path section rendering each critical chain visually with every edge labeled by its justification, findings tables by category, methodology + limitations footer.
- `sarif_emitter.py`: SARIF 2.1.0 — rule per detection rule, results with physical locations; paths summarized in result messages (SARIF has no native graph type — represent the chain in the message and related-locations, documented honestly).
- Harden `json_emitter.py`: full `escalationPaths` array with ordered edges, justifications, evidence; deterministic ordering throughout.
- `--format all`, `--out DIR`.

**Gate 6:** HTML renders standalone offline; **a non-Kubernetes-expert can read a path diagram and understand the escalation**; SARIF validates; JSON deterministic; all formats report the same findings and counts; secret values redacted everywhere.

**Risks:** SVG generation complexity (mitigate: simple left-to-right node-and-arrow layout — clarity beats beauty); path sections becoming unreadable at scale (mitigate: show top-N critical paths, summarize the rest).

---

## Phase 7 — CLI Completion, `bastion paths`, Robustness

**Objective:** finish the CLI contract, including the focused path query.

**Tasks (full CLI in Appendix F):**
- Flags: `--format`, `--out`, `--fail-on`, `--max-depth`, `--ignore-system` (default on), `--namespace` (repeatable), `--quiet`.
- **`bastion paths --from <SUBJECT> --to cluster-admin|node|secrets`** — a first-class command, because *"how does SA X reach admin?"* is the question people actually ask. Prints the chain with justifications in the terminal.
- `--fail-on P0..P3` merge gate.
- Robustness: unparseable document → warn + LOW finding, continue; unknown kinds skipped gracefully; never crash a scan on one bad file.

**Gate 7:** `bastion paths --from <SA> --to cluster-admin` returns the expected chain on the fixture; `--fail-on P0` exit codes correct; `--max-depth` and `--namespace` scope correctly; malformed manifest warns rather than crashing.

**Risks:** `paths` command diverging from `scan`'s graph construction (mitigate: both call the same engine — no parallel implementation).

---

## Phase 8 — Testing, Hardening, Inertness Guard

**Objective:** raise confidence from "passes fixtures" to "trustworthy on real charts."

**Tasks**
- Coverage: meaningful on `core/`, `rules/escalation.py`, `parsers/rbac.py` — the correctness-critical trio.
- Determinism across all three formats, **including path ordering**.
- Edge cases: multi-doc YAML, aggregated ClusterRoles (`aggregationRule`), cyclic binding graphs (must terminate), Helm-templated leftovers (`{{ }}` in values → skip with a warning), CRDs/unknown kinds, empty directory, very large manifest sets (performance sanity), duplicate resource names across namespaces.
- **Inertness guard (mandatory):** automated test asserting no fixture contains exploit tooling, real credentials, or attack scripts — only declarative misconfigured manifests.
- False-positive tuning: run against 3–5 **real** public Helm charts' rendered output; audit a sample of findings; tune confidence bands and fan-out caps; record calibration observations honestly in docs.
- Fuzzing: malformed manifests degrade gracefully; nothing is ever executed.

**Gate 8:** full suite green; determinism holds including paths; inertness guard passes; real-chart runs complete cleanly with calibrated, explainable findings; hardened fixture scores high.

**Risks:** over-tuning to the sampled charts (mitigate: variety; the rule semantics are the source of truth, not per-chart patches).

---

## Phase 9 — Packaging, CI/CD, Documentation

**Objective:** trivially installable, self-verifying, and adoptable unaided.

**Tasks**
- Finalize `pyproject.toml`; verify clean fresh-venv install.
- GitHub Actions (Appendix H): matrix over Python versions → install → `ruff` → `mypy` → `pytest` + coverage → **dogfood**: Bastion scans its own fixtures asserting expected exit codes (the escalation fixture trips `--fail-on P0`). Workflow itself SHA-pinned and least-privilege.
- Release workflow (tag → build → optional PyPI); tagged GitHub release suffices for v1.
- A copy-paste "Bastion as a CI gate" snippet for teams gating manifest changes.
- `README.md`: the threat in three sentences (RBAC grants compose non-obviously; `create pods` is effectively *become any SA here*; escalation is a graph problem, not a checklist); install; quickstart; **a fully worked 3-hop path example with its explanation — the README's selling moment**; `bastion paths` usage; extension guide; explicit **Limitations** (manifests ≠ live cluster; in-cluster RBAC absent from input is invisible; admission/PodSecurity enforcement assumed absent unless present in input; aggregated ClusterRoles resolved only from provided manifests; a clean scan is evidence, not proof).
- `CONTRIBUTING.md`: adding an escalation rule (derive edge + justification), adding a parser kind, the inert-fixture policy as a hard rule.
- `THREAT_MODEL.md` for Bastion itself: reads untrusted manifests → never executes, never contacts a cluster, redacts secret values.
- Docstrings throughout; rule catalog commented with FP rationale.

**Gate 9:** CI green on a clean checkout; fresh-venv install works; a newcomer installs, scans, and interprets a path from the README alone; a contributor adds a trivial escalation rule from CONTRIBUTING alone; Limitations honest and present.

**Risks:** overselling static analysis as cluster assurance (mitigate: Limitations written first, prominently — the manifests-≠-cluster caveat belongs in the README body, not a footnote).

---

## Phase 10 — Launch & Proof-of-Work

**Objective:** convert the tool into public credibility.

**Tasks**
- Run against several well-known public Helm charts; capture honest results. **If you find a genuinely exploitable escalation path in a real project's shipped manifests: coordinate disclosure privately with the maintainers; never publish a working exploit and never name-and-shame unverified.** Hard rule.
- Launch post (LinkedIn + longer README/blog): the RBAC-composition problem, what Bastion shows that per-resource linters don't (**lead with a real path diagram — it's the most demoable artifact of the whole four-tool suite**), honest limitations, prior art acknowledged (existing K8s RBAC tooling) with positioning on the explainable-path + offline + cross-linkage angle.
- Tagged v0.1.0 + changelog; a 90-second demo GIF showing `bastion paths --from ... --to cluster-admin` printing an explained chain.
- File good-first-issues (add escalation rule X, add parser kind Y).

**Gate 10:** public, installable, documented; launch post links a reproducible run with a real path; ≥1 good-first-issue filed.

**Risks:** irresponsible disclosure (mitigate: coordinated disclosure, no exploit publication, no unverified naming); overclaiming novelty (mitigate: acknowledge prior art plainly).

---

## Phase 11 — Post-Launch Roadmap (demand-driven)

- **Admission-policy awareness:** parse PodSecurity admission config / Kyverno / Gatekeeper policies present in input and *downgrade* E2 confidence when enforcement is provably present — the biggest accuracy gain available.
- **Optional live-read mode (opt-in, read-only):** `kubectl get -o yaml` ingestion helper with an explicit warning; default stays fully offline.
- **Diff mode:** compare two manifest snapshots and report *newly introduced* paths — the highest-value CI signal ("this PR creates a new route to cluster-admin").
- **Multi-cluster / multi-tenant analysis:** cross-namespace tenancy boundary violations.
- **Auto-remediation suggestions:** emit least-privilege Role YAML that removes an edge while preserving stated needs.
- **Suite integration:** a combined report across Bastion + Portcullis + Stowaway + Lattice — the portfolio thesis made literal.

Each item is its own mini-cycle against the existing spine.

---

## Master Risk Register

| Risk | Phase | Severity | Mitigation |
|---|---|---|---|
| Exploit tooling or real credentials in fixtures | all | Critical | Inert-fixture law + automated guard (Phase 8) |
| Nondeterministic path ordering breaks CI trust | 1 | High | Sort-before-expand; determinism test written before traversal code |
| Path explosion / combinatorial blowup | 1,3 | High | Shortest+N-alternates, max-depth, per-node fan-out caps |
| Wrong RBAC scoping or verb semantics | 2,3 | Critical | Unit tests on the matcher; both binding shapes in fixtures |
| Unexplainable paths erode trust | 2–6 | High | Justification required on every edge; enforced at Gate 2 |
| Overclaiming static analysis as cluster assurance | 9 | High | Limitations in README body; assumptions stated in output |
| Live-cluster access sneaking in | all | Critical | Files-only guarantee; no kubeconfig code paths at all |
| Finding-count noise burying real paths | 5,8 | Medium | Path-based prioritization; `--ignore-system` default-on; real-chart tuning |
| Irresponsible disclosure at launch | 10 | High | Coordinated disclosure; no exploits; no unverified naming |

---

## Master Definition of Done (v1)

- [ ] Clean-venv `pip install` → `bastion scan <manifests>` produces JSON + HTML + SARIF.
- [ ] All nine escalation rules, eight pod-security rules, and the isolation/hygiene sets pass fixture tests.
- [ ] Multi-hop path returned in correct order with a justification on **every** edge.
- [ ] Cross-linkage demonstrably raises a pod-security finding's priority when its SA is on a path.
- [ ] Graph determinism (including path ordering), cycle-safety, and `--max-depth` verified.
- [ ] `bastion paths --from X --to cluster-admin` returns the expected explained chain.
- [ ] Hardened clean fixture: zero findings above INFO, high posture score.
- [ ] `--fail-on` gates correctly; malformed manifests warn, never crash.
- [ ] Inertness guard passes; no cluster access; no network calls; secrets redacted.
- [ ] CI green and dogfoods Bastion on its own fixtures.
- [ ] README (with the worked path example + honest Limitations), CONTRIBUTING, THREAT_MODEL complete.
- [ ] Public tagged release + launch post linking a reproducible run with a real path diagram.

---

# Appendix A — Rule Catalog (id · signal · severity · confidence · FP note)

**Escalation (E):**
- **E1** `create pods` (or controller kinds) in ns → become any SA in ns · HIGH · HIGH · *FP: legitimate for CI/operators — the path, not the permission, is the finding.*
- **E2** `create pods` + no enforcing PodSecurity in input → node breach · HIGH · MEDIUM (assumption stated) · *FP: admission policy may exist outside the manifests.*
- **E3** `pods/exec`, `pods/attach` → inherit target pod's SA · HIGH · HIGH · *FP: common debug grant; still a real path.*
- **E4** `get/list/watch secrets` → token/credential takeover · HIGH · HIGH · *FP: narrow `resourceNames` reduces scope — must be honored.*
- **E5** `impersonate` users/groups/SAs · CRITICAL (wildcard) · HIGH · *FP: rarely legitimate outside auth proxies.*
- **E6** `create` rolebindings/clusterrolebindings, or `bind`/`escalate` verbs · CRITICAL · HIGH · *FP: operators managing RBAC legitimately.*
- **E7** `update`/`patch` roles/clusterroles → self-grant · CRITICAL · HIGH · *FP: same operator caveat.*
- **E8** `update`/`patch` workload controllers → alter podSpec → SA takeover · HIGH · HIGH · *FP: standard for deploy tooling.*
- **E9** `create serviceaccounts/token` → mint others' tokens · HIGH · HIGH · *FP: legitimate for some auth integrations.*

**Pod security (P):** P1 privileged · CRITICAL; P2 hostPID/IPC/Network · HIGH; P3 hostPath (esp. `/`, docker.sock, `/proc`) · HIGH–CRITICAL; P4 allowPrivilegeEscalation / missing runAsNonRoot · MEDIUM–HIGH; P5 dangerous capabilities · HIGH; P6 writable rootfs · LOW–MEDIUM; P7 token automount unnecessary · MEDIUM; P8 missing resource limits · LOW. *All escalate when the workload's SA is on a path.*

**Isolation (N):** N1 namespace with workloads, no NetworkPolicy · MEDIUM; N2 allow-all selectors · MEDIUM; N3 unrestricted egress · LOW–MEDIUM.

**Hygiene (H):** H1 wildcard verbs/resources · HIGH; H2 `cluster-admin` bound to non-system subject · CRITICAL; H3 default SA in use · MEDIUM; H4 dangling binding · LOW; H5 anonymous/unauthenticated grants beyond discovery · CRITICAL.

---

# Appendix B — Risk Scoring Truth Table (risk.py must satisfy)

| Scenario | Priority | Rationale |
|---|---|---|
| 2-hop path to CLUSTER_ADMIN | **P0** | Short chain to total compromise |
| E6/E7 (binding or role write), cluster-scoped | **P0** | Direct self-escalation to admin |
| H2 cluster-admin bound to non-system subject | **P0** | Admin granted outright |
| H5 anonymous granted beyond discovery | **P0** | Unauthenticated access into the graph |
| 3–4 hop path to CLUSTER_ADMIN or cluster secrets | **P1** | Real chain, more conditions |
| P1 privileged pod whose SA is on a path | **P1** | Cross-linkage escalation |
| E1/E3/E4 present, no complete path to terminal | **P1** | Strong local escalation, terminal unproven |
| P1 privileged pod, SA not on any path | **P2** | Serious misconfig, no proven chain |
| 5+ hop path (within max-depth) | **P2** | Long chain, many preconditions |
| H1 wildcard role, unbound or narrowly bound | **P2** | Latent over-permission |
| N1 missing NetworkPolicy | **P2** | Lateral-movement surface |
| P6/P8, H3, H4 isolated | **P3** | Hygiene |
| Hardened: least-privilege, non-root, policies present | **None** | No action |

*Precedence: terminal criticality first, then path length (shorter = worse), then max severity; confidence and corroboration break ties. A finding on a path always outranks the identical finding off-path.*

---

# Appendix C — Privilege Graph Schema

**Nodes:** `Subject(kind=SA|User|Group, name, namespace)`, `Role(name, namespace|cluster)`, `Workload(kind, name, namespace)`, `Namespace(name)`, `Secret(name, namespace)`, `Node()`, `CLUSTER_ADMIN` (synthetic terminal).

**Edges:** `BINDS_TO`, `GRANTS`, `RUNS_AS`, `MOUNTS`, `CAN_CREATE`, `CAN_EXEC`, `CAN_READ_SECRET`, `CAN_IMPERSONATE`, `CAN_BIND`, `CAN_ESCALATE`, `REACHES_NODE`.

**Every edge carries:** `justification` (plain language, appears verbatim in reports), `confidence`, `evidence{file, line, resource_ref}`.

**Terminals (high-value):** `CLUSTER_ADMIN`, cluster-wide secret access, `Node`.

**Traversal:** BFS from each non-system subject; sort nodes and outgoing edges by `(type, namespace, name)` before expanding; visited-set cycle guard; `max_depth` default 6; return shortest path per (source, terminal) plus up to 2 alternates.

---

# Appendix D — Assumption Disclosure (must appear in output)

Every report states these explicitly, because silently assuming them would be dishonest:
1. Analysis covers **only the manifests provided** — RBAC or workloads existing in-cluster but absent from input are invisible.
2. Admission enforcement (PodSecurity, Kyverno, Gatekeeper) is **assumed absent** unless present in the input; E2 confidence reflects this.
3. Aggregated ClusterRoles are resolved only from provided manifests.
4. Paths describe *permission-derived possibility*, not observed activity.
5. A clean scan is **evidence, not proof**.

---

# Appendix E — HTML Report Structure

1. **Header:** target path, scan time, version, resource counts by kind.
2. **Executive band:** posture score (0–100, prominent) + formula line; critical-path count; **headline path in one plain-English sentence** ("ServiceAccount `ci-runner` can reach cluster-admin in 2 steps").
3. **Attack paths section (the centerpiece):** each critical path as an inline SVG chain — left-to-right nodes, arrows labeled with edge type, each edge's justification beneath. Top-N shown, remainder summarized.
4. **Findings by category:** escalation / pod security / isolation / hygiene, each a table with resource, file:line, confidence, severity, priority, remediation, and an on-path flag.
5. **Assumption disclosure + limitations footer** (Appendix D verbatim).

Single file, inline CSS + hand-generated SVG, no external requests, secret values redacted.

---

# Appendix F — CLI Reference

```
bastion scan <path>
    --format {json,html,sarif,all}   default: html
    --out DIR                        default: ./bastion-report
    --fail-on {P0,P1,P2,P3}          exit nonzero if findings >= threshold
    --max-depth N                    path search depth, default 6
    --ignore-system                  skip system: subjects/roles (default on)
    --namespace NS                   repeatable; restrict scope
    --quiet
bastion paths <path> --from SUBJECT --to {cluster-admin,node,secrets}
bastion rules list                   print rule catalog + FP notes
bastion version
```
Recursively discovers `.yaml`/`.yml`/`.json`. Respects `.gitignore`. Unparseable doc → warn + LOW finding, continue. Unknown kinds skipped gracefully.

---

# Appendix G — Test Matrix

| Suite | Asserts |
|---|---|
| Graph | determinism under shuffled input; cycle termination; max-depth; shortest-path correctness |
| Risk model | full Appendix B truth table incl. path-length weighting and on-path escalation |
| RBAC parser | namespaced vs cluster bindings; wildcards; `resourceNames` narrowing; aggregation |
| Escalation (E1–E9) | per-rule matcher unit test + end-to-end edge-in-path test |
| Pod security (P1–P8) | per-rule fixture firing at correct severity |
| Cross-linkage | identical privileged pod scores higher when its SA is on a path |
| Isolation / hygiene | N1–N3, H1–H5 fire on fixtures, silent on hardened set |
| Emitters (×3) | schema validity; byte-determinism incl. path ordering; secret redaction |
| Edge cases | multi-doc, aggregated ClusterRoles, cycles, Helm leftovers, CRDs, empty dir, large sets |
| **Inertness guard** | no exploit tooling, real credentials, or attack scripts in any fixture |
| CLI | `--fail-on` codes; `paths` command correctness; `--namespace`/`--max-depth` scoping |
| Dogfood (CI) | Bastion scans own fixtures; escalation fixture trips `--fail-on P0` |

---

# Appendix H — GitHub Actions (shape)

```yaml
name: ci
on: [push, pull_request]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    strategy:
      matrix: { python: ["3.11", "3.12"] }
    steps:
      - uses: actions/checkout@<full-sha>
      - uses: actions/setup-python@<full-sha>
        with: { python-version: "${{ matrix.python }}" }
      - run: pip install -e ".[dev]"
      - run: ruff check .
      - run: mypy src/bastion
      - run: pytest --cov=bastion --cov-report=term-missing
      # dogfood: the escalation fixture must trip the gate
      - run: bastion scan tests/fixtures/escalation --fail-on P0 || test $? -eq 1
```

---

*Build the graph engine and the risk truth table with disproportionate care, prove the smallest real escalation end-to-end, then fan out the edges. Every gate is a real stop. The inert-fixture law is absolute. Paths — explainable, deterministic, justified edge by edge — are the product; everything else is delivery.*
