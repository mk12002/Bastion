# Changelog

All notable changes to Bastion are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] — 2026-07-24

First release. Everything below is new.

### The engine

- **Privilege graph** built in-house on the standard library. Nodes for
  subjects, roles, workloads, namespaces, secrets, nodes and a synthetic
  `CLUSTER_ADMIN` terminal; eleven edge types, each carrying a plain-language
  justification, a confidence level, and a file/line evidence reference.
- **Deterministic, cycle-safe path finding.** Breadth-first over simple paths,
  sorted before every expansion, bounded by `--max-depth`, a per-terminal
  alternates cap, and a global expansion budget that degrades to a
  truncated-but-labelled report rather than hanging.
- **Path-aware risk model.** Priority P0–P3 is a documented function of terminal
  criticality, path length, the rule's base priority, and confidence. An
  isolated misconfiguration ranks below the identical one that is provably part
  of a chain; graph context can raise a priority and never lowers one.
- **Posture score 0–100** from a published integer-only formula, printed in
  every report.

### Rules

- **Escalation E1–E14.** Pod creation, node breach, exec/attach, secret read,
  impersonation, binding creation, role modification, workload controller write,
  TokenRequest, `nodes/proxy`, CSR approval, admission-webhook control, provider
  identity-mapping ConfigMap, PersistentVolume creation.
- **Pod security P1–P8,** including `shareProcessNamespace` and `/var/log`
  hostPath detection, with `REACHES_NODE` edges that make a privileged pod part
  of a path rather than an isolated lint.
- **Isolation N1–N3** and **hygiene H1–H5.**
- **Cross-linkage:** a pod-security finding on a workload whose ServiceAccount
  lies on an escalation path is promoted one priority level.
- Every rule carries a **false-positive note**, printed by `bastion rules list`
  and embedded in every report.
- Every escalation finding names **the exact rule and binding to delete.**

### Correctness

- A namespaced RoleBinding never grants access to a cluster-scoped resource,
  however permissive the ClusterRole it names — enforced centrally in
  `Grant.matches` so no rule can forget it.
- `resourceNames` narrowing is honoured, except where Kubernetes itself ignores
  it (on `create`), which the report states.
- Kubernetes' privilege-escalation prevention lowers E6/E7 confidence and is
  named in the justification when the `escalate` verb is absent.
- Subresources are distinct resources: `pods` does not match `pods/exec`.
- Aggregated ClusterRoles are resolved from the provided manifests, and the
  limitation is stated in every report.

### Interfaces

- `bastion scan` with JSON, self-contained HTML (inline SVG path diagrams, no
  JavaScript, no external requests) and SARIF 2.1.0 output.
- `bastion paths --from <subject> --to <terminal>` — the focused query.
- `bastion diff <baseline> <candidate>` — newly introduced escalation paths
  between two manifest trees, with `--fail-on-new-path` and `--fail-on-new`.
  Identity is by fingerprint, so line shifts and file renames do not manufacture
  findings.
- `bastion rules list` — the full catalog with false-positive notes.
- `--fail-on P0..P3` merge gate; exit codes 0/1/2.

### Guarantees

- **Files only.** No kubeconfig, no API-server call, no network at scan time —
  enforced by an AST check over the whole package, plus a CI job that runs a
  full scan with every socket operation blocked.
- **Never executes input.** No `eval`, `exec`, `compile`, `subprocess`.
- **Secret values never read and never emitted,** with output-side redaction as
  a second layer.
- **Deterministic:** byte-identical output across runs in all three formats,
  path ordering included.
- **Inert fixtures,** enforced on every commit.

### Documentation

- README with a worked four-hop example and generated diagrams.
- `docs/VISION.md`, `docs/PRIOR_ART.md` (honest comparison with KubeHound,
  rbac-police, KubiScan, rbac-tool and the manifest linters),
  `docs/THREAT_MODEL.md`, `docs/CI_RECIPES.md`, `docs/CALIBRATION.md`.
- `docs/images/` and `docs/samples/` generated from real fixtures through the
  real emitters by `tools/generate_docs_assets.py`; CI fails if they drift.

### Known gaps

- **Real-chart calibration has not been run.** See `docs/CALIBRATION.md`.
  False-positive rates against third-party charts are unknown.
- Admission policy detection is presence-based; Kyverno and Gatekeeper policy
  *rules* are not parsed.
- Conjunctive escalations (E11, E14) are collapsed into a single edge whose
  justification names both preconditions, rather than modelled as hyperedges.
- Rules are Python, not a user-editable policy language.

[Unreleased]: https://github.com/bastion-sec/bastion/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/bastion-sec/bastion/releases/tag/v0.1.0
