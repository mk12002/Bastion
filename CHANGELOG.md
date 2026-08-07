# Changelog

All notable changes to Bastion are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Packaged as a product (src/ layout, examples, docs site, community files)

- **src/ layout.** The package moved to `src/bastion/` — the modern packaging
  default that prevents tests from importing the un-installed source tree. All
  590+ tests, the wheel build, mypy, and coverage verified under the new layout.
- **`examples/`** — a self-contained vulnerable manifest set and its hardened
  counterpart, plus runnable `python_api.py`, `find_paths.py`, and `diff_gate.py`,
  a CI snippet, and a README. Kept honest by `tests/test_examples.py`.
- **Documentation site.** `mkdocs.yml` (MkDocs Material) builds the curated docs
  into a site, published to GitHub Pages by a new `docs` workflow.
- **Community-health files** at the repository root: `CONTRIBUTING.md` and
  `CHANGELOG.md` moved up from `docs/`, a new `CODE_OF_CONDUCT.md` (Contributor
  Covenant 2.1), and `requirements.txt`.
- **GitHub polish.** Issue templates (bug/feature) with a security-report
  redirect, a pull-request checklist template, `dependabot.yml` (weekly pip +
  actions), and a `codeql.yml` static-analysis workflow.

### Remediation synthesis

Every escalation finding now carries a labelled least-privilege **suggestion**,
synthesised from the offending rule (`bastion/rules/remediation.py`): a narrowed
rule (with a concrete YAML snippet) for a wildcard verb/resource or an
un-`resourceNames`'d Secret/ConfigMap read, and a removal recommendation for an
RBAC write. It is explicitly "a starting point, not a drop-in" — the complete
minimal Role needs the workload's real usage, which manifests don't fully reveal.
20 new assertions in `tests/test_remediation.py`.

### E6/E7 privilege-escalation prevention is now a computed result

The `escalate`-verb check is no longer a pure heuristic. Bastion computes whether
the subject already holds cluster-admin-equivalent permissions (`*`/`*`/`*`) in
the scanned manifests and states the prevention outcome accordingly — decided for
the cluster-admin case, with an honest scoped assumption otherwise. The report
now says "Bastion computed that…" instead of "confirm whether that check applies."
The general non-admin-role delta remains future work (see `docs/ROADMAP.md`).

### Admission scope: Kyverno match/exclude namespaces

Building on the mode/target parsing below, a Kyverno `ClusterPolicy`'s
`match`/`exclude` namespace lists (and Gatekeeper `excludedNamespaces`) are now
honoured, so a policy that only covers some namespaces no longer silences E2
cluster-wide. A label-based `namespaceSelector` is treated as an unresolved
restriction (never widened to cluster-wide) — the false-negative-safe direction.

### Calibration re-run and checkov head-to-head completed

Re-ran the nine-chart corpus (2026-08) on the mode-parsing engine: 374 manifests,
210 findings, 57 P0, 49 escalation paths — up from 208/55/47, confirming the
admission change is monotonic (`docs/CALIBRATION.md`). Completed the checkov
head-to-head on the same corpus (`docs/COMPARISON.md`): checkov scans the charts
fine (405 resources, 366 failed checks, ~58 RBAC-relevant) but emits zero
escalation *paths*; the earlier "0 resources" was a cross-drive tooling artefact,
now corrected. Includes a verified scope example — checkov flags a namespaced
RoleBinding as "read all secrets"; Bastion's E4 correctly scopes it to one
namespace.

### Admission detection now parses policy rules, not just presence

The largest correctness fix since 0.1.0. Rule E2 (pod creation → node breach)
used to be silenced by the mere *presence* of any Kyverno or Gatekeeper resource
— including one in audit mode, or one that constrained something unrelated like
required labels. That is a false negative: it hid a real node-breach path behind
a policy that would never stop it. Admission detection now parses each policy's
**mode** and **target**, so E2 is silenced only by a policy Bastion can prove
blocks a privileged pod:

- a Kyverno `(Cluster)Policy` in `Enforce` mode (top-level or per-rule
  `failureAction`) with a validate rule that references pod security;
- a Gatekeeper Constraint (detected by the `constraints.gatekeeper.sh` API
  group) in `deny` mode whose kind or parameters target pod security;
- a `pod-security.kubernetes.io/enforce` namespace label at baseline/restricted.

Audit-mode policies, unrelated policies, external webhooks and deprecated PSPs
are recorded but no longer silence E2. The change is **monotonic** — E2 can only
fire *more*, never less. 20 new tests in `tests/test_admission.py`; scope and
VAP limitations are recorded in `docs/ROADMAP.md`.

### Property-based tests for the RBAC matcher

`tests/test_rbac_matcher_properties.py` checks the matcher's invariants across
thousands of generated inputs (Hypothesis), most importantly the cluster-scope
chokepoint: no namespaced binding, however permissive the ClusterRole it names,
ever grants a cluster-scoped resource. A matching bug does not miss a finding —
it invents an escalation path — so this is the function most worth fuzzing.

### Packaging and distribution

- Published as **`bastion-k8s`** on PyPI; install name reconciled everywhere.
- **`Dockerfile`** — a minimal, non-root, offline scanner image.
- **`action.yml`** — a reusable GitHub Action wrapping the diff/scan gate.
- **`.pre-commit-config.yaml`** — local lint/type/gate hooks, including Bastion
  gating its own escalation fixture.
- **`.github/workflows/release.yml`** — tag → build → offline-verify → publish
  via PyPI Trusted Publishing (no long-lived token).
- **`docs/ROADMAP.md`** — a complete, honest ledger of remaining gaps,
  approximations, and deliberate boundaries.
- Placeholder repository URLs corrected to `mk12002/Bastion`; the two README
  hero diagrams moved into `docs/images/` (one generator, one drift guard).

### Correctness notes made explicit

The false-positive notes for E4, E6 and E7 now state their approximations
outright: E4's token-takeover angle is weaker on clusters ≥1.24 (projected
tokens are not stored in a readable Secret); E6/E7 use the `escalate` verb as a
*heuristic*, not the computed permission delta the API server evaluates.

### Calibrated against real charts

Ran Bastion over 9 real public Helm charts (368 rendered manifests:
argo-cd, kube-prometheus-stack, kyverno, cert-manager, ingress-nginx, and
others). Full results in `docs/CALIBRATION.md`; head-to-head vs kube-score and
checkov in `docs/COMPARISON.md`. The exercise found and fixed three real bugs:

### Fixed

- **Silent false negative on rendered charts.** Files containing `{{ }}` inside
  *values* (Grafana dashboard JSON, Prometheus alert annotations) were skipped
  wholesale, discarding 122 real documents on kube-prometheus-stack and reporting
  a perfect score. Template detection now inspects only the resource *identity*,
  so a rendered manifest with braces in its values is analysed normally. New rule
  `L2` distinguishes an unrendered template from an unparseable file.
- **Posture score saturation.** The linear score clamped six of nine real charts
  to a flat, useless 0. Replaced with a hyperbolic curve that saturates,
  preserving ordering across the whole range (real charts now score 18–93).
- **Redundant escalation findings on already-admin subjects.** A subject bound to
  a `*`/`*`/`*` ClusterRole tripped all fourteen escalation rules (29 P0s on
  argo-cd), burying the binding itself. Such findings are now demoted to P3 with
  an explanation; the `H2` binding finding stays at P0.

### Added

- 21 SVG-geometry guard tests: every generated diagram is checked for
  overlapping text and text past the viewBox edge, with width estimates unified
  across the generator, the emitter, and the validator.

### Hardened

A dedicated security pass on the untrusted-input surface, with 26 new tests in
`tests/test_hardening.py` and a `SECURITY.md` policy:

- **Input bounds made real.** A 100,000-file discovery cap and a regular-file
  check (a FIFO/device with a manifest suffix is skipped, not read) join the
  existing 20 MB per-file cap. Directory symlinks are explicitly not followed.
  A YAML alias bomb is verified bounded; a pathologically nested document is
  caught as a malformed file instead of crashing; the misleading "alias bomb"
  comment that claimed a non-existent protection was replaced with the real one.
- **JSON and SARIF are now HTML-embedding-safe.** `<`, `>` and `&` are
  unicode-escaped, so a resource name like `</script><svg onload=…>` cannot break
  out of a `<script>` block in a web UI. Output stays valid JSON.
- **Redaction gap closed.** A value written `key=<base64>` was not redacted
  because the boundary check excluded `=`; it now is. Redaction is also
  depth-bounded so it can never overflow the stack on hostile nesting.
- **Non-finite JSON constants** (`NaN`, `Infinity`) are rejected on the
  strict-JSON path.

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

[Unreleased]: https://github.com/mk12002/Bastion/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/mk12002/Bastion/releases/tag/v0.1.0
