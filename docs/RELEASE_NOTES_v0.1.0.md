# Bastion v0.1.0

The first public release of Bastion — an **offline, deterministic** Kubernetes
RBAC and pod-security attack-path analyzer. It reads manifests and tells you
which identities can reach cluster-admin, the node, or cluster secrets, and
through what chain — with a plain-language justification and file:line evidence
for every step.

> Paste this into the GitHub Release body when you publish the `v0.1.0` tag.
> See [`RELEASING.md`](https://github.com/mk12002/Bastion/blob/main/RELEASING.md) for the full flow (including Zenodo/DOI).

## Highlights

- **Privilege graph, in-house on the standard library.** Subjects, roles,
  workloads, namespaces, secrets, nodes, and a synthetic `CLUSTER_ADMIN`
  terminal; deterministic, cycle-safe breadth-first pathfinding, bounded by
  `--max-depth`, a per-terminal alternates cap, and a global expansion budget.
- **34 rules across five families** — escalation (E1–E14), pod security (P1–P8),
  isolation (N1–N3), hygiene (H1–H5), loader (L1–L2) — each carrying a
  false-positive note and the exact rule/binding to delete.
- **Admission-aware.** E2 (pod-creation → node breach) is silenced only by an
  admission policy Bastion can *prove* blocks a privileged pod — a Kyverno policy
  in `Enforce` mode targeting pod security (honouring `match`/`exclude`
  namespaces), a Gatekeeper Constraint in `deny` mode, or a
  `pod-security.kubernetes.io/enforce` label.
- **Path-aware scoring** and a saturating posture score (0–100) from a published,
  integer-only formula, printed in every report.
- **Remediation synthesis.** Every escalation finding carries a labelled
  least-privilege suggestion — a narrowed rule for a wildcard or an
  un-`resourceNames`'d read, a removal for an RBAC write.
- **Three outputs:** canonical JSON, self-contained HTML (inline SVG, no
  JavaScript, no external requests), and SARIF 2.1.0.
- **Four commands:** `scan`, `paths`, `diff`, `rules`. `--fail-on P0..P3` and
  `diff --fail-on-new-path` are the merge gates.

## Guarantees, enforced by tests

- **Files only** — no kubeconfig, no API-server call, no network at scan time,
  enforced by an AST check over the whole package plus a CI job that scans with
  every socket blocked.
- **Never executes input** — no `eval`, `exec`, `compile`, `subprocess`.
- **Secret values never read or emitted**, with output-side redaction as a second
  layer.
- **Deterministic** — byte-identical output across runs, path ordering included.

## Evidence

Calibrated on **nine real public Helm charts** (374 rendered manifests): 210
findings, 57 P0, 49 escalation paths, posture range 18–93. Head-to-head against
kube-score (0 RBAC findings) and checkov (RBAC lints, but 0 escalation *paths*).
See [`docs/CALIBRATION.md`](CALIBRATION.md) and [`docs/COMPARISON.md`](COMPARISON.md).

## Install

```bash
pip install bastion-k8s
```

Requires Python 3.11+. One runtime dependency: `ruamel.yaml`.

## Known limitations

Stated honestly in [`docs/ROADMAP.md`](ROADMAP.md): admission `namespaceSelector`
and CEL `ValidatingAdmissionPolicy` are not evaluated; conjunctive escalations
(E11/E14) are modelled as single edges; the E6/E7 permission delta is computed
for the cluster-admin case only.

**Full changelog:** [`CHANGELOG.md`](https://github.com/mk12002/Bastion/blob/main/CHANGELOG.md).
