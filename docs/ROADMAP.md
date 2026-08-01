# Roadmap and known limitations

This is the honest ledger. It records what Bastion does *not* yet do, where its
model is an approximation, and what is a deliberate boundary rather than a
missing feature. A security tool that hides its blind spots is worse than one
that names them, because a reader who knows the edges can compensate; a reader
who trusts a silent gap cannot.

Entries are grouped: **deliberate boundaries** (will not change), **model
approximations** (correct-but-partial, documented in the affected rule's
false-positive note), and **planned work** (not built yet). The
[non-goals in VISION.md](VISION.md) bound the whole thing — Bastion is a
review-time, files-only, explainable analyzer, and nothing here changes that.

---

## Recently closed

Kept short, so the ledger stays about what remains. See
[CHANGELOG.md](CHANGELOG.md) for detail.

- **Admission detection now parses policy mode and target.** Rule E2 is silenced
  only by an admission policy Bastion can *prove* blocks a privileged pod — a
  Kyverno policy in `Enforce` mode targeting pod security, a Gatekeeper
  Constraint in `deny` mode, or a `pod-security.kubernetes.io/enforce` label.
  Audit-mode and unrelated policies no longer create a false negative.
  (`tests/test_admission.py`.)
- **Property-based matcher tests.** The RBAC matcher's invariants — above all the
  cluster-scope chokepoint — are now checked across thousands of generated
  inputs. (`tests/test_rbac_matcher_properties.py`.)
- **Packaging.** PyPI-ready (`bastion-k8s`), a non-root `Dockerfile`, a reusable
  GitHub Action (`action.yml`), a `.pre-commit-config.yaml`, and a
  trusted-publishing release workflow.

---

## Deliberate boundaries (these will not change)

### No git-native diff (no subprocess)

`bastion diff` compares two manifest *trees* you have already checked out; it
does not shell out to `git` to fetch a base revision itself. This is not an
oversight. Bastion's headline safety property is *no code execution on input*,
enforced by an AST check (`tests/test_hardening.py`) that fails the build if the
package references `subprocess`, `os.system`, `eval`, `exec`, or `compile`.
Spawning `git` would breach exactly that guarantee. The supported pattern is to
let the CI system do the checkout (it already has the credentials and the
sandbox for it) and hand Bastion two directories:

```bash
git worktree add /tmp/base "$GITHUB_BASE_REF"
bastion diff /tmp/base . --fail-on-new-path
```

The recipes in [CI_RECIPES.md](CI_RECIPES.md) do exactly this for GitHub, GitLab
and Jenkins.

### No live-cluster mode, no remediation *application*

Bastion reads files and writes reports. It never contacts a cluster and never
mutates one. Remediation *synthesis* (below) is on the roadmap; remediation
*application* is not, and belongs to a GitOps pipeline that a human reviews.

---

## Model approximations (correct, but partial)

Each of these is stated in the affected rule's false-positive note, printed by
`bastion rules list` and embedded in every report — so a reader meets the caveat
at the finding, not only here.

### Admission-policy scope is coarse

The admission parser decides *mode* (enforce vs audit) and *target* (pod
security vs unrelated) well, but *scope* coarsely:

- A Kyverno `ClusterPolicy` is treated as cluster-wide. Kyverno rules can carry
  `match`/`exclude` namespace selectors that narrow them; those are not parsed,
  so a cluster-wide-looking policy that in fact only covers one namespace would
  silence E2 too broadly. A namespaced Kyverno `Policy` is correctly scoped to
  its own namespace.
- A native `ValidatingAdmissionPolicy` (CEL) plus its `Deny` binding is **not**
  evaluated — the CEL expression is not interpreted — so a cluster relying
  solely on VAP for pod security will still see E2 fire. This is the
  false-negative-safe direction (Bastion reports the risk rather than hiding it).
- A `ValidatingWebhookConfiguration` points at an external service whose logic
  Bastion cannot read, and a `PodSecurityPolicy`'s real effect depends on the
  admission plugin and RBAC. Both are recorded but treated as non-enforcing.

### Conjunctive escalations are single edges, not hyperedges

E11 (create *and* approve a CSR) and E14 (create a hostPath PersistentVolume
*and* cause a pod to bind it) are genuine *conjunctions*: two preconditions that
must both hold. The privilege graph is an ordinary directed graph, so each is
modelled as one edge whose justification names both preconditions, rather than
as a hyperedge with two tails. The finding is correct and the justification is
complete; what is approximated is the *graph shape*, which matters only if you
consume the raw edge list expecting hyperedge semantics. Confidence is lowered
when only one half of the pair is present in the input.

### Privilege-escalation prevention is a heuristic, not a computed delta

For E6 (binding creation) and E7 (role modification), the Kubernetes API server
refuses to grant permissions the subject does not already hold unless the
subject also has the `escalate` verb. Bastion lowers confidence and states the
caveat when `escalate` is absent — but it does **not** compute the permission
*delta* the API server actually evaluates (the subject's current permissions
versus the role being bound). It uses the presence of the `escalate` verb as a
proxy. So Bastion flags the risk; it does not assert the binding would be
accepted. Computing the true delta is planned work (below).

### Secret-read token takeover is weaker on modern clusters

E4 treats `get/list/watch secrets` as a route to ServiceAccount tokens. Since
Kubernetes 1.24, a ServiceAccount no longer gets an auto-generated long-lived
token Secret; tokens are TokenRequest-projected and not stored in a readable
Secret. So on a modern cluster, reading Secrets does not by itself yield a usable
SA token unless a legacy token Secret was created explicitly. The read still
exposes every credential *actually stored* in a matched Secret, which is why the
finding stands — but the token-takeover angle specifically is weaker than it was
pre-1.24. Noted in E4's false-positive note.

---

## Planned work (not built yet)

### Remediation synthesis

Every escalation finding already names the exact rule and binding to delete.
The next step is to emit the *replacement*: a minimal, narrowed Role (or a
`resourceNames`-scoped rule) that keeps the workload working while removing the
escalation, as a suggested patch. Requires modelling what the workload actually
uses, which the manifests only partially reveal — so it would be a *suggestion*,
clearly labelled, never an auto-applied change.

### A user-editable rule language

Rules E1–E14, P1–P8, N1–N3 and H1–H5 are Python functions over the graph. This
is fast and precise but not extensible without a code change. A declarative rule
form (Rego, or a small purpose-built matcher DSL) would let an operator add an
organisation-specific rule without forking. The design constraint is that it
must stay offline and non-executing — a Rego evaluator embedded in-process, not
a shell-out.

### True permission-delta computation for E6/E7

See the heuristic note above. Computing the subject's current effective
permissions and diffing them against the role being bound would let Bastion state
whether privilege-escalation prevention actually blocks the binding, turning a
MEDIUM heuristic into a HIGH-confidence computed result.

---

## Testing and calibration debt

- **The calibration corpus is nine charts.** Real-world false-positive rates are
  characterised on nine public Helm charts (see [CALIBRATION.md](CALIBRATION.md)),
  which is enough to have found three real bugs but not enough to publish a rate.
  The corpus should grow, and be re-rendered after the admission-parsing change
  (which can only raise E2 counts, never lower them — the change is monotonic).
- **The checkov head-to-head is partial.** [COMPARISON.md](COMPARISON.md)
  measures kube-score thoroughly; the checkov comparison covers fewer rule
  families and should be completed on the same corpus.
- **Re-running calibration needs `helm` and network**, which the offline scan
  environment deliberately lacks; it is a maintainer task run outside CI.

---

*If you find a gap not listed here, that is a documentation bug — please open an
issue. The value of this file is that it is complete.*
