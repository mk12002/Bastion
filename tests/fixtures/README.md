# Test fixtures

Every file in this tree is a **declarative Kubernetes manifest and nothing else**.

The inert-fixture law, enforced by `tests/test_inertness.py`:

- Fixtures may be genuinely misconfigured — a ServiceAccount that really does hold
  `create pods` plus cluster-wide `get secrets` is the point.
- Fixtures may **never** contain exploit tooling, container-breakout payloads,
  attack automation, shell scripts, real credentials, real hostnames, or real
  cluster identifiers — not live, not commented out.
- Container images are unresolvable placeholders under `.invalid`, a reserved TLD
  that can never be registered (RFC 2606).
- Secrets carry no `data` or `stringData` at all.

Bastion reports escalation paths. It never walks them, and neither do its fixtures.

| Directory | Purpose |
|---|---|
| `escalation/` | The two-hop known answer: pod-create → SA takeover → cluster secrets |
| `chain/` | The four-hop, four-edge-type chain used as the README worked example |
| `rules/e2 … e9/` | One minimal fixture per namespaced escalation rule |
| `rules/e10-e14/` | The cluster-scoped primitives: kubelet proxy, CSR approval, admission webhooks, provider auth ConfigMap, PersistentVolume creation |
| `scope/` | A RoleBinding naming a wildcard ClusterRole. Bastion must report the namespaced escalations and **none** of the cluster-scoped ones |
| `podsec/` | P1–P8, one workload per failure mode |
| `crosslink/on-path`, `crosslink/off-path` | Identical privileged pod, with and without a path |
| `diff/before`, `diff/after` | The same tree with one grant added; the diff must report the newly introduced routes |
| `isolation/` | N1–N3 |
| `hygiene/` | H1–H5 |
| `hardened/` | Least privilege, non-root, policies present — the clean baseline |
| `cyclic/` | Mutually-escalating subjects; must terminate |
| `edgecases/` | Multi-doc, aggregation, CRDs, `List` exports, malformed, Helm leftovers |
| `empty/` | An empty scan path |

## Two fixtures that must not drift

- **`crosslink/on-path/workload.yaml` and `crosslink/off-path/workload.yaml` are
  byte-identical below the first document separator.** If they diverge, the
  cross-linkage test proves nothing, so a test asserts they match.
- **`hardened/` must stay silent.** A scan of it produces zero findings and a
  posture score of 100. If a change to a rule makes it noisy, the rule is too
  broad — that fixture is the calibration reference for the whole rule set.
