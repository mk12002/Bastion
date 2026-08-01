# Calibration

> **Status: re-run 2026-08 on 9 real public Helm charts, with the mode-parsing
> admission engine.** Bastion was run over 374 rendered manifests from
> widely-used charts. The exercise surfaced three real bugs (all fixed and
> regression-tested), and this table is the current, reproducible result.
> Reproduce with `tools/calibrate.py` (procedure at the end of this page).

A rule set that has only ever seen its own fixtures is tuned to its own
fixtures. Fixtures prove a rule *can* fire correctly; only real charts show
whether it fires *too often* — or, worse, silently fails to fire at all.

## Results

Chart versions rendered (`helm template`, no `--include-crds` except cert-manager
which needs its CRDs to be analysable):

| Chart | Chart ver | App ver |
|---|---|---|
| `ingress-nginx/ingress-nginx` | 4.15.1 | 1.15.1 |
| `prometheus-community/kube-prometheus-stack` | 88.0.1 | v0.93.0 |
| `jetstack/cert-manager` | v1.21.1 | v1.21.1 |
| `prometheus-community/prometheus-node-exporter` | 4.56.1 | 1.12.1 |
| `argo/argo-cd` | 10.2.2 | v3.4.6 |
| `argo/argo-workflows` | 1.0.23 | v4.0.8 |
| `kyverno/kyverno` | 3.8.2 | v1.18.2 |
| `grafana/grafana` | 10.5.15 | 12.3.1 |
| `grafana/promtail` | 6.17.1 | 3.5.1 |

| Chart | Docs | Findings | P0 | Paths | Posture | Time |
|---|---|---|---|---|---|---|
| argo-cd | 59 | 67 | 15 | 19 | 18 | 3.2s |
| kube-prometheus-stack | 122 | 34 | 8 | 9 | 25 | 0.6s |
| kyverno | 80 | 36 | 10 | 7 | 27 | 5.8s |
| cert-manager | 50 | 21 | 11 | 7 | 26 | 1.3s |
| argo-workflows | 25 | 15 | 8 | 4 | 35 | 0.1s |
| ingress-nginx | 18 | 12 | 4 | 2 | 46 | 0.1s |
| promtail | 5 | 8 | 1 | 1 | 61 | 0.0s |
| prometheus-node-exporter | 3 | 8 | 0 | 0 | 88 | 0.0s |
| grafana | 12 | 9 | 0 | 0 | 93 | 0.0s |
| **Total** | **374** | **210** | **57** | **49** | median **35** | max **5.8s** |

**Headline paths Bastion produced** (the demoable output — each is a real grant
in the shipped chart, verifiable at the cited file:line):

- `argo-cd/argocd-application-controller` → cluster-admin (holds `create`/`bind`/
  `escalate` on RBAC — a 1-hop, HIGH-confidence self-promotion).
- `cert-manager/cert-manager-cainjector` → cluster-admin (admission-webhook
  write).
- `ingress-nginx/ingress-nginx-admission` → cluster-admin (admission-webhook
  write).
- `kube-prometheus-stack/…-admission` → cluster-admin (admission-webhook write).
- `kyverno/kyverno-admission-controller` → cluster-admin.
- `argo-workflows/argo-workflows-server` → every Secret in the cluster.
- `promtail/promtail` → the node (hostPath onto `/var/log`, plus `nodes/proxy`).

### What the admission-parsing change did to these numbers

The engine that produced this table parses each admission policy's *mode* and
*target*, so E2 (pod-creation → node breach) is silenced only by a policy that
*provably* blocks a privileged pod — not by the mere presence of a Kyverno or
Gatekeeper resource. Comparing against the previous presence-based run (368 docs,
208 findings, 55 P0, 47 paths) on the same nine charts: findings 208 → **210**,
P0 55 → **57**, critical paths 47 → **49**. The counts moved *up*, never down —
the change is monotonic, and the small rise is E2 no longer being silenced by
non-enforcing policy resources (mostly on `kyverno`, the one chart that ships
them). The posture range (18–93) is unchanged. This is the calibration doing its
job: a correctness fix showed up as *more* real findings, in the safe direction.
Regression-tested in `tests/test_admission.py`.

### Honest reading of these numbers

- **Paths on real charts are short — mostly 1–2 hops, not the 4-hop chain in the
  README.** Real charts tend to grant escalation *directly* (an admission
  controller that can rewrite its own webhook) rather than through a long
  composed chain. The chains are shorter than the demo, and they are real.
- **Most 1-hop paths are admission controllers with webhook or CSR permissions.**
  These are *true positives, inherent* to what the component does — an admission
  controller needs to manage admission webhooks. They are correct findings, and
  the false-positive note on E11/E12 says so. The value is that Bastion *names
  and explains* them where a pod-hygiene linter is silent; whether to act is the
  operator's call.
- **The posture range is healthy (18–93).** grafana and node-exporter, which
  hold little RBAC, score 88–93; the RBAC-heavy operators score in the 20s. This
  is the saturating-score fix working — before it, six of nine charts scored a
  flat, useless 0.
- **Performance is fine.** The slowest scan (kyverno, 88k lines of CRDs) took
  under 6s; nothing hit the traversal budget.

## Bugs this exercise found (all fixed, all regression-tested)

1. **Silent false negative on rendered charts (the worst kind).**
   `kube-prometheus-stack` embeds Grafana dashboard JSON containing `{{instance}}`
   and Prometheus alert annotations containing `{{ $labels.pod }}`. An earlier
   version searched the raw file text for `{{` and skipped the whole file,
   discarding **122 documents including 5 ClusterRoles and 2 webhook configs**,
   then reported a perfect posture of 100. A clean score on an unanalysed file is
   the most dangerous failure a security tool can have. Fixed: template detection
   now looks only at whether a resource's *identity* (kind/name/namespace) parsed
   as a scalar — an unrendered template never does, a real manifest always does.
   Guarded by `test_rendered_manifests_containing_braces_are_still_parsed`.
2. **Posture score saturation.** The linear score subtracted penalties from 100
   and clamped at zero, so six of nine charts scored exactly 0 — useless for
   comparing charts or tracking a fix. Replaced with a hyperbolic curve that
   saturates instead of clamping. Guarded by
   `test_score_saturates_rather_than_clamping`.
3. **Redundant P0 flood on already-admin subjects.** argo-cd's controller is
   bound to `*`/`*`/`*`, so all fourteen escalation rules fired on it — 29 P0s,
   burying the one finding that matters (the binding itself). A subject that
   already holds cluster-admin has nothing to escalate to, so its escalation
   findings are now demoted to P3 with an explanation, leaving the H2 binding
   finding at P0. Guarded by
   `test_escalation_findings_on_an_admin_subject_are_demoted`.

## How this compares to other tools

Run on the same charts — see [`COMPARISON.md`](COMPARISON.md) for the full
method and numbers. In one line: **kube-score produced 408 findings across the
nine charts and not one was about RBAC or an escalation path**, because it lints
pods one at a time. Bastion found 47 escalation paths on the same input.

---

## Why this matters more than test coverage

Kubernetes configuration generates enormous finding counts if you lint
everything. Bastion's defence is path-based prioritisation — the top of the
report is meant to be the part worth reading. That claim is only true if:

1. **P0 is rare and always real.** A P0 that turns out to be routine teaches the
   team to skip P0s, and then the gate is decoration.
2. **The hardened baseline generalises.** `tests/fixtures/hardened/` scores 100.
   A genuinely well-configured third-party chart should score high too. If it
   does not, a rule is too broad.
3. **Confidence bands mean something.** MEDIUM should correspond to a
   meaningfully higher false-positive rate than HIGH. If they are
   indistinguishable in practice, the distinction is noise.

---

## Procedure

### 1. Build the corpus

Pick 5–10 charts that differ in shape: an application, an operator, a
node-level agent, an ingress controller, a database. Operators and node agents
matter most — they legitimately hold the permissions Bastion flags, so they are
where false positives will concentrate.

```bash
mkdir -p /tmp/corpus
for chart in \
    ingress-nginx/ingress-nginx \
    prometheus-community/kube-prometheus-stack \
    jetstack/cert-manager \
    bitnami/postgresql \
    grafana/loki
do
  name="${chart##*/}"
  helm template "$name" "$chart" --namespace "$name" > "/tmp/corpus/$name.yaml"
done
```

Render, do not scan the chart source: Bastion refuses unresolved templates by
design.

### 2. Scan and record

```bash
for f in /tmp/corpus/*.yaml; do
  name="$(basename "$f" .yaml)"
  bastion scan "$f" --format json --out "/tmp/results/$name" --quiet
done
```

### 3. Audit a sample by hand

For each chart, take **every P0 and P1** and at least ten random P2/P3 findings,
and classify each one:

| Verdict | Meaning |
|---|---|
| **True positive, actionable** | A real over-permission the maintainer could narrow |
| **True positive, inherent** | The permission is genuinely required for what the component does (a CNI plugin really does need `privileged`) |
| **False positive** | Bastion is wrong about the Kubernetes semantics, the scope, or the resource |

Only the third category is a bug. The second is the category to watch: if most
P0s are "inherent", the *priority model* is miscalibrated even though every
individual finding is correct.

### 4. Record the result here

| Chart | Version | Findings | P0 | P1 | Posture | Critical paths | FP verdict |
|---|---|---|---|---|---|---|---|
| _(pending)_ | | | | | | | |

### 5. Tune — carefully

If a rule over-reports:

- **Prefer narrowing the rule's semantics** over adding an exception. If E13
  fires on every `kube-system` ConfigMap write, the fix is a tighter
  `PROVIDER_AUTH_CONFIGMAPS` check, not a suppression list.
- **Prefer lowering confidence** over deleting a rule. A MEDIUM finding with an
  honest precondition is more useful than silence.
- **Prefer improving the false-positive note.** Often the finding is correct and
  the report simply failed to tell the reader why it might not matter for them.
- **Never tune to a specific chart.** The rule semantics are the source of
  truth. A patch that makes one chart quiet and changes nothing conceptual is a
  patch that will be wrong for the next chart.

Every tuning change needs a fixture demonstrating the case that motivated it,
and the hardened fixture must stay silent.

---

## Expected findings, and why they are not bugs

These will appear on almost any real corpus. They are correct, and the report is
supposed to say so:

- **Operators tripping E6/E7.** Anything that manages RBAC on your behalf holds
  binding-creation or role-write rights. That is a genuine path to cluster-admin;
  the mitigation is scoping and review, not silence. The false-positive note
  says exactly this.
- **Node agents tripping P1/P2/P3.** CNI plugins, storage drivers and log
  shippers need privileged mode, host namespaces and host paths. Correct
  findings, inherent to the component.
- **N1 across the board.** Most charts ship workloads and no NetworkPolicy,
  because policy is usually managed centrally rather than per chart. This is
  MEDIUM severity with a clear FP note for that reason.
- **E1 on any CI or operator identity.** `create pods` genuinely is "become any
  ServiceAccount here". The path, not the permission, is the finding.

The signal to look for is not the count. It is whether **the shortest path in
each chart is one a maintainer would want to know about**.

---

## Open questions this exercise should answer

1. What is the median posture score of a well-regarded chart? If it is 40, the
   score's dynamic range is wrong and the formula needs revisiting.
2. Does the fan-out cap (25) ever change which shortest path is reported? It is
   designed not to, and `test_fan_out_cap_does_not_change_the_shortest_path`
   checks this on a fixture — but not at real scale.
3. How often does E2 fire where admission policy exists but is simply not in the
   scanned files? This is the assumption most likely to produce noise, and the
   strongest argument for parsing Kyverno and Gatekeeper policies properly.
4. Is `--max-depth 6` the right default, or does real RBAC produce useful paths
   at depth 7–8?
