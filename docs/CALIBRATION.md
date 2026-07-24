# Calibration

> **Status: not yet performed.** Bastion has been validated against its own
> fixture suite — 480 tests, every rule with a known-answer fixture — but it has
> **not** yet been run against a corpus of real, third-party Helm charts. Until
> that happens, the false-positive rates below are unknown, not low. This page
> records the procedure so the first person to run it does not have to invent
> one, and so the result can be compared over time.

A rule set that has only ever seen its own fixtures is tuned to its own
fixtures. Fixtures prove a rule *can* fire correctly; only real charts show
whether it fires *too often*.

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
