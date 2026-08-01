# Head-to-head: Bastion vs kube-score vs checkov

This is a reproducible comparison on identical input: nine real public Helm
charts, rendered with `helm template`, scanned by each tool. It is written to be
falsifiable — every number here can be regenerated with the commands shown.

The point is not that Bastion is "better" than these tools. They answer
different questions, and a mature cluster wants all three. The point is that
**the question Bastion answers — "which identity can reach cluster-admin, and
through what chain?" — is one the others structurally cannot answer**, and this
run demonstrates that concretely.

---

## Method

```bash
# The corpus (rendered offline; no cluster involved)
for chart in ingress-nginx/ingress-nginx jetstack/cert-manager \
             prometheus-community/kube-prometheus-stack argo/argo-cd \
             argo/argo-workflows kyverno/kyverno grafana/grafana ...; do
  helm template "$(basename $chart)" "$chart" > "corpus/$(basename $chart).yaml"
done

kube-score score corpus/<chart>.yaml
checkov     -f    corpus/<chart>.yaml --framework kubernetes
bastion scan      corpus/<chart>.yaml --format json
```

Versions: helm 3.16.3, checkov 3.3.8 (re-run 2026-08), kube-score 1.20.0,
Bastion 0.1.0. checkov must be pointed at input on the **same drive** as its
working directory — a cross-drive `relpath` raises before it scans (this is what
produced the "0 resources" result in the earlier draft of this page; it was a
tooling artefact, not a checkov limitation).

---

## The headline number

Across all nine charts:

| Tool | Total findings | About RBAC | Escalation *paths* |
|---|---|---|---|
| **kube-score** | 408 | **0** (no RBAC checks at all) | **0** |
| **checkov** | 366 failed checks (405 resources) | ~58 RBAC-relevant | **0** (per-resource lints) |
| **Bastion** | 210 | the whole tool | **49 paths** (70 escalation findings) |

The distinction that matters is the last column. kube-score has no RBAC checks at
all. checkov *does* — and they fire — but it reports each as a per-resource lint;
neither tool resolves a **subject → cluster-admin chain**. Bastion found nineteen
paths in argo-cd alone, each a named identity, a terminal, and the binding in
between.

---

## kube-score

**What it is:** a well-regarded, widely-used manifest linter. It ran cleanly on
every chart and produced useful output.

**What it found on cert-manager (representative):** missing CPU/memory limits,
missing readiness probes, `imagePullPolicy` not `Always`, low user IDs, fewer
than two replicas, no matching NetworkPolicy. All legitimate pod-hygiene
findings.

**What it did not find:** cert-manager's ServiceAccount can read every Secret in
the cluster and its cainjector can rewrite admission webhooks — a direct route
to cluster-admin. kube-score is silent on this, on every chart, because it
examines one resource at a time and does not model RBAC subjects, bindings, or
the relationships between them.

| Chart | kube-score findings | of which RBAC/escalation | Bastion escalation paths |
|---|---|---|---|
| argo-cd | 107 | 0 | 19 |
| kube-prometheus-stack | 88 | 0 | 9 |
| kyverno | 70 | 0 | 7 |
| cert-manager | 45 | 0 | 7 |
| argo-workflows | 28 | 0 | 4 |
| ingress-nginx | 27 | 0 | 2 |
| grafana | 24 | 0 | 0 |
| promtail | 10 | 0 | 1 |
| prometheus-node-exporter | 9 | 0 | 0 |

This is not a knock on kube-score. It is a different tool for a different job —
and it shows exactly the gap Bastion fills.

---

## checkov

**What it is:** a large multi-framework IaC scanner. Unlike kube-score, it *does*
have RBAC-aware checks, and on this corpus **they fire**. Across the nine charts
checkov reported 366 failed checks over 405 resources, of which ~58 are
RBAC/identity-relevant. The distinct RBAC checks that fired, by count:

| checkov check | What it flags | Fired | Bastion analogue |
|---|---|---|---|
| `CKV_K8S_155` | ClusterRole controls admission webhooks | ×7 | E12 |
| `CKV_K8S_49` | wildcard verbs/resources in a Role | ×4 | H1 |
| `CKV2_K8S_5` | a subject can "read all secrets" | ×4 | E4 |
| `CKV_K8S_156` | ClusterRole can approve CSRs | ×1 | E11 |
| `CKV_K8S_157` | Role/ClusterRole can bind bindings | ×1 | E6 |
| `CKV_K8S_158` | Role/ClusterRole can escalate roles | ×1 | E7 |

So checkov genuinely covers the individual escalation *primitives* — this is real
overlap, and credit is due. The difference is in what each tool does with them.

**checkov reports the dangerous object; Bastion reports the reachable identity.**
`CKV_K8S_157`/`158` both fired on the *object* `ClusterRole
argo-cd-argocd-application-controller` — "this ClusterRole can bind/escalate." True,
but it does not say *who holds it* or *what it reaches*. Bastion resolves the
subject and the destination: `ServiceAccount argo-cd/argocd-application-controller
→ cluster-admin`, one hop, via the ClusterRoleBinding that grants it, cited at
file and line. One is a property of a YAML object; the other is a path an attacker
can walk.

**The scope example, now with the real evidence.** checkov's `CKV2_K8S_5` ("no
ServiceAccount should be able to read all secrets") fired on the **namespaced**
RoleBinding `argo-cd-argocd-dex-server`. A namespaced RoleBinding cannot grant
cluster-wide secret read, however permissive the role it names. Bastion's E4 on
the *same* subject reports it correctly: *"can get/list/watch secrets **namespace
argo-cd**"* — `cluster_scoped: false`, priority **P1**, and it produces **no path
to the `<all secrets>` terminal**. checkov overstated a namespace-scoped grant as
cluster-wide; Bastion's `Grant.matches` enforces the scope boundary, which is the
difference between a real path and an inflated one. (checkov's check is not
"wrong" so much as scope-blind — it keys on the binding→role edge without
resolving that a namespaced binding confines the grant.)

The structural difference, on every row: **checkov reports "this resource is
dangerous"; Bastion reports "this identity reaches cluster-admin in N steps, here
is each step and its evidence."** checkov's is a lint; Bastion's is a path — and
neither checkov nor kube-score emitted a single cross-resource escalation path on
the corpus, because neither builds the graph that would reveal one.

---

## What this run does *not* claim

- **kube-score and checkov are good tools.** They cover ground Bastion does not
  (image hygiene, probes, a hundred non-RBAC checks, many IaC frameworks). Use
  them together with Bastion, not instead of it.
- **Bastion is not a live-cluster scanner.** KubeHound and rbac-police read a
  real cluster and see runtime truth Bastion can only infer. See
  [`PRIOR_ART.md`](PRIOR_ART.md) — those are the tools Bastion is genuinely
  closest to, and both are strong.
- **Bastion's real-chart paths are short (1–2 hops) and often inherent.** Many
  are admission controllers that legitimately need webhook permissions. Bastion's
  contribution is naming and explaining the route; the operator decides whether
  it is acceptable. See [`CALIBRATION.md`](CALIBRATION.md) for the honest reading.

The one claim this run *does* support, plainly: **if you want to know who can
become cluster-admin in a chart before you deploy it, a pod-hygiene linter will
not tell you, and Bastion will — with the chain and the evidence.**
