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

Versions: kube-score 1.20.0, checkov (latest via pip, 2026-07), Bastion 0.1.0.

---

## The headline number

Across all nine charts:

| Tool | Total findings | Findings about RBAC / escalation paths |
|---|---|---|
| **kube-score** | 408 | **0** |
| **checkov** (file mode) | — | **failed to parse the rendered charts** (0 resources scanned) |
| **Bastion** | 208 | **68 escalation findings across 47 distinct paths** |

kube-score generated four hundred findings and not one of them told you that
argo-cd's application controller can reach cluster-admin. Bastion found nineteen
paths in argo-cd alone.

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
| kube-prometheus-stack | 88 | 0 | 8 |
| kyverno | 70 | 0 | 7 |
| cert-manager | 45 | 0 | 6 |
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
have RBAC-aware checks — the `CKV2_K8S_1` through `CKV2_K8S_6` graph checks cover
privilege escalation via RoleBindings, `nodes/proxy` / `pods/exec`, reading all
secrets, impersonation, webhook control and CSR approval. On Bastion's small
hand-written `hygiene` fixture, several of them fire correctly.

**What happened on the real charts:** in this testing, checkov's Kubernetes
parser reported on **0 resources** for the rendered charts, in both `-f` file
mode and `-d` directory mode — it did not process cert-manager's 13 ClusterRoles
at all. Whether this is a version quirk, a CRD-heavy-input issue, or a rendering
detail, the observed result is that checkov produced no RBAC findings on the
corpus. (If you can get it to parse these charts, the coverage comparison below
still holds — the checks are per-resource.)

**Where checkov and Bastion genuinely overlap** — and where they differ — on the
checks that do the same *kind* of thing:

| checkov check | Bastion rule | Difference |
|---|---|---|
| CKV2_K8S_2 `nodes/proxy`, `pods/exec` | E3, E10 | Bastion emits a graph edge and a path, not a per-binding flag |
| CKV2_K8S_5 read all secrets | E4 | Bastion resolves binding *scope*; checkov flagged a namespaced RoleBinding as "read all secrets" — Bastion correctly rules that out as namespace-scoped |
| CKV2_K8S_3 impersonate | E5 | Bastion distinguishes wildcard from `resourceNames`-narrowed |
| CKV_K8S_155 webhook control | E12 | Same signal; Bastion adds the path to cluster-admin |
| CKV_K8S_156 CSR approval | E11 | Bastion models create+approve as a conjunction and lowers confidence when only one half is present |
| CKV_K8S_49 wildcard roles | H1 | Comparable |

The structural difference, on every row: **checkov reports "this resource is
dangerous"; Bastion reports "this identity reaches cluster-admin in N steps,
here is each step and its evidence."** checkov's is a lint; Bastion's is a path.

The scope example is worth dwelling on. checkov's CKV2_K8S_5 fired "No
ServiceAccount should be able to read all secrets" on a *namespaced* RoleBinding
that named a wildcard ClusterRole. A namespaced binding cannot grant cluster-wide
secret read, however permissive the role it names — Bastion enforces this in
`Grant.matches` and does not raise the finding. Getting binding scope right is
the difference between a real path and a fabricated one.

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
