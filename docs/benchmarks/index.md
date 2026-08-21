# Benchmarks

The claim "Bastion finds escalation paths a linter can't" is only worth anything
with evidence. This is the evidence — reproducible, on real public software, with
the method written down so anyone can re-run it.

## Calibration: nine real Helm charts

Bastion was run over **374 rendered manifests** from nine widely-used public Helm
charts (argo-cd, kube-prometheus-stack, kyverno, cert-manager, argo-workflows,
ingress-nginx, promtail, prometheus-node-exporter, grafana), re-run 2026-08 on
the mode-parsing admission engine.

| Metric | Value |
|---|---|
| Manifests scanned | 374 |
| Total findings | 210 |
| P0 findings | 57 |
| Escalation paths | 49 |
| Posture range | 18–93 (median 35) |
| Slowest scan | < 6 s (kyverno, ~88k lines) |

Real escalation paths in shipped software — each verifiable at file:line:

- `argo-cd/argocd-application-controller` → cluster-admin (1 hop)
- `cert-manager/cert-manager-cainjector` → cluster-admin (admission-webhook write)
- `promtail/promtail` → the node (hostPath onto `/var/log` + `nodes/proxy`)

Full per-chart table, chart versions, and honest reading:
**[CALIBRATION.md](../CALIBRATION.md)**.

## Head-to-head: vs kube-score and checkov

Same corpus, three tools:

| Tool | Total findings | About RBAC | Escalation **paths** |
|---|---|---|---|
| kube-score | 408 | 0 (no RBAC checks) | **0** |
| checkov | 366 failed checks (405 resources) | ~58 RBAC-relevant | **0** (per-resource lints) |
| **Bastion** | 210 | the whole tool | **49 paths** (70 escalation findings) |

The distinction is the last column: kube-score has no RBAC checks; checkov *does*
and they fire — but neither resolves a **subject → cluster-admin chain**. A
verified scope example: checkov flags a *namespaced* RoleBinding as "read all
secrets"; Bastion's E4 correctly scopes it to one namespace and produces no path
to the cluster-secrets terminal.

Full method and numbers: **[COMPARISON.md](../COMPARISON.md)**.

## Reproduce it yourself

```bash
# 1. Render a corpus (helm required; Bastion refuses unrendered templates)
mkdir -p corpus
for chart in argo/argo-cd prometheus-community/kube-prometheus-stack \
             jetstack/cert-manager kyverno/kyverno grafana/grafana; do
  helm template "$(basename "$chart")" "$chart" > "corpus/$(basename "$chart").yaml"
done

# 2. Run the calibration harness
python tools/calibrate.py corpus/ --out results/
```

The harness reports what it finds; it does **not** decide what is a false
positive — that judgement needs a human who knows the component, and the method
for making it is written up in CALIBRATION.md.
