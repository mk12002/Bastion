# Bastion and the OWASP Kubernetes Top Ten

Bastion is a review-time analyzer for the RBAC- and pod-security-shaped risks in
the [OWASP Kubernetes Top Ten](https://owasp.org/www-project-kubernetes-top-ten/).
This page maps every Bastion rule family to the Top Ten item it addresses, and —
just as importantly — states which items Bastion does **not** cover, so it is
clear where other tools are still needed.

The value Bastion adds over a per-resource linter is on the categories that are
*compositional*: K03 (RBAC) and K01 (workload config) are dangerous not one
resource at a time but in how grants and workloads **chain**. That chaining is
what Bastion models as a graph.

## Coverage

| OWASP K8s Top Ten | Bastion rules | Coverage |
|---|---|---|
| **K01 — Insecure Workload Configurations** | P1–P8 (privileged, hostPath, hostPID/IPC, added capabilities, run-as-root, writable root FS, `shareProcessNamespace`, `/var/log` hostPath) | **Strong.** Plus a `REACHES_NODE` edge, so a dangerous pod becomes part of a path, not an isolated lint. |
| **K02 — Supply Chain Vulnerabilities** | — | **Not covered.** Image provenance/signing/SBOM is out of scope. Use Trivy, cosign, Kyverno image rules. |
| **K03 — Overly Permissive RBAC** | E1–E14 (escalation), H1 (wildcards), H2 (cluster-admin binding), H4 (dangling binding) | **Core strength.** Bastion resolves subject → terminal paths, not just "this Role is broad." |
| **K04 — Lack of Centralized Policy Enforcement** | admission detection (E2 reports when no *enforcing* pod-security policy is present) | **Partial / diagnostic.** Bastion is not an enforcer; it reports the *absence* of provable enforcement and defers. |
| **K05 — Inadequate Logging and Monitoring** | — | **Not covered.** Runtime concern; Bastion sees declarations, never behaviour. |
| **K06 — Broken Authentication Mechanisms** | E5 (impersonation), E9 (TokenRequest), E11 (CSR approval), E13 (provider identity-mapping ConfigMap), H5 (anonymous grants) | **Strong** for the RBAC-expressible identity-assumption paths. |
| **K07 — Missing Network Segmentation Controls** | N1 (no NetworkPolicy), N2 (allow-all policy), N3 (no egress restriction) | **Covered** for NetworkPolicy coverage analysis (default-allow reasoning). |
| **K08 — Secrets Management Failures** | E4 (secret read → credential/token takeover), the cluster-wide `<all secrets>` terminal | **Strong** for *who can read* secrets and how they reach them; not for secret *content*/rotation. |
| **K09 — Misconfigured Cluster Components** | — | **Not covered.** kubelet/etcd/apiserver flags are not in workload manifests. Use kube-bench. |
| **K10 — Outdated & Vulnerable Components** | — | **Not covered.** Version scanning is out of scope. |

## How Bastion differs from a checklist scanner on these items

For K01 and K03 especially, most tools report **per-resource** findings ("this
ClusterRole has a wildcard", "this pod is privileged"). Bastion additionally
answers the compositional question:

- **K03:** *Which ServiceAccount, through which binding, reaches cluster-admin —
  and in how many hops?* (E1–E14, resolved as a graph with `Grant.matches`
  enforcing binding scope so a namespaced binding is never treated as
  cluster-wide.)
- **K01 × K03 cross-linkage:** a privileged pod whose ServiceAccount lies on an
  escalation path is promoted one priority level — the pod-security finding and
  the RBAC finding are the *same* graph, so the report ranks the ones that are
  provably part of a chain above identical ones that are not.

## Contributing this upstream

The OWASP Kubernetes project welcomes tooling and methodology contributions. The
directions where Bastion's approach is most relevant:

- **Attack-path reasoning for K03** — treating RBAC escalation as reachability
  rather than a per-Role lint, with an explainable, evidence-cited path.
- **A reproducible RBAC-escalation benchmark** — the calibration corpus and
  head-to-head in [`CALIBRATION.md`](CALIBRATION.md) / [`COMPARISON.md`](COMPARISON.md)
  are a starting point for a shared measurement of escalation-path detection.

See the OWASP Kubernetes Top Ten project for current contribution pathways.
