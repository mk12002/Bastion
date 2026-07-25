# Prior art and positioning

Bastion is not the first tool to look at Kubernetes RBAC. This document says
plainly what already exists, what those tools do better, what Bastion does
differently, and which of their ideas were adopted here. It is maintained
honestly: where a competitor is stronger, that is written down.

---

## The landscape

| Tool | Input | Model | Output | Licence |
|---|---|---|---|---|
| **[KubeHound](https://kubehound.io/)** (Datadog) | Live cluster (API server collector) | Attack graph, 26 edge types, JanusGraph | Gremlin queries, Jupyter notebooks | Apache-2.0 |
| **[rbac-police](https://github.com/PaloAltoNetworks/rbac-police)** (Palo Alto) | Live cluster or collected JSON | 22 Rego policies over effective permissions | JSON / table | Apache-2.0 |
| **[KubiScan](https://github.com/cyberark/KubiScan)** (CyberArk) | Live cluster | Risky-permission catalogue | CLI tables | GPL-3.0 |
| **[rbac-tool](https://github.com/alcideio/rbac-tool)** (Alcide / Rapid7) | Live cluster | Permission visualisation, policy generation | HTML graph, generated YAML | Apache-2.0 |
| **[Trivy](https://trivy.dev/) / [Checkov](https://www.checkov.io/) / [kube-score](https://kube-score.com/)** | Manifests | Per-resource rule checks | SARIF / JSON / text | Apache-2.0 |
| **[Kyverno](https://kyverno.io/) / [Gatekeeper](https://open-policy-agent.github.io/gatekeeper/)** | Live cluster (admission) | Policy enforcement | Admission decisions | Apache-2.0 |
| **Bastion** | **Manifests and exports, offline** | Privilege graph, explainable paths, cross-linkage | JSON / self-contained HTML+SVG / SARIF | Apache-2.0 |

---

## Where Bastion sits

**The gap Bastion fills is the combination of three properties that no existing
tool holds at once:**

1. **Offline and pre-merge.** KubeHound, rbac-police, KubiScan and rbac-tool all
   read a live cluster. That makes them audit tools: they tell you what is
   already deployed. Bastion reads the manifests in the pull request, so it can
   answer *"does this change create a new route to cluster-admin?"* before the
   change exists anywhere.
2. **Explainable paths.** The per-resource linters (Trivy, Checkov, kube-score)
   are pre-merge and offline, but they check resources one at a time. None of
   them can say `ci-runner -> debugger -> controller -> controller-sa ->
   cluster-admin`, because none of them builds a graph.
3. **Cross-linkage.** A privileged pod is a finding in every tool listed. Only
   Bastion raises its priority *because the ServiceAccount it runs as sits on a
   path to cluster-admin*, and lowers it when it does not.

Put the other way round: KubeHound is the right tool for *"what can an attacker
already do in my running cluster?"*. Bastion is the right tool for *"should this
YAML be merged?"*. They are complementary and the README says so.

---

## Measured, on the same input

Bastion was run head-to-head against **kube-score** and **checkov** on nine real
public Helm charts (full method and numbers in [`COMPARISON.md`](COMPARISON.md)):

- **kube-score** produced 408 findings across the corpus and **zero** about RBAC
  or escalation paths — it lints pods one at a time.
- **checkov** has genuine RBAC checks (`CKV2_K8S_1`–`6`), but in this testing its
  Kubernetes parser reported on 0 resources for the rendered charts; even where
  its checks fire, they are per-resource flags, not composed paths, and one fired
  a "reads all secrets" finding on a *namespaced* binding that cannot.
- **Bastion** found 47 escalation paths across the same charts, resolving binding
  scope correctly and explaining every edge.

This is not "Bastion wins" — the tools answer different questions. It is evidence
that the question Bastion answers is one the others do not.

## Where the other tools are better, and we should say so

- **KubeHound sees runtime truth.** It knows which pods actually exist, which
  nodes they are on, and which volumes are actually mounted. Bastion infers all
  of that from declarations and can be wrong about any of it. Its container-escape
  taxonomy (kernel-module load, `nsenter`, `core_pattern` usermode-helper,
  `/var/log` symlink traversal) is substantially deeper than Bastion's, because
  those techniques depend on runtime facts Bastion cannot observe.
- **rbac-police's policies are user-extensible in Rego.** Bastion's rules are
  Python. Adding a rule to Bastion means writing code and a fixture; adding one
  to rbac-police means writing a policy file. That is a real usability advantage
  and it is on Bastion's roadmap.
- **rbac-tool generates least-privilege Roles.** Bastion tells you which rule to
  delete but does not yet synthesise the replacement.
- **Kyverno and Gatekeeper actually stop the deployment.** Bastion is a report;
  admission control is a control. Bastion's honest position is that it belongs
  *upstream* of them, not instead of them.
- **Trivy has enormous rule coverage** across images, IaC, licences and SBOMs.
  Bastion does one thing.

---

## Ideas adopted from prior art

The escalation primitives below were absent from Bastion's first rule set and
were added after reviewing rbac-police's policy library and KubeHound's edge
taxonomy. Each is a documented Kubernetes permission semantic, verifiable
against the API reference — not borrowed detection logic.

| Bastion rule | Prior art | What it captures |
|---|---|---|
| **E10** `nodes/proxy` | rbac-police `nodes_proxy` | The kubelet API reaches every pod on the node |
| **E11** CSR approval | rbac-police `approve_csrs` | Approving a CSR mints a client certificate for any identity |
| **E12** admission webhooks | rbac-police `control_webhooks` | A mutating webhook rewrites every object admitted |
| **E13** provider auth ConfigMap | rbac-police `eks_modify_aws_auth` | Cloud identity mapping lives in a writable ConfigMap |
| **E14** PersistentVolume create | KubeHound `VOLUME_ACCESS` family | A hostPath PV mounts the node filesystem |
| **P2** `shareProcessNamespace` | KubeHound `SHARE_PS_NAMESPACE` | Sharing a process namespace exposes sibling containers |
| **P3** `/var/log` | KubeHound `CE_VAR_LOG_SYMLINK` | The kubelet follows symlinks out of `/var/log` |

---

## Research context

- **KubeFence: Security Hardening of the Kubernetes Attack Surface**
  ([arXiv:2504.11126](https://arxiv.org/abs/2504.11126)) models over-privileged
  users and insider threat as a hardening problem over the API surface. Bastion's
  posture score and path-based prioritisation share its premise: the useful unit
  of analysis is *reachable capability*, not the count of misconfigurations.
- **Breaking the Bulkhead: Cross-Namespace Reference Vulnerabilities in
  Kubernetes Operators** ([arXiv:2507.03387](https://arxiv.org/abs/2507.03387))
  shows that operator RBAC routinely crosses namespace boundaries in ways
  reviewers do not anticipate. Bastion's E1/E8 fan-out across namespaces is the
  static analogue, and its `--namespace` scoping exists so a reviewer can ask the
  tenancy question directly.
- **Scalable Privilege Analysis for Multi-Cloud Big Data Platforms: A Hypergraph
  Approach** ([arXiv:2511.15837](https://arxiv.org/abs/2511.15837)) argues for
  hypergraph representation where a single privilege depends on a *conjunction*
  of grants. Bastion's graph is an ordinary digraph, which is a real modelling
  limitation: an edge requiring two permissions at once (E11's create + approve,
  E14's PV create + pod create) is currently collapsed into one edge with a
  justification that names both preconditions. That is honest but less precise
  than a hyperedge, and it is recorded as a known limitation rather than hidden.

The prior-art claim Bastion makes is narrow and, as far as the author can tell,
accurate: **an offline, deterministic, manifest-only privilege-graph analyser
with per-edge justification and a path-aware risk model.** Every individual
ingredient exists elsewhere. The combination is what is new, and the parts that
are not new are credited above.
