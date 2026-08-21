# Bastion

**A Kubernetes RBAC and pod-security attack-path analyzer. It reads your
manifests and tells you who can become cluster-admin, and how.**

Bastion is **offline**. It reads files — a manifest directory, `helm template`
output, or a `kubectl get -o yaml` export. It never uses a kubeconfig, never
calls an API server, and makes no network request at scan time. That is both a
safety property and the reason its output is deterministic enough to gate a
merge on.

<p align="center">
  <img src="images/linter-vs-graph.svg" alt="A per-resource linter reports disconnected warnings; Bastion reports one connected path to cluster-admin." width="100%">
</p>

## The problem, in three sentences

Kubernetes RBAC grants compose in ways nobody reviews for. `create pods` in a
namespace is not "can start a pod" — it is **"can become any ServiceAccount in
this namespace"**, because a pod specification names the account it runs as.
Escalation is therefore a *graph* problem, not a checklist problem, and a linter
that examines one Role at a time can never see it.

## Install

```bash
pip install bastion-k8s
```

Requires Python 3.11+. One runtime dependency: `ruamel.yaml`, for line numbers.

## Quickstart

```bash
# Scan a manifest tree; writes a self-contained HTML report
bastion scan ./manifests

# The question people actually ask
bastion paths ./manifests --from ci-runner --to cluster-admin

# Gate a merge
bastion scan ./manifests --format sarif --fail-on P0

# Does this pull request create a NEW route to cluster-admin?
bastion diff ./base-branch ./pull-request --fail-on-new-path
```

Helm charts must be rendered first — Bastion refuses to guess at unresolved
templates:

```bash
helm template ./chart > /tmp/rendered.yaml && bastion scan /tmp/rendered.yaml
```

## Where to next

- **[Vision & non-goals](VISION.md)** — what Bastion is, and explicitly what it is not.
- **[Prior art](PRIOR_ART.md)** — an honest comparison with KubeHound, rbac-police, and the linters.
- **[Threat model](THREAT_MODEL.md)** — Bastion's own security, and how each guarantee is enforced.
- **[CI recipes](CI_RECIPES.md)** — gate recipes for GitHub, GitLab, Jenkins, and pre-commit.
- **[Calibration](CALIBRATION.md)** — results against nine real public Helm charts.
- **[Comparison](COMPARISON.md)** — the measured head-to-head vs kube-score and checkov.
- **[Roadmap](ROADMAP.md)** — an honest ledger of gaps, approximations, and deliberate boundaries.

Runnable examples live in the [`examples/`](https://github.com/mk12002/Bastion/tree/main/examples)
directory of the repository.

## The project ecosystem

Bastion is one focused tool, and the repository is its technical source of truth.
Everything else — the evidence, the paper, the write-ups — hangs off it.

```mermaid
flowchart TD
    T["Bastion<br/>CLI · Python API · SARIF"] --> R["GitHub repository<br/>the source of truth"]
    R --> D["Docs site<br/>architecture · threat model · OWASP"]
    R --> B["Benchmarks<br/>9-chart calibration · head-to-head"]
    R --> Q["Tests<br/>595 passing · property-based"]
    R --> REL["Releases"]
    REL --> PY["PyPI<br/>bastion-k8s"]
    REL --> Z["Zenodo<br/>DOI per release"]
    R --> P["Research paper<br/>paper/"] --> AX["arXiv<br/>cs.CR / cs.SE"]
    R --> C["Write-ups"] --> BL["Hashnode · Dev.to · Medium InfoSec"]
    BL --> SOC["LinkedIn · X · Reddit · HN"]
```
