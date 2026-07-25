---
title: "Block New Paths to Cluster-Admin Before They Merge"
subtitle: "A live-cluster scanner tells you what already shipped. Here's how to catch the RBAC escalation in the pull request instead."
canonical_url: "https://YOUR-HASHNODE-BLOG.hashnode.dev/kubernetes-rbac-ci-diff-gate"
cover: "content/assets/linter-vs-graph.svg"
tags: kubernetes, devsecops, cicd, security, platform-engineering
---

> **Who this is for:** anyone who reviews or ships Kubernetes YAML. If you approve
> pull requests that touch RBAC, this is a 15-minute CI change that catches a
> class of mistake code review reliably misses. The concepts are explained from
> scratch; the setup is copy-paste.

Here's a pull request your team will approve this quarter. It adds one
RoleBinding to let a controller "read config for the new feature." It's four
lines. The reviewer glances at it, sees a ClusterRole they recognize, approves.

What the diff doesn't show — what *no* diff shows — is that this binding just
connected two previously-separate islands of permission, and there is now a path
from your CI runner to cluster-admin that didn't exist yesterday. The four lines
were fine. The *graph* changed.

Most Kubernetes security tools can't help you here, for a simple reason: **they
scan running clusters.** By the time they see the problem, you've already merged
and deployed it. That's an audit, not a guardrail. Let's build the guardrail.

> ### TL;DR
> - RBAC danger is about **paths through a graph**, and a code review looks at
>   lines, not paths — so escalation-introducing PRs sail through.
> - Live-cluster scanners find it **after** you deploy. Too late to be a gate.
> - Scan the *manifests* in the PR instead, and **diff** against the base branch:
>   "does this change create a *new* path to admin?"
> - One CI job, offline, no cluster credentials. Exit non-zero, block the merge.
> - The trick that makes teams keep it on: **it only fires on genuinely new
>   paths**, so reformatting and renames don't cry wolf.

---

## Why code review misses this

Code review is line-oriented. A reviewer sees *what changed in the text.* But an
escalation path is an emergent property of *all* your RBAC at once — it lives in
the relationships between resources, not in any single file. You can review every
line of a PR perfectly and still miss that the sum total now routes to admin,
because that routing isn't visible in any single line.

Here's the shape of the problem:

```mermaid
graph LR
    subgraph Before["Base branch: no path"]
        A1[ci-runner] -.->|"can create pods"| B1[builder-sa]
        C1[deployer-sa] -->|"reads all secrets"| S1[(cluster secrets)]
    end
    subgraph After["The PR: adds one binding → a path appears"]
        A2[ci-runner] -->|"can create pods"| B2[builder-sa]
        B2 -->|"NEW binding"| C2[deployer-sa]
        C2 -->|"reads all secrets"| S2[(cluster secrets)]
    end
    style After fill:#fbeaea,stroke:#bf3f3f
    style Before fill:#eaf4ec,stroke:#3f8f57
```

On the left, two disconnected facts. On the right, the PR added the one edge that
joins them — and now `ci-runner` reaches every secret in the cluster. The
reviewer saw only the middle arrow. The *path* is invisible without the whole map.

---

## The fix: diff the graph, not the text

The insight is to compute the escalation graph **twice** — once for the base
branch, once for the PR — and report only what's *new*.

```mermaid
graph TD
    Base[Base branch manifests] --> GBase[Graph + paths]
    PR[Pull request manifests] --> GPR[Graph + paths]
    GBase --> Diff{Compare}
    GPR --> Diff
    Diff -->|"paths only in the PR"| New[NEW paths to admin<br/>→ fail the build]
    Diff -->|"paths only in base"| Fixed[Paths this PR removed<br/>→ nice, report it]
    style New fill:#fbeaea,stroke:#bf3f3f
    style Fixed fill:#eaf4ec,stroke:#3f8f57
```

This is what Bastion's `diff` command does. It's offline — it reads YAML files,
never a cluster — so it runs in CI with no credentials and no network.

```bash
bastion diff ./base-branch ./pull-request --fail-on-new-path
```

Here's the real output when a PR introduces a route to admin:

[SCREENSHOT: The output of `bastion diff tests/fixtures/diff/before
tests/fixtures/diff/after --fail-on-new-path`, showing the introduced paths, the
posture score dropping, and the "Gate failed" line with exit code 1. Use a clean,
dark terminal.]

Notice it reports the score going *down* (87 → 56), lists each newly-introduced
path with its steps, and exits `1` so CI blocks the merge.

---

## The property that decides whether teams keep it on

Every security gate lives or dies by one number: its false-positive rate on
*noise.* If reformatting a YAML file, or renaming it, or adding a comment sets
off the alarm, the team learns within a week to ignore it — and then the gate is
worse than nothing, because it's a green light people have trained themselves to
run.

So the diff is deliberately **identity-based, not text-based.** A finding is keyed
by *which rule fired on which resource*, not by its file and line. Move a Role to
a different file, shift it down by adding a comment above it, re-indent the whole
chart — the diff stays silent, because nothing about the actual permission graph
changed. It only speaks up when a *real* new path appears.

This is tested, not hoped for:

```python
def test_shifting_line_numbers_does_not_manufacture_findings():
    # Add three comment lines at the top of every file, re-scan, diff.
    # Assert: introduced_findings == []  and  introduced_paths == []
```

A gate that cries wolf gets turned off. A gate that only speaks when it matters
gets trusted. That's the whole difference.

---

## Set it up (GitHub Actions, copy-paste)

```yaml
name: rbac-gate
on: pull_request
permissions:
  contents: read

jobs:
  no-new-paths-to-admin:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0            # we need the base branch too

      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - run: pip install bastion-k8s

      - name: Fail if this PR opens a new route to cluster-admin
        run: |
          git worktree add /tmp/base "origin/${GITHUB_BASE_REF}"
          bastion diff /tmp/base . --fail-on-new-path
```

That's the whole thing. No secrets, no cluster, no API tokens in CI. If your
manifests are a Helm chart, render first:

```bash
helm template ./chart > /tmp/pr.yaml
helm template /tmp/base/chart > /tmp/base.yaml
bastion diff /tmp/base.yaml /tmp/pr.yaml --fail-on-new-path
```

### Want it to comment on the PR instead of just failing?

Emit JSON and post a summary. There's a ready-made recipe in the repo's
`docs/CI_RECIPES.md` for GitHub, GitLab, Jenkins, and pre-commit. The short
version:

```bash
bastion diff /tmp/base . --json > diff.json
# then feed diff.json's "introducedPaths" into a PR comment
```

[SCREENSHOT: A GitHub pull-request comment posted by the CI job, showing "This
change introduces 1 new escalation path" with the steps and file:line evidence.
This is the demo that sells it to a team.]

---

## Two ways to run the gate, and when to use each

There are two honest strategies, and picking the wrong one on day one is why
these tools get abandoned.

1. **The diff gate (`--fail-on-new-path`).** Only blocks PRs that make things
   *worse.* This is the one to start with, always. It never floods you with your
   existing debt, so it's adoptable on day one against any codebase.
2. **The absolute gate (`--fail-on P0`).** Blocks any PR while a critical path
   *exists at all*, new or not. Powerful, but if you switch it on against an
   existing repo you'll get a wall of findings on Monday morning and turn it off
   by Friday. Earn your way to this one *after* the diff gate has driven your
   existing paths down.

> **The rule of thumb:** gate the *delta* first, the *absolute* later. A gate you
> can adopt without a cleanup sprint is a gate that actually gets adopted.

---

## Key takeaways

- **Code review is line-oriented; escalation is graph-oriented.** The gap between
  those is exactly where dangerous PRs slip through.
- **Scan the manifests, not the cluster** — then you're a guardrail before merge,
  not an audit after deploy.
- **Diff against the base branch.** "Did this PR add a new path to admin?" is the
  one question that's small enough to gate on and important enough to matter.
- **Key findings by identity, not by line**, or reformatting noise will get your
  gate switched off.
- **Start with the diff gate, graduate to the absolute gate.** Adoptability beats
  completeness on day one.

---

## Try it

```bash
pip install bastion-k8s
bastion diff ./base ./pr --fail-on-new-path
```

Offline, Apache-2.0, no cluster access. Full CI recipes for every platform:
**[github.com/YOUR-HANDLE/bastion](https://github.com/YOUR-HANDLE/bastion)**.

---

## Further reading

- [`docs/CI_RECIPES.md`](https://github.com/YOUR-HANDLE/bastion/blob/main/docs/CI_RECIPES.md) — GitHub, GitLab, Jenkins, pre-commit, PR comments.
- [SLSA](https://slsa.dev/) — the supply-chain framework this kind of pre-merge gate fits into.
- [Kubernetes RBAC good practices](https://kubernetes.io/docs/concepts/security/rbac-good-practices/) — the official least-privilege guidance.
- [OPA / Gatekeeper](https://open-policy-agent.github.io/gatekeeper/) and [Kyverno](https://kyverno.io/) — admission-time enforcement that pairs well *downstream* of a pre-merge gate.

---

<!-- SEO BLOCK — paste into Hashnode, then delete.
SEO Title: Block New Paths to Cluster-Admin Before They Merge (Kubernetes CI)
Meta Description: Live-cluster scanners find RBAC escalation after you deploy. Diff your manifests in CI to catch new paths to cluster-admin in the pull request.
Slug: kubernetes-rbac-ci-diff-gate-cluster-admin
Primary keyword: kubernetes rbac ci cd security
Secondary: block privilege escalation pull request, kubernetes manifest scan ci, rbac diff, fail-on-new-path, pre-merge security gate
Tags (Hashnode): kubernetes, devsecops, cicd, security, platformengineering
Tags (Dev.to): kubernetes, devops, cicd, security
-->
