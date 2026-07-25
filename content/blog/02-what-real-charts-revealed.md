---
title: "I Scanned 9 Popular Helm Charts for Attack Paths. My Linter Found Zero. My Tool Found 47."
subtitle: "What building a Kubernetes RBAC graph analyzer — and pointing it at real, shipped software — actually taught me."
canonical_url: "https://YOUR-HASHNODE-BLOG.hashnode.dev/scanning-real-helm-charts-attack-paths"
cover: "content/assets/three-facts.svg"
tags: kubernetes, security, rbac, opensource, devsecops
---

> **For everyone:** the first half of this post is a story about testing your own
> work honestly and finding out you were wrong three times. You don't need to
> know Kubernetes to get the point — skip the code blocks. **For engineers:** the
> second half is the reproducible method, the bugs, and the numbers.

I built a tool that finds privilege-escalation paths in Kubernetes config. It
passed 480 of its own tests. Every rule had a fixture proving it worked. I was,
frankly, a little proud of it.

Then I did the thing you're supposed to do and pointed it at software I didn't
write: nine real, widely-used, downloaded-millions-of-times Helm charts —
Argo CD, cert-manager, Prometheus, Kyverno, ingress-nginx, and more. Within an
hour it had found **three serious bugs in my own tool**, and once those were
fixed, **47 genuine escalation paths in the charts.**

Here's the honest write-up: what broke, what it found, and how it stacks up
against the tools people already run.

![9 real Helm charts scanned. 0 RBAC findings from a popular linter. 47 escalation paths found by Bastion.](../assets/three-facts.svg)

> ### TL;DR
> - Testing on real charts found **3 bugs my 480-test suite missed** — including a
>   silent false negative that reported a *perfect score* on a file it had
>   secretly skipped.
> - The scariest bug: my tool saw `{{ }}` inside a Grafana dashboard and threw
>   away **122 real Kubernetes resources**, then said "all clear."
> - Once fixed, it found real paths to cluster-admin in Argo CD, cert-manager,
>   Kyverno, and ingress-nginx.
> - Head-to-head on the same charts: **kube-score → 408 findings, 0 about RBAC.
>   Bastion → 47 escalation paths.**
> - Every number here is reproducible with two commands. I'll give you both.

---

## Why "it passes its tests" is not "it works"

A test suite proves your code does what *you thought to check.* It says nothing
about the cases you didn't imagine. Real-world input is a generator of cases you
didn't imagine.

This is doubly true for a security tool, because a security tool has an asymmetric
failure mode. A false *positive* — crying wolf — is annoying. A false *negative* —
saying "all clear" when there's a live path to admin — is the entire reason the
category exists, and it fails silently. Nobody files a bug for the alert that
never fired.

So I rendered nine charts to plain YAML and scanned them:

```bash
helm template argo-cd argo/argo-cd > argo-cd.yaml
bastion scan argo-cd.yaml
# ...and eight more
```

Then I read the output by hand. All of it.

---

## Bug #1: the silent false negative (the one that scared me)

I scanned `kube-prometheus-stack` — a huge, ubiquitous monitoring bundle — and
got:

```
Posture score: 100 / 100
Findings: 0
```

A perfect score. On a 6,700-line chart bristling with ClusterRoles. That is not
"clean." That is **wrong**, and wrong in the worst possible direction.

The cause was almost funny. Kubernetes manifests use YAML. Helm *templates* also
use YAML, with `{{ }}` placeholders that get filled in at render time. My tool,
reasonably, refused to analyze un-rendered templates — you can't reason about
`serviceAccountName: {{ .Values.name }}` because you don't know the value.

But this chart was *already* rendered. The `{{ }}` it contained were inside
**Grafana dashboard JSON** (`{{instance}}` is a legend format) and **Prometheus
alert rules** (`{{ $labels.pod }}`). My template check searched the raw file text
for `{{`, found it in a dashboard buried in a ConfigMap, and skipped the **entire
file** — throwing away 122 real resources including 5 ClusterRoles and 2
admission webhooks. Then it scored the nothing-it-had-left as perfect.

**The fix:** stop scanning the raw text. A rendered manifest's *identity* — its
kind, name, and namespace — is always plain text; only an un-rendered template
has `{{ }}` *there*. So I check the identity, not the body. Braces inside a
dashboard value are now correctly ignored.

```python
# The signal that a document is an un-rendered template: its name didn't
# parse as a string. `name: {{ include "x" . }}` parses as a nested map;
# a real name never does.
def _is_unrendered(doc) -> bool:
    return doc.templated_identity or "{{" in f"{doc.kind}{doc.name}{doc.namespace}"
```

After the fix, the same chart: **122 documents parsed, 33 findings, 8 paths.**
There's a regression test named
`test_rendered_manifests_containing_braces_are_still_parsed` so it can never come
back.

[SCREENSHOT: Before/after — the same `bastion scan kube-prometheus-stack.yaml`
showing "0 findings, posture 100" on the left and "33 findings, 8 paths, posture
26" on the right.]

---

## Bug #2: the score that was always zero

With the parser fixed, six of the nine charts came back with a posture score of
**exactly 0**. Argo CD: 0. cert-manager: 0. Kyverno: 0.

Technically defensible — these are RBAC-heavy operators with real findings — but
*useless.* If everything scores 0, the number can't tell you that chart A is
worse than chart B, and it can't tell you whether your fix last week helped. A
score that saturates at the floor is a broken instrument.

The cause: I was subtracting penalties from 100 and clamping at zero. Enough
findings and everything floors out. The fix was to make the score **saturate
smoothly** instead of clamping:

```
score = round(100 / (1 + penalty / 100))
```

Now the penalty can grow without bound but the score just asymptotically
approaches zero — a thoroughly compromised cluster lands in the teens, not flat
0, and the ordering between charts is preserved. Real charts now spread across
**18 to 93**, which is a scale you can actually track over time.

---

## Bug #3: the P0 flood

Argo CD's application controller is bound to a `*/*/*` ClusterRole — it can do
literally anything. That's a real, serious finding (it *is* cluster-admin). But
my tool then dutifully reported that this same account could *also* escalate via
pod creation, and secret reading, and exec, and webhooks, and… all fourteen
escalation rules fired on it. **29 "critical" findings on one account**, burying
the single one that mattered: the binding itself.

A subject that already holds cluster-admin has nothing to escalate *to*. The fix
demotes escalation findings on an already-admin subject to the lowest priority,
with a note explaining why, and leaves the binding finding at the top where it
belongs. Argo CD's P0 count dropped from 29 to a meaningful 15.

**The meta-lesson across all three bugs:** they were all *calibration* failures,
not *logic* failures. The rules were correct. The tool was drawing true
conclusions. But "technically true" and "useful to a human under time pressure"
are different targets, and only real data shows you the gap.

---

## What it found in the charts (the fun part)

With the tool honest, here's a sample of real paths in shipped, popular software.
Every one is verifiable at a specific file and line in the rendered chart.

| Chart | A path it found | Why it's real |
|---|---|---|
| **Argo CD** | `argocd-application-controller` → cluster-admin | Bound to a `*/*/*` ClusterRole outright |
| **cert-manager** | `cert-manager-cainjector` → cluster-admin | Can write admission webhooks |
| **ingress-nginx** | `ingress-nginx-admission` → cluster-admin | Same — admission webhook control |
| **Kyverno** | `kyverno-admission-controller` → cluster-admin | Same |
| **promtail** | `promtail` → the node's filesystem | hostPath mount onto `/var/log` + `nodes/proxy` |

**Now the honest part** (this matters more than the scary table): most of these
are **1 or 2 hops, and most are inherent.** An admission controller *needs* to
manage admission webhooks — that's its job. These aren't "bugs in Argo CD." They
are the real, necessary blast radius of powerful components, which is exactly the
thing you want *named and explained* so you can decide whether to isolate it,
not silently accepted because a linter didn't mention it.

That's the whole value proposition in one sentence: **the tool doesn't tell you
the chart is broken. It tells you the truth about what each identity can reach,
and lets you decide.**

---

## The head-to-head

I ran two tools people actually use on the same nine charts.

**kube-score** (excellent, popular pod-hygiene linter): 408 findings total. Missing
resource limits, no readiness probes, low user IDs, too few replicas — all real,
all useful. Findings about RBAC or escalation paths: **zero.** It's not built to
model RBAC, and it doesn't pretend to.

**checkov** (big multi-framework scanner that *does* have RBAC checks): in my
testing its Kubernetes parser reported on **0 resources** for these rendered
charts — it didn't process cert-manager's 13 ClusterRoles at all. And even where
its RBAC checks fire on smaller files, they're per-resource flags, not paths. One
even flagged "can read all secrets" on a *namespaced* binding that structurally
cannot read cluster-wide secrets — the kind of false positive you get when you
pattern-match a binding without resolving its scope.

**Bastion**: 47 escalation paths across the nine charts, scope resolved
correctly, every edge explained.

```
                 total findings   RBAC / escalation paths
kube-score             408                    0
checkov                (parser saw 0 resources on these charts)
Bastion                208                   47
```

I want to be fair here: **these are different tools for different jobs**, and a
mature pipeline runs all of them. kube-score will catch the missing resource limit
Bastion ignores. The point isn't a leaderboard. It's that "which identity can
reach cluster-admin?" is a real question your current tools may not be answering —
and now there's a free, offline one that does.

[SCREENSHOT: A terminal split showing `kube-score score cert-manager.yaml` (a
wall of pod-hygiene warnings) beside `bastion scan cert-manager.yaml --format
json` piped to show the escalation paths. The contrast is the story.]

---

## Reproduce every number in this post

No cluster needed. This is all offline static analysis.

```bash
# 1. Render a chart to plain YAML
helm repo add jetstack https://charts.jetstack.io
helm template cert-manager jetstack/cert-manager > cert-manager.yaml

# 2. Scan it
pip install bastion-k8s
bastion scan cert-manager.yaml

# 3. Ask the direct question
bastion paths cert-manager.yaml --from cert-manager-cainjector --to cluster-admin
```

The full 9-chart calibration table, the head-to-head method, and the three bug
fixes with their regression tests are all in the repo under `docs/CALIBRATION.md`
and `docs/COMPARISON.md`.

---

## Key takeaways

- **Test on data you didn't create.** Your suite checks what you imagined; reality
  ships what you didn't. My 480 tests missed a false negative that returned a
  perfect score.
- **A false negative is worse than a false positive** in security tooling, and it
  fails *silently.* Design your checks to fail loud and closed.
- **"Technically true" ≠ "useful."** All three of my bugs were correct logic
  producing unusable output. Calibration is a feature, not a polish step.
- **Powerful components have real blast radius.** The goal isn't zero paths; it's
  *named, understood* paths you've consciously accepted.
- **Run the tools together.** Linters, IaC scanners, and graph analyzers see
  different things. None is a substitute for another.

---

## Try it / build on it

Bastion is Apache-2.0, offline, ~500 tests, one dependency. Issues and PRs
welcome — there's a `CONTRIBUTING.md` with a walkthrough for adding a new
escalation rule (it's about 30 lines).

```bash
pip install bastion-k8s
```

**[github.com/YOUR-HANDLE/bastion](https://github.com/YOUR-HANDLE/bastion)**

---

## Further reading

- [`docs/CALIBRATION.md`](https://github.com/YOUR-HANDLE/bastion/blob/main/docs/CALIBRATION.md) — the full 9-chart results and the three bug fixes.
- [`docs/COMPARISON.md`](https://github.com/YOUR-HANDLE/bastion/blob/main/docs/COMPARISON.md) — the reproducible head-to-head method.
- [kube-score](https://kube-score.com/) — genuinely good at what it does; run it too.
- [checkov](https://www.checkov.io/) — huge IaC scanner with some RBAC coverage.
- [Shopify $25k Kubernetes bug](https://hackerone.com/reports/341876) — the real-world version of "it started with create pods."

---

<!-- SEO BLOCK — paste into Hashnode, then delete.
SEO Title: I Scanned 9 Helm Charts for Attack Paths — Linter Found 0, I Found 47
Meta Description: Building a Kubernetes RBAC graph analyzer and testing it on real Helm charts found 3 bugs in my own tool and 47 real paths to cluster-admin.
Slug: scanning-real-helm-charts-kubernetes-attack-paths
Primary keyword: helm chart security scan
Secondary: kubernetes rbac attack path, kube-score vs, cert-manager security, argo cd rbac, false negative security tool
Tags (Hashnode): kubernetes, security, rbac, opensource, devsecops
Tags (Dev.to): kubernetes, security, devops, showdev
-->
