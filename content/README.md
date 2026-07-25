# Bastion — content kit

Everything here is publishing-ready collateral for showcasing Bastion. It is
**not** part of the shipped tool; it lives in `content/` so it travels with the
project but stays out of the package.

## What's inside

| File | What it is | Where to publish |
|---|---|---|
| [`blog/01-rbac-graph-problem.md`](blog/01-rbac-graph-problem.md) | **Flagship.** Why `create pods` means "become anyone", and why linting can't see it. | Hashnode (primary), cross-post Dev.to + Medium |
| [`blog/02-what-real-charts-revealed.md`](blog/02-what-real-charts-revealed.md) | "I built it and pointed it at 9 real Helm charts — here's what I found." | Hashnode, then Reddit r/kubernetes |
| [`blog/03-diff-gate-ci.md`](blog/03-diff-gate-ci.md) | Stop new paths to cluster-admin before they merge. The CI angle. | Dev.to (primary), cross-post Hashnode |
| [`social/twitter-12-day-calendar.md`](social/twitter-12-day-calendar.md) | A 12-day thread-a-day plan with exact copy, timing, and hashtags. | X/Twitter |
| [`social/linkedin-posts.md`](social/linkedin-posts.md) | Three LinkedIn posts timed to the blog drops. | LinkedIn |
| [`assets/`](assets/) | Blog hero images generated from the real tool. | Embed in the posts |

## The one-paragraph pitch (use everywhere)

> Kubernetes RBAC grants compose in ways nobody reviews for. `create pods` is not
> "start a pod" — it's "become any ServiceAccount in this namespace". So
> escalation is a *graph* problem, and a linter that checks one Role at a time is
> structurally blind to it. Bastion builds the graph, finds the shortest path
> from any identity to cluster-admin, explains every hop, and does it offline
> from your manifests so you can gate a pull request on it.

## The proof points (all real, all reproducible)

- Ran on **9 real public Helm charts** (argo-cd, cert-manager, kube-prometheus-stack, kyverno, ingress-nginx, …).
- **kube-score produced 408 findings on those charts and 0 were about RBAC.** Bastion found **47 escalation paths**.
- Found real routes like `argo-cd/argocd-application-controller → cluster-admin` and `cert-manager/cert-manager-cainjector → cluster-admin`.
- 508 tests, offline, deterministic, Apache-2.0.

## How to use this kit (the 20-minute version)

1. Read the blog you're about to post once, top to bottom, out loud. Fix any sentence you stumble on. **Add one sentence of your own voice** to the intro — a line about why you built it. The playbook is right that this is non-negotiable; a blog with no personal voice reads like documentation.
2. Take the **screenshots** the `[SCREENSHOT: …]` placeholders ask for. Every command you need is in the placeholder. Use a clean terminal, large font.
3. Paste into Hashnode, upload the hero image, fill the SEO fields (each blog has a ready-to-paste SEO block at the bottom), publish.
4. Cross-post per the table above, setting the canonical URL back to Hashnode.
5. Fire the matching LinkedIn post and kick off the Twitter calendar the same day.

**Golden rule from the playbook:** consistency beats volume. One thread a day for twelve days will do more than twelve threads in one day.
