# Bastion — LinkedIn posts

Three posts, each timed to a blog drop. LinkedIn rewards a strong first line
(it's the only part shown before "…see more"), 3–6 short lines with `→` bullets,
and a link **in the first comment**, not the body — LinkedIn suppresses reach on
posts with outbound links in the body.

**When:** Tue–Thu, 8:00–10:00 AM in your audience's timezone. **How:** post,
then immediately drop the link as the first comment. Reply to every comment for
the first two hours. Tag no one unless they genuinely contributed.

---

## Post 1 — with the flagship blog (Day 1)

> The permission `create pods` is one of the most dangerous things you can grant
> in Kubernetes — and almost nobody treats it that way.
>
> Here's the trap: `create pods` doesn't mean "run a program." Because you get to
> name the ServiceAccount a pod runs as, it means "become any identity in this
> namespace, and inherit whatever it can do."
>
> Chain a few of those together and a CI token quietly becomes cluster-admin —
> without a single line of config being obviously wrong.
>
> Why do security scanners miss this?
> → They check one Role at a time
> → Escalation lives *between* resources, in how permissions chain
> → It's a graph problem, and a checklist can't see graphs
>
> I wrote up the whole thing — with a worked 4-step example anyone can follow,
> Kubernetes background or not — and built an open-source tool that finds these
> paths offline, from your manifests.
>
> Link in the comments. Curious: what's the most over-permissioned
> ServiceAccount you've run into?
>
> #Kubernetes #DevSecOps #CloudNative #PlatformEngineering

*(First comment: the blog link.)*

---

## Post 2 — with the "real charts" blog (Day 3)

> I built a Kubernetes security tool, passed 480 tests, felt good about it — then
> pointed it at 9 real, downloaded-millions-of-times Helm charts.
>
> It found three serious bugs in my own tool within the hour. The worst: it
> reported a *perfect security score* on a 6,700-line chart it had silently
> skipped. A false negative that fails quietly is the scariest thing a security
> tool can do.
>
> Once fixed, the comparison on those same charts:
> → A popular linter: 408 findings, 0 about privilege escalation
> → My tool: 47 real paths to cluster-admin
>
> The honest nuance (which matters more than the scary number): most of those
> paths are short and *inherent* — powerful components like admission controllers
> genuinely need powerful permissions. The value isn't screaming "broken." It's
> naming the blast radius so a human can decide.
>
> Full write-up, every number reproducible with two commands, in the comments.
>
> #Kubernetes #DevSecOps #OpenSource #CyberSecurity

*(First comment: the blog link.)*

---

## Post 3 — with the CI blog (Day 7)

> Your team will approve a pull request this quarter that creates a new path to
> Kubernetes cluster-admin. Four lines. One RoleBinding. The reviewer will nod
> and approve — correctly, because the danger isn't in any line. It's in how the
> new binding connects to everything else.
>
> Code review is line-oriented. Privilege escalation is graph-oriented. That gap
> is where these PRs slip through.
>
> Most Kubernetes security tools scan running clusters, so they catch this *after*
> you deploy. That's an audit, not a guardrail.
>
> The fix is a 15-minute CI change:
> → Scan the manifests, not the cluster (offline, no creds)
> → Diff the escalation graph: base branch vs the PR
> → Fail the build only if the change adds a NEW path to admin
> → Key findings by identity, not by line, so reformatting doesn't cry wolf
>
> One command: `bastion diff ./base ./pr --fail-on-new-path`
>
> Copy-paste recipes for GitHub, GitLab, and Jenkins in the comments.
>
> #Kubernetes #DevSecOps #CICD #PlatformEngineering

*(First comment: the blog link.)*

---

## A note on frequency

Three LinkedIn posts over two weeks is plenty; LinkedIn's audience tolerates far
less frequency than X. Space them ~4 days apart, always Tue–Thu morning. If one
clearly outperforms, write a follow-up in the same vein two weeks later rather
than reposting.
