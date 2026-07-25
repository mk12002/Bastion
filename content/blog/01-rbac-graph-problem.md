---
title: "How `create pods` Became the Most Dangerous Permission in Kubernetes"
subtitle: "Your RBAC linter checks one Role at a time. Attackers don't. Here's the graph problem hiding in your cluster."
canonical_url: "https://YOUR-HASHNODE-BLOG.hashnode.dev/create-pods-kubernetes-rbac"
cover: "content/assets/linter-vs-graph.svg"
tags: kubernetes, security, rbac, devsecops, cloud-native
---

> **A note for two readers.** If you run Kubernetes, this explains a class of
> misconfiguration your security tools probably miss. If you *don't* — if you
> manage the people who do, or you just want to understand why cloud breaches
> keep happening — read the first three sections. I promise no prior Kubernetes
> knowledge, and one good building analogy.

In 2018, Shopify paid a researcher **$25,000** for a bug that started with a
single, boring-looking permission. The researcher didn't break any encryption or
find a zero-day. They found a web endpoint that could be tricked into revealing
a Kubernetes token — and that token could **create pods**. From there it was a
short walk to the credentials of the entire cluster.

`create pods` sounds like "can start a program." It isn't. It's closer to **"can
become anyone in this room."** And the reason almost no security tool catches
this class of problem is that it's not a *checklist* problem. It's a *graph*
problem. Let me show you the difference.

> ### TL;DR
> - In Kubernetes, permissions **compose**. `create pods` lets you run a program
>   *as any identity in that namespace* — inheriting whatever that identity can do.
> - Because permissions chain together, "who can become admin?" is a question
>   about **paths through a graph**, not about any single Role.
> - Per-resource linters (kube-score, and most of what people run) check one
>   Role at a time. They are **structurally blind** to the chain.
> - I built an open-source tool, **Bastion**, that builds the graph and finds the
>   paths. On 9 real public Helm charts, a popular linter produced 408 findings
>   and **zero** were about these paths. Bastion found **47**.

---

## Why this matters right now

Roughly **96% of organizations** run Kubernetes in production or are adopting it
(CNCF's annual survey has hovered there for three years). It is the operating
system of the cloud. And its access-control model, RBAC — Role-Based Access
Control — is both powerful and famously easy to get subtly wrong.

Here's the uncomfortable part. Most teams *do* scan their Kubernetes config.
They run a linter in CI, it flags missing resource limits and containers running
as root, everyone fixes those, the build goes green. The linter did its job. And
the ServiceAccount that can quietly walk to cluster-admin sailed straight
through, because **no single line of config was wrong**. The danger was in how
the lines combined.

[SCREENSHOT: A green CI check that says "kube-score: passed" next to a red
Bastion output showing "ServiceAccount can reach cluster-admin in 4 steps".
Take this with: `kube-score score chart.yaml` beside `bastion paths chart.yaml
--from ci-runner --to cluster-admin`.]

---

## The one idea: permissions are a building, not a list

Forget Kubernetes for a second. Imagine an office building.

- A **keycard** opens certain doors. That's a *permission*.
- Most people think of security as "who has which keycard" — a **list**.
- But real break-ins don't work off the list. They work off the **map**. The
  intern's keycard opens the mailroom. The mailroom has an unlocked door to the
  server closet. The server closet has the master key hanging on a hook. No
  single door was "wrong." The *route through them* was the whole problem.

Kubernetes RBAC is exactly this. Each Role is a keycard. The mistake everyone
makes — including most security tools — is auditing the keycards one at a time.
Attackers audit the map.

Here is what the two views actually look like:

![A per-resource linter reports seven disconnected findings; Bastion reports one connected path from a CI ServiceAccount to cluster-admin, with every step labeled.](../assets/linter-vs-graph.svg)

Same cluster. On the left, a linter's honest output: seven separate warnings, none
of them obviously catastrophic. On the right, the same facts assembled into the
sentence that actually matters — *this identity can reach cluster-admin, and
here's how.*

---

## How it actually works (the technical part)

Two concepts do all the heavy lifting. If you understand these, you understand
the whole class of attack.

### Concept 1: a pod runs *as* an identity

When you create a pod in Kubernetes, you can name the **ServiceAccount** it runs
as:

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: totally-innocent
spec:
  serviceAccountName: deployer   # <-- this line is the whole ballgame
  containers:
    - name: app
      image: alpine
```

Kubernetes then mounts that ServiceAccount's **API token** into the pod, at a
well-known path. Any process in the container can read it and call the Kubernetes
API *as `deployer`*. So if you can create a pod, and you can name the account it
runs as, then **you can act as any ServiceAccount in that namespace.**

Read that again, because it's the load-bearing sentence: `create pods` is not
"run a program." It's "become any identity here."

### Concept 2: identities are linked by what they can do

Now chain it. Consider four grants, each of which a reviewer would wave through:

```mermaid
graph LR
    A["ServiceAccount<br/>ci-runner<br/><i>can create pods</i>"] -->|"become"| B["ServiceAccount<br/>debugger<br/><i>can exec into pods</i>"]
    B -->|"exec into"| C["Deployment<br/>controller<br/><i>runs as controller-sa</i>"]
    C -->|"runs as"| D["ServiceAccount<br/>controller-sa<br/><i>can create bindings</i>"]
    D -->|"grant itself"| E["cluster-admin"]
    style A fill:#e8effb,stroke:#2f5fbf
    style E fill:#f6e6f6,stroke:#9b3f9b
```

Walk it with me:

1. **`ci-runner`** can create pods. So it can start a pod that runs as
   **`debugger`**. Now it *is* `debugger`.
2. **`debugger`** can `exec` into running pods — that's a normal on-call debugging
   grant. It execs into the **`controller`** Deployment's pod. Whatever process
   runs there, it now controls.
3. That **`controller`** pod runs as **`controller-sa`**, and its token is right
   there in the container. Now it *is* `controller-sa`.
4. **`controller-sa`** can create RoleBindings — a normal grant for a platform
   controller that provisions access for new tenants. It binds itself to
   `cluster-admin`. Game over.

Every one of those four permissions has a legitimate reason to exist. The build
pipeline *does* need to run test pods. On-call *does* need to exec into pods. The
platform controller *does* provision RBAC. **You cannot find this by reviewing
any one of them.** You can only find it by following the path.

### Why linters can't see it

A per-resource linter's entire design is "load one resource, apply rules to it,
move on." It never holds two resources in mind at the same time, so it can never
notice that resource A's output is resource B's input. The chain lives *between*
the resources, in a place the tool never looks.

This isn't a bug in those tools. It's their architecture. Catching this needs a
fundamentally different shape: a **graph**.

---

## Building the graph

I wrote an open-source tool called **Bastion** that does exactly this, offline,
from your manifest files. The pipeline is four steps:

```mermaid
graph TD
    P[Parse manifests<br/>RBAC + workloads] --> G[Build a directed graph<br/>subjects, roles, workloads, terminals]
    G --> D[Derive escalation edges<br/>from RBAC semantics]
    D --> F[Find shortest paths<br/>to cluster-admin / node / secrets]
    F --> R[Score by path,<br/>explain every edge]
    style F fill:#eaf4ec,stroke:#3f8f57
```

The nodes are the identities, roles, workloads, and the high-value targets
(cluster-admin, the node's filesystem, the cluster's secrets). The **edges** are
the interesting part: each one is a derivation from a documented Kubernetes
permission rule. "This subject can `create pods` in namespace N, therefore it has
an edge to every ServiceAccount in N." Fourteen such rules, each carrying a
plain-English justification.

Then it's just pathfinding. From every low-privilege identity, what's the
shortest route to something that matters? Here's the real terminal output on that
four-step example:

[SCREENSHOT: The output of `bastion paths tests/fixtures/chain --from
app/ci-runner --to cluster-admin`, showing all four edges with their
justifications and file:line evidence. This is the money shot — use a large,
clean terminal.]

Notice what each step includes: *which* permission, *from which* RoleBinding, at
*which file and line*. An escalation path you can't verify line-by-line is
useless; you'd never act on it. So every edge cites its evidence.

---

## The attack surface: three ways this bites in the real world

### Scenario 1: the over-helpful CI token

**Attacker's goal:** turn a leaked CI token into cluster control.
**The technique:** the CI ServiceAccount can create pods (to run tests). The
attacker creates a pod that runs as a more privileged account and reads its
token.
**Why it works:** `create pods` + "name any SA" = become that SA. No exploit
needed; it's the documented behavior.
**Detection:** look for a path from any CI/build identity to a privileged one.
(This is Bastion's rule E1.)

### Scenario 2: the admission controller that can rewrite itself

This one I found in a **real, shipped, popular Helm chart** (more in the next
post). An admission controller's ServiceAccount could create and modify
**admission webhooks** — the components Kubernetes consults on *every* write to
the cluster.

**Why it works:** a mutating webhook can rewrite any object as it's saved,
including RBAC objects, and can read Secrets as they pass through. Control the
webhook, control the cluster.
**Detection:** flag write access to `mutatingwebhookconfigurations`. (Rule E12.)

### Scenario 3: `nodes/proxy`, the quiet one

A monitoring agent had `get` on `nodes/proxy`. Looks like metrics scraping. But
`nodes/proxy` forwards requests to the **kubelet** — the agent on each machine
that can list every pod on that node, read their logs, and run commands inside
them.

**Why it works:** proxying to the kubelet is effectively exec access to every
workload on the node, and therefore to all their tokens.
**Detection:** flag `nodes/proxy`. (Rule E10.)

> **The one insight to take away:** in Kubernetes, a permission's danger is not a
> property of the permission. It's a property of *what it can reach.* The same
> `get secrets` grant is a shrug in one namespace and a catastrophe in another,
> depending on whose tokens live in those secrets. You cannot assess it in
> isolation. You have to follow the graph.

---

## Defenses that actually work

In priority order — do the first one first.

1. **Gate the diff, not the whole cluster.** The highest-value check isn't "is my
   cluster perfect" (it never is). It's "does *this pull request* create a *new*
   path to admin?" That's a small, answerable, un-ignorable question. Bastion's
   `diff` mode does exactly this and exits non-zero in CI:
   ```bash
   bastion diff ./main-branch ./this-pr --fail-on-new-path
   ```
2. **Scope pod-creation and exec to blast-radius-safe namespaces.** If your CI
   identity can only create pods in a namespace whose ServiceAccounts hold
   nothing interesting, the E1 edge goes nowhere.
3. **Never bind workload identities to `cluster-admin` or wildcard roles.** A
   `*/*/*` ClusterRole handed to a controller is the single most common P0 in
   real charts. If an operator genuinely needs broad rights, enumerate them.
4. **Prefer `RoleBinding` over `ClusterRoleBinding`.** A namespaced binding can't
   grant cluster-scoped power, no matter how permissive the role it names — a
   distinction most tools get wrong, and a free way to shrink blast radius.
5. **Turn off `automountServiceAccountToken` where the workload doesn't call the
   API.** No mounted token, no token to steal. It's a one-line change.

---

## Key takeaways

- **Treat `create pods`, `pods/exec`, and `create rolebindings` as
  identity-assumption primitives**, not as ordinary verbs.
- **Audit the map, not the keycards.** Ask "who can reach admin?", not "is this
  Role okay?"
- **Assume your linter is blind to this.** It's an architecture limitation, not
  a config you can turn on.
- **Gate the pull request** on newly-introduced paths — it's the one check teams
  actually keep switched on.
- **Demand evidence.** Any tool that claims an escalation path but can't cite the
  file and line is guessing; don't act on guesses.

---

## Try it

Bastion is open-source (Apache-2.0), offline, and needs no cluster access —
point it at your manifests or your rendered Helm charts.

```bash
pip install bastion-k8s
bastion scan ./manifests
bastion paths ./manifests --from my-ci-account --to cluster-admin
```

Repo, docs, and the full head-to-head against kube-score and checkov:
**[github.com/YOUR-HANDLE/bastion](https://github.com/YOUR-HANDLE/bastion)**.

The next post walks through what happened when I pointed it at nine real,
widely-used Helm charts — including the paths to cluster-admin I did not expect
to find.

---

## Further reading

- [Kubernetes RBAC — official docs on escalation prevention](https://kubernetes.io/docs/reference/access-authn-authz/rbac/#privilege-escalation-prevention-and-bootstrapping) — the `escalate`/`bind` verb semantics, straight from the source.
- [KubeHound (Datadog)](https://kubehound.io/) — the excellent live-cluster attack-graph tool Bastion is the offline, pre-merge complement to.
- [rbac-police (Palo Alto)](https://github.com/PaloAltoNetworks/rbac-police) — 20+ RBAC escalation policies; a great catalog of the primitives.
- [Bad Pods (BishopFox)](https://github.com/BishopFox/badPods) — a hands-on tour of what a too-powerful pod can actually do.
- [CNCF Annual Survey](https://www.cncf.io/reports/) — the adoption numbers behind "Kubernetes is the cloud's operating system."

---

<!-- SEO BLOCK — paste into Hashnode's settings, then delete this comment.
SEO Title: How `create pods` Became Kubernetes' Most Dangerous Permission
Meta Description: create pods doesn't mean "run a program" — it means "become any identity". Why Kubernetes RBAC escalation is a graph problem your linter can't see.
Slug: kubernetes-create-pods-rbac-escalation-graph
Primary keyword: kubernetes rbac privilege escalation
Secondary: create pods permission, rbac attack path, kubernetes serviceaccount token, kube-score alternative, rbac graph analysis
Tags (Hashnode): kubernetes, security, rbac, devsecops, cloudnative
Tags (Dev.to): kubernetes, security, devops, opensource
-->
