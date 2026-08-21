# Contributing to Bastion

Thank you for considering it. This document covers the three things people
actually come here to do: add an escalation rule, add a parser kind, and
understand the fixture policy.

---

## The inert-fixture law

**This is a hard rule, not a guideline, and it is enforced by
[`tests/test_inertness.py`](tests/test_inertness.py) on every commit.**

Fixtures are **genuinely misconfigured declarative manifests**. A ServiceAccount
that really does hold `create pods` plus cluster-wide `get secrets` is exactly
right — that is the point of the tool.

Fixtures **must never** contain:

- exploit tooling, container-breakout payloads, or attack automation — not live,
  not commented out;
- shell scripts, or any executable file;
- `command:`, `args:`, `lifecycle:` — a fixture must not specify what a container
  *runs*. The misconfiguration is the security context, not the payload;
- real credentials, tokens, private keys, or certificates;
- Secret `data:` or `stringData:` of any kind;
- real hostnames or registries. Container images use the reserved `.invalid` TLD
  ([RFC 2606](https://www.rfc-editor.org/rfc/rfc2606)), which can never resolve
  and can never be attributed to a real party.

If the guard fails on your fixture, the fix is never an exception. Express the
misconfiguration declaratively instead. **Bastion reports the path; it never
walks it, and neither do its fixtures.**

---

## Adding an escalation rule

An escalation rule derives one or more graph edges from Kubernetes permission
semantics. Five steps.

### 1. Write the catalog entry

In [`src/bastion/rules/catalog.py`](src/bastion/rules/catalog.py), append to
`ESCALATION_RULES`:

```python
_spec(
    "E15",
    "escalation",
    "Short title, as it appears in the report",
    "What the permission actually grants, in plain language. Explain the "
    "mechanism, not the verb.",
    Severity.HIGH,
    Confidence.HIGH,
    "The concrete change that removes it.",
    "When this fires and is not a problem. Be specific and be honest.",
),
```

The false-positive note is not optional. A rule you cannot describe a false
positive for is a rule you have not thought about hard enough.

### 2. Give it a base priority

In [`src/bastion/core/risk.py`](src/bastion/core/risk.py), add an entry to
`BASE_PRIORITY`. If the rule is P0 when cluster-scoped, add it to
`CLUSTER_SCOPED_P0_RULES` too. A rule with no documented base priority fails
`tests/test_risk.py`.

### 3. Derive the edge

In [`src/bastion/rules/escalation.py`](src/bastion/rules/escalation.py):

```python
E15_COMBOS: tuple[tuple[str, str, str], ...] = (
    ("verb", "resource", "apiGroup"),
)


def e15_your_rule(ctx: AnalysisContext) -> None:
    spec = catalog.rule("E15")
    for grant, matched in _grants_matching(ctx, E15_COMBOS):
        subject_node = grant.subject.to_node()
        ctx.add_edge(
            Edge(
                source=subject_node,
                target=NodeRef.cluster_admin(),
                edge_type=EdgeType.CAN_ESCALATE,
                justification=(
                    f"{grant.subject.label()} can ... , granted by "
                    f"{grant.provenance()}. <Explain the mechanism so a reader "
                    "who does not know Kubernetes RBAC can follow it.>"
                ),
                confidence=Confidence.HIGH,
                evidence=grant.evidence,
                rule_id="E15",
            )
        )
        ctx.add_finding(spec.finding(..., details=(..., *_fix_hint(grant))))
```

Then register it in `ESCALATION_RULE_FUNCTIONS`. Order matters only for
determinism, so append rather than insert.

**Four things the reviewer will check:**

- **Use `_grants_matching`, not `grant.rule.matches`.** It routes through
  `Grant.matches`, which enforces that a namespaced binding cannot reach a
  cluster-scoped resource. Bypassing it invents escalation paths that cannot
  happen. If your resource is cluster-scoped, add it to
  `CLUSTER_SCOPED_RESOURCES` in `parsers/rbac.py`.
- **The justification must stand alone.** It is printed verbatim in every
  report. Name the mechanism, not just the verb. An `Edge` with a blank
  justification raises at construction — that is deliberate.
- **Honour `resourceNames`.** If narrowing genuinely reduces the grant, check
  `grant.rule.is_narrowed` and target only the named objects. If Kubernetes
  ignores narrowing for your verb (as it does for `create`), say so in the
  finding's details, as E1 does.
- **Be honest about confidence.** If the escalation needs a second permission,
  or a cluster property Bastion cannot see, use `MEDIUM` or `LOW` and state the
  precondition in the justification. See E11 and E14 for the pattern.

### 4. Add a fixture and tests

Create `tests/fixtures/rules/e15/e15.yaml` — a minimal, inert manifest set that
fires the rule and nothing else. Then test at two levels:

```python
def test_e15_matcher():
    """Unit test on the permission matching, not just end to end."""
    assert rule(verbs=["verb"], resources=["resource"]).matches("verb", "resource", "group")


def test_e15_derives_the_edge():
    rep = report("rules/e15")
    assert findings_for(rep, "E15")
    edges = [e for e in graph_edges("rules/e15") if e.rule_id == "E15"]
    assert edges and "the mechanism" in edges[0].justification
```

The matcher test is the one that catches real bugs. An end-to-end test on a
broken matcher reports the bug as a feature.

### 5. Confirm the hardened fixture stays silent

```bash
pytest tests/test_escalation.py -k hardened
```

If your rule fires on `tests/fixtures/hardened/`, it is too broad. That fixture
is least-privilege by construction; a scan of it must produce **zero** findings.

---

## Adding a workload kind

One line, by design. In
[`src/bastion/parsers/workloads.py`](src/bastion/parsers/workloads.py):

```python
POD_SPEC_PATHS: dict[str, tuple[str, ...]] = {
    ...
    "YourKind": ("spec", "wherever", "the", "podSpec", "lives"),
}
```

Everything downstream — `RUNS_AS` edges, all eight pod-security rules,
cross-linkage — starts working immediately. Add one workload of that kind to
`tests/fixtures/podsec/podsec.yaml`;
`test_every_declared_controller_kind_is_extracted` will pick it up.

---

## Adding a resource kind

Kinds Bastion does not model are counted and skipped, never guessed at. To model
a new one:

1. Parse it in the relevant `parsers/` module into a normalised dataclass that
   carries an `Evidence`.
2. Add the kind to `KNOWN_KINDS` in `src/bastion/core/engine.py` so it stops being
   reported as unknown.
3. Wire it into `AnalysisContext` if rules need to query it.

---

## Development

```bash
pip install -e ".[dev]"

pytest                                    # the suite
pytest --cov=bastion --cov-report=term-missing
ruff check . --fix
mypy src/bastion
python tools/generate_docs_assets.py      # after changing report rendering
```

Everything must pass before a PR merges. CI runs the same commands on 3.11 and
3.12, plus a dogfood step where Bastion scans its own fixtures and asserts the
expected exit codes.

### Non-negotiables

These are architectural properties, and a change that breaks one needs a very
good argument rather than a fix to the test:

- **Files only.** No kubeconfig, no API-server call, no network at scan time.
  `tests/test_edgecases.py` enforces this by walking the AST for banned imports
  and calls, so it cannot be worked around by aliasing an import.
- **Deterministic.** Same input, byte-identical output, path ordering included.
  Sort before you expand; never iterate a `set` or `dict` into report output.
- **Every edge justified.** No exceptions; the model raises without one.
- **Every finding traceable** to a real file and a real line.
- **Honest confidence.** If an escalation depends on something Bastion cannot
  see, that belongs in the justification and in the confidence level.
- **The hardened fixture stays silent.**

### Docs assets

`docs/images/` and `docs/samples/` are generated by
`tools/generate_docs_assets.py` from the real fixtures through the real
emitters — nothing in the README is a mockup. If you change report rendering,
regenerate and commit them in the same PR;
`tests/test_docs_assets.py` fails if they drift.

---

## Reporting a finding in someone else's project

If Bastion finds a genuinely exploitable escalation path in a real project's
shipped manifests:

- **Disclose privately to those maintainers first.** Use their security policy.
- **Never publish a working exploit.**
- **Never name a project on an unverified finding.** Static analysis of a chart
  is not proof that a deployed cluster is exploitable — see the Limitations
  section of the README.

This is a hard rule for this project.
