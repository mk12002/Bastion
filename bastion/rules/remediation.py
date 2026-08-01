"""Least-privilege remediation synthesis.

Every escalation finding already names the exact rule and binding to delete
(``_fix_hint``). This module goes one step further and *synthesises* the narrower
replacement — the specific edit that removes the escalation while keeping the
grant usable — derived from the offending ``PolicyRule`` itself.

It is deliberately a **suggestion, clearly labelled**, never an auto-applied
change: manifests only partially reveal what a workload actually uses, so Bastion
cannot know the exact verb/resource set to keep. It narrows what it *can* prove
is over-broad (a wildcard, a missing ``resourceNames``, an escalation verb) and
says so. The general "emit the complete minimal Role" case — which needs the
workload's real usage — remains future work (see docs/ROADMAP.md).

No cluster access, no code execution: pure functions over a parsed rule. Lives in
the ``rules`` layer (not ``core``) because it depends on the parsed ``PolicyRule``
— ``core`` imports from nothing internal (see the dependency rule, Chapter 15).
"""

from __future__ import annotations

from bastion.parsers.rbac import PolicyRule

#: Resources whose read is naturally confined with ``resourceNames`` — a workload
#: almost always needs a handful of named objects, not the whole type.
NARROWABLE_RESOURCES = frozenset({"secrets", "configmaps", "serviceaccounts"})

#: Verbs that switch off Kubernetes' privilege-escalation prevention.
ESCALATION_VERBS = frozenset({"escalate", "bind"})

#: RBAC resources whose write is self-promotion — the resource itself is the
#: hazard, so the remedy is removal/scoping, not structural narrowing.
RBAC_WRITE_RESOURCES = frozenset({"rolebindings", "clusterrolebindings", "roles", "clusterroles"})
WRITE_VERBS = frozenset({"create", "update", "patch", "delete"})


def _has_narrowable_read(rule: PolicyRule) -> bool:
    return (
        any(r in NARROWABLE_RESOURCES for r in rule.resources)
        and not rule.resource_names
        and not rule.has_wildcard_resource
    )


def suggest_narrowing(rule: PolicyRule) -> list[str]:
    """Concrete least-privilege edits provable from the rule alone, most-impactful
    first. Empty when nothing about the rule is demonstrably over-broad."""
    tips: list[str] = []
    if rule.has_wildcard_verb:
        tips.append(
            "replace the wildcard verb '*' with the specific verbs the workload uses "
            "(commonly get, list, watch) — a wildcard verb is what makes most grants an escalation"
        )
    if rule.has_wildcard_resource:
        tips.append(
            "replace the wildcard resource '*' with the specific resource types needed"
        )
    escalation_verbs = sorted(ESCALATION_VERBS.intersection(rule.verbs))
    if escalation_verbs:
        tips.append(
            f"remove the {', '.join(escalation_verbs)} verb on RBAC resources — it disables "
            "Kubernetes' privilege-escalation prevention and lets the subject grant itself anything"
        )
    rbac_writes = sorted(set(rule.resources) & RBAC_WRITE_RESOURCES)
    if rbac_writes and (rule.has_wildcard_verb or WRITE_VERBS.intersection(rule.verbs)):
        tips.append(
            f"remove write access to {', '.join(rbac_writes)} from this identity — creating or "
            "editing RBAC is a direct self-promotion; manage RBAC through a reviewed pipeline, and "
            "if an operator genuinely must, scope it to a namespace and audit the roles it references"
        )
    if _has_narrowable_read(rule):
        narrowable = [r for r in rule.resources if r in NARROWABLE_RESOURCES]
        tips.append(
            f"add resourceNames to confine {', '.join(narrowable)} to the specific object(s) the "
            "workload needs (Kubernetes honours resourceNames on get/list/watch/update/patch/delete)"
        )
    return tips


def render_suggested_rule(rule: PolicyRule) -> str | None:
    """A YAML ``rules:`` entry showing the narrowed shape, when narrowing is well
    defined — a wildcard to make concrete, or a read to confine with
    ``resourceNames``. Returns ``None`` when the hazard is the resource itself (an
    RBAC write), where the remedy is removal, not a narrower rule. Placeholders
    (``<...>``) mark what the operator must fill from the workload's real needs."""
    if not (rule.has_wildcard_verb or rule.has_wildcard_resource or _has_narrowable_read(rule)):
        return None
    groups = list(rule.api_groups) or [""]
    verbs = ["get", "list", "watch"] if rule.has_wildcard_verb else list(rule.verbs)
    verbs = [v for v in verbs if v not in ESCALATION_VERBS] or ["<verbs>"]
    resources = ["<resources>"] if rule.has_wildcard_resource else list(rule.resources)

    def _fmt(seq: list[str]) -> str:
        return "[" + ", ".join(g if g else '""' for g in seq) + "]"

    lines = [
        "  - apiGroups: " + _fmt(groups),
        "    resources: " + _fmt(resources),
        "    verbs: " + _fmt(verbs),
    ]
    if any(r in NARROWABLE_RESOURCES for r in resources) and not rule.resource_names:
        lines.append("    resourceNames: [<the specific object name(s)>]")
    return "\n".join(lines)
