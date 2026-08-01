"""Admission-policy parsing: only a policy that *provably* blocks a privileged
pod may silence rule E2.

The old detector was presence-based — any Kyverno or Gatekeeper resource in the
input silenced E2, even one in audit mode or one that constrained something
unrelated (required labels, resource limits). That is a false negative: it hides
a real node-breach path behind a policy that would never stop it. These tests
pin the parser to the three facts that matter — mode, target, and scope.
"""

from __future__ import annotations

import io

from ruamel.yaml import YAML

from bastion.parsers import loader
from bastion.parsers.network import detect_admission_enforcement


def _parse(text: str) -> list[loader.LoadedDocument]:
    documents: list[loader.LoadedDocument] = []
    for doc in YAML(typ="rt").load_all(io.StringIO(text)):
        if doc is not None:
            documents.extend(loader._normalise(doc, "inline.yaml"))
    return documents


def detect(text: str):
    return detect_admission_enforcement(_parse(text))


NS = """
apiVersion: v1
kind: Namespace
metadata:
  name: app
"""


# --------------------------------------------------------------------------
# Built-in PodSecurity labels (the baseline that already worked)
# --------------------------------------------------------------------------


def test_no_admission_resources_means_no_enforcement():
    adm = detect(NS)
    assert not adm.any_enforcement
    assert adm.enforces("app") is False
    assert "no admission enforcement" in adm.absence_note(["app"])


def test_podsecurity_enforce_label_enforces_only_that_namespace():
    adm = detect(
        """
apiVersion: v1
kind: Namespace
metadata:
  name: guarded
  labels:
    pod-security.kubernetes.io/enforce: restricted
"""
    )
    assert adm.enforces("guarded") is True
    assert adm.enforces("other") is False


def test_podsecurity_audit_label_does_not_enforce():
    adm = detect(
        """
apiVersion: v1
kind: Namespace
metadata:
  name: watched
  labels:
    pod-security.kubernetes.io/audit: restricted
"""
    )
    assert adm.enforces("watched") is False


# --------------------------------------------------------------------------
# Kyverno: mode and target both matter
# --------------------------------------------------------------------------

_KYVERNO_PRIVILEGED_RULE = """
    - name: no-privileged
      match:
        any:
          - resources:
              kinds: [Pod]
      validate:
        message: "privileged containers are not allowed"
        pattern:
          spec:
            containers:
              - =(securityContext):
                  =(privileged): "false"
"""


def test_kyverno_enforce_mode_targeting_privileged_silences_e2():
    adm = detect(
        f"""
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: disallow-privileged
spec:
  validationFailureAction: Enforce
  rules:{_KYVERNO_PRIVILEGED_RULE}
"""
    )
    assert adm.enforces("anything") is True  # cluster-wide
    assert adm.any_enforcement is True


def test_kyverno_audit_mode_does_not_silence_e2():
    adm = detect(
        f"""
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: audit-privileged
spec:
  validationFailureAction: Audit
  rules:{_KYVERNO_PRIVILEGED_RULE}
"""
    )
    assert adm.enforces("app") is False
    # the resource is still recorded, and describe() is honest about why
    assert adm.policy_kinds == ("ClusterPolicy",)
    assert "audit/warn or unrelated" in adm.describe()


def test_kyverno_unspecified_action_defaults_to_not_enforcing():
    adm = detect(
        f"""
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: no-action
spec:
  rules:{_KYVERNO_PRIVILEGED_RULE}
"""
    )
    assert adm.enforces("app") is False  # Kyverno defaults to Audit


def test_kyverno_enforce_but_unrelated_target_does_not_silence_e2():
    adm = detect(
        """
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: require-team-label
spec:
  validationFailureAction: Enforce
  rules:
    - name: require-labels
      match:
        any:
          - resources:
              kinds: [Pod]
      validate:
        message: "every pod must carry a team label"
        pattern:
          metadata:
            labels:
              team: "?*"
"""
    )
    # Enforce mode, but it constrains labels, not privilege: E2 must still fire.
    assert adm.enforces("app") is False


def test_kyverno_per_rule_failure_action_is_honoured():
    adm = detect(
        """
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: modern-kyverno
spec:
  rules:
    - name: no-privileged
      match:
        any:
          - resources:
              kinds: [Pod]
      validate:
        failureAction: Enforce
        message: "no privileged"
        pattern:
          spec:
            =(hostPID): "false"
"""
    )
    assert adm.enforces("app") is True


def test_kyverno_clusterpolicy_scoped_to_match_namespaces():
    """A ClusterPolicy whose rule matches only certain namespaces enforces only
    there — it must not silence E2 cluster-wide."""
    adm = detect(
        """
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: privileged-in-prod-only
spec:
  validationFailureAction: Enforce
  rules:
    - name: no-privileged
      match:
        any:
          - resources:
              kinds: [Pod]
              namespaces: ["prod", "staging"]
      validate:
        message: "no privileged"
        pattern:
          spec:
            containers:
              - =(securityContext):
                  =(privileged): "false"
"""
    )
    assert adm.enforces("prod") is True
    assert adm.enforces("staging") is True
    assert adm.enforces("dev") is False
    assert adm.enforces(None) is False  # not cluster-wide


def test_kyverno_clusterpolicy_exclude_namespaces_honoured():
    adm = detect(
        """
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: privileged-except-kube-system
spec:
  validationFailureAction: Enforce
  rules:
    - name: no-privileged
      match:
        any:
          - resources:
              kinds: [Pod]
      exclude:
        any:
          - resources:
              namespaces: ["kube-system"]
      validate:
        message: "no privileged"
        pattern:
          spec:
            =(hostPID): "false"
"""
    )
    assert adm.enforces("app") is True          # covered (cluster-wide minus excludes)
    assert adm.enforces("kube-system") is False # explicitly excluded


def test_kyverno_namespace_selector_does_not_widen_to_cluster_wide():
    """A label-based namespaceSelector cannot be resolved offline, so it must not
    be treated as cluster-wide coverage — E2 keeps firing where unproven."""
    adm = detect(
        """
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: privileged-by-label
spec:
  validationFailureAction: Enforce
  rules:
    - name: no-privileged
      match:
        any:
          - resources:
              kinds: [Pod]
              namespaceSelector:
                matchLabels:
                  tier: restricted
      validate:
        message: "no privileged"
        pattern:
          spec:
            =(hostPID): "false"
"""
    )
    assert adm.enforces("anything") is False
    assert adm.enforces(None) is False


def test_namespaced_kyverno_policy_enforces_only_its_namespace():
    adm = detect(
        f"""
apiVersion: kyverno.io/v1
kind: Policy
metadata:
  name: ns-privileged
  namespace: team-a
spec:
  validationFailureAction: Enforce
  rules:{_KYVERNO_PRIVILEGED_RULE}
"""
    )
    assert adm.enforces("team-a") is True
    assert adm.enforces("team-b") is False


def test_kyverno_mutate_only_policy_does_not_enforce():
    adm = detect(
        """
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: add-default-securitycontext
spec:
  validationFailureAction: Enforce
  rules:
    - name: mutate-sc
      match:
        any:
          - resources:
              kinds: [Pod]
      mutate:
        patchStrategicMerge:
          spec:
            securityContext:
              runAsNonRoot: true
"""
    )
    # A mutate rule changes pods, it does not reject them: E2 must still fire.
    assert adm.enforces("app") is False


# --------------------------------------------------------------------------
# Gatekeeper: enforcementAction and constraint kind
# --------------------------------------------------------------------------


def test_gatekeeper_constraint_default_deny_silences_e2():
    adm = detect(
        """
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sPSPPrivilegedContainer
metadata:
  name: psp-privileged-container
spec:
  match:
    kinds:
      - apiGroups: [""]
        kinds: [Pod]
"""
    )
    assert adm.enforces("anything") is True  # default enforcementAction is deny


def test_gatekeeper_dryrun_does_not_silence_e2():
    adm = detect(
        """
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sPSPPrivilegedContainer
metadata:
  name: psp-privileged-container
spec:
  enforcementAction: dryrun
"""
    )
    assert adm.enforces("app") is False


def test_gatekeeper_constraint_scoped_to_namespaces():
    adm = detect(
        """
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sPSPHostFilesystem
metadata:
  name: no-host-fs
spec:
  match:
    namespaces: ["prod"]
"""
    )
    assert adm.enforces("prod") is True
    assert adm.enforces("dev") is False


# --------------------------------------------------------------------------
# Resources present but not provably enforcing
# --------------------------------------------------------------------------


def test_psp_present_is_not_treated_as_enforcing():
    adm = detect(
        """
apiVersion: policy/v1beta1
kind: PodSecurityPolicy
metadata:
  name: restricted
spec:
  privileged: false
  hostPID: false
"""
    )
    # A PSP's real effect depends on the admission plugin + RBAC, invisible here.
    assert adm.enforces("app") is False
    assert adm.policy_kinds == ("PodSecurityPolicy",)


def test_external_webhook_is_not_treated_as_enforcing():
    adm = detect(
        """
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata:
  name: some-gatekeeper-webhook
webhooks:
  - name: validation.gatekeeper.sh
    failurePolicy: Fail
"""
    )
    assert adm.enforces("app") is False


# --------------------------------------------------------------------------
# End-to-end: E2 fires or not, through the whole engine
# --------------------------------------------------------------------------


def _e2_rule_ids(rep):
    return [f.rule_id for f in rep.findings if f.rule_id == "E2"]


def test_e2_end_to_end_still_fires_under_audit_only_kyverno(tmp_path):
    """A privileged-pod escalation guarded only by an *audit* Kyverno policy is
    still a real path, and E2 must report it."""
    (tmp_path / "manifests.yaml").write_text(
        f"""
apiVersion: v1
kind: Namespace
metadata:
  name: unguarded
---
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: audit-only
spec:
  validationFailureAction: Audit
  rules:{_KYVERNO_PRIVILEGED_RULE}
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: runner
  namespace: unguarded
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: pod-creator
  namespace: unguarded
rules:
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["create"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: runner-creates-pods
  namespace: unguarded
subjects:
  - kind: ServiceAccount
    name: runner
    namespace: unguarded
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: pod-creator
""",
        encoding="utf-8",
    )
    from bastion.core import engine
    from bastion.rules.context import AnalysisOptions

    rep = engine.scan(
        engine.ScanOptions(
            target=tmp_path,
            analysis=AnalysisOptions(include_system=False),
            timestamp="2026-01-01T00:00:00Z",
        )
    ).report
    assert _e2_rule_ids(rep), "E2 must still fire when the only policy is audit-mode"


def test_e2_end_to_end_suppressed_by_enforcing_kyverno(tmp_path):
    (tmp_path / "manifests.yaml").write_text(
        f"""
apiVersion: v1
kind: Namespace
metadata:
  name: unguarded
---
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: enforce-privileged
spec:
  validationFailureAction: Enforce
  rules:{_KYVERNO_PRIVILEGED_RULE}
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: runner
  namespace: unguarded
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: pod-creator
  namespace: unguarded
rules:
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["create"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: runner-creates-pods
  namespace: unguarded
subjects:
  - kind: ServiceAccount
    name: runner
    namespace: unguarded
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: pod-creator
""",
        encoding="utf-8",
    )
    from bastion.core import engine
    from bastion.rules.context import AnalysisOptions

    rep = engine.scan(
        engine.ScanOptions(
            target=tmp_path,
            analysis=AnalysisOptions(include_system=False),
            timestamp="2026-01-01T00:00:00Z",
        )
    ).report
    assert not _e2_rule_ids(rep), "an enforcing pod-security policy suppresses E2"
