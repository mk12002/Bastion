"""Edge cases: odd input, hostile input, and input at scale.

The contract these tests defend is simple: Bastion degrades, it does not crash,
and it never guesses at input it could not read.
"""

from __future__ import annotations

import time

import pytest

from bastion.core import engine
from bastion.parsers import loader
from bastion.rules.context import AnalysisOptions

from .conftest import FIXED_TIMESTAMP, findings_for, fixture, report, rule_ids


def scan_path(path, **kwargs):
    return engine.scan(
        engine.ScanOptions(
            target=path,
            analysis=AnalysisOptions(**kwargs),
            timestamp=FIXED_TIMESTAMP,
        )
    ).report


# --------------------------------------------------------------------------
# Input shapes
# --------------------------------------------------------------------------


def test_multi_document_yaml_yields_every_document():
    rep = report("chain")
    kinds = rep.stats.resources_by_kind
    assert kinds["ServiceAccount"] == 3
    assert kinds["ClusterRole"] == 2
    assert kinds["Namespace"] == 2


def test_kubectl_list_export_is_expanded():
    rep = report("edgecases")
    assert "exported-account" in {
        f.resource_name for f in rep.findings
    } or "exported-account" in {p.source.name for p in rep.paths}
    assert rep.stats.resources_by_kind.get("ServiceAccount", 0) >= 2


def test_json_manifests_are_parsed():
    documents = loader.load_documents(
        [fixture("edgecases/list-export.json")], fixture("edgecases")
    ).documents
    assert {d.kind for d in documents} == {"ServiceAccount", "Role", "RoleBinding"}


def test_unknown_kinds_are_counted_and_skipped():
    rep = report("edgecases")
    assert rep.stats.unknown_kinds.get("Certificate") == 1
    assert rep.stats.unknown_kinds.get("ServiceMonitor") == 1
    assert not [f for f in rep.findings if f.resource_kind in ("Certificate", "ServiceMonitor")]


def test_malformed_document_becomes_a_low_finding_not_a_crash():
    rep = report("edgecases")
    l1 = findings_for(rep, "L1")
    assert len(l1) == 1
    assert l1[0].resource_name.endswith("malformed.yaml")
    assert l1[0].severity.value == "LOW"
    assert any("could not be parsed" in w for w in rep.warnings)


def test_unrendered_helm_template_is_skipped_not_guessed():
    rep = report("edgecases")
    assert any("unrendered Helm template markers" in w for w in rep.warnings)
    assert "L2" in rule_ids(rep), "an unrendered template is its own finding, not a parse error"
    assert not any("chart.fullname" in f.resource_name for f in rep.findings)
    assert findings_for(rep, "L2")[0].resource_name.endswith("helm-template.yaml")


def test_rendered_manifests_containing_braces_are_still_parsed(tmp_path):
    """Regression: found by scanning kube-prometheus-stack.

    A correctly rendered chart routinely contains `{{ }}` inside string values -
    Grafana dashboards use `{{instance}}` for legend formatting, Prometheus alert
    annotations use `{{ $labels.pod }}`. An earlier version searched the raw text
    for `{{` and skipped the whole file, silently discarding 6,700 lines of real
    RBAC and reporting a perfect score. A false negative dressed as a clean scan
    is the worst failure this tool can have.
    """
    (tmp_path / "rendered.yaml").write_text(
        """
apiVersion: v1
kind: ConfigMap
metadata: {name: grafana-dashboard, namespace: monitoring}
data:
  dashboard.json: '{"targets":[{"legendFormat":"{{instance}}","expr":"up"}]}'
---
apiVersion: monitoring.coreos.com/v1
kind: PrometheusRule
metadata: {name: alerts, namespace: monitoring}
spec:
  groups:
    - name: k8s
      rules:
        - alert: PodCrashLooping
          annotations:
            description: 'Pod {{ $labels.namespace }}/{{ $labels.pod }} is restarting'
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: real-account, namespace: monitoring}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: real-role}
rules: [{apiGroups: [""], resources: ["secrets"], verbs: ["get", "list"]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: real-binding}
subjects: [{kind: ServiceAccount, name: real-account, namespace: monitoring}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: real-role}
""",
        encoding="utf-8",
    )
    rep = scan_path(tmp_path)
    assert rep.stats.documents_parsed == 5, "braces in string values must not skip the file"
    assert "E4" in rule_ids(rep), "the cluster-wide secret read must still be found"
    assert not any("could not be parsed" in w for w in rep.warnings)


def test_empty_directory_produces_a_valid_empty_report():
    rep = report("empty")
    assert rep.findings == []
    assert rep.paths == []
    assert rep.posture_score == 100
    assert rep.stats.files_scanned == 0


def test_directory_with_no_kubernetes_content(tmp_path):
    (tmp_path / "notes.yaml").write_text("just: a mapping\nwith: no kind\n", encoding="utf-8")
    (tmp_path / "list.yaml").write_text("- a\n- b\n", encoding="utf-8")
    rep = scan_path(tmp_path)
    assert rep.findings == []
    assert rep.stats.documents_parsed == 0


def test_duplicate_names_across_namespaces_stay_distinct(tmp_path):
    (tmp_path / "dup.yaml").write_text(
        """
apiVersion: v1
kind: ServiceAccount
metadata: {name: worker, namespace: a}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: worker, namespace: b}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: reader}
rules: [{apiGroups: [""], resources: ["secrets"], verbs: ["get"]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: only-a}
subjects: [{kind: ServiceAccount, name: worker, namespace: a}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: reader}
""",
        encoding="utf-8",
    )
    rep = scan_path(tmp_path)
    sources = {(p.source.namespace, p.source.name) for p in rep.paths}
    assert ("a", "worker") in sources
    assert ("b", "worker") not in sources, "namespaces must not be collapsed"


def test_binary_and_unreadable_files_do_not_crash(tmp_path):
    (tmp_path / "image.yaml").write_bytes(b"\x00\x01\x02\xff\xfe binary junk \x00")
    rep = scan_path(tmp_path)
    assert isinstance(rep.findings, list)


def test_yaml_alias_expansion_is_handled(tmp_path):
    (tmp_path / "anchors.yaml").write_text(
        """
_common: &common
  apiGroups: [""]
  resources: ["secrets"]
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: anchored}
rules:
  - <<: *common
    verbs: ["get", "list"]
""",
        encoding="utf-8",
    )
    rep = scan_path(tmp_path)
    assert rep.stats.documents_parsed >= 1


# --------------------------------------------------------------------------
# Cycles and depth
# --------------------------------------------------------------------------


def test_cyclic_binding_graph_terminates():
    start = time.monotonic()
    rep = report("cyclic")
    assert time.monotonic() - start < 10, "a cycle must not turn into a hang"
    assert rep.paths == [], "the ring reaches no terminal"
    assert "E1" in rule_ids(rep), "the escalation itself is still reported"


@pytest.mark.parametrize("max_depth", [1, 2, 3, 4, 6])
def test_max_depth_is_never_exceeded(max_depth):
    rep = report("chain", max_depth=max_depth)
    assert all(p.length <= max_depth for p in rep.paths)


def test_deeper_search_finds_at_least_as_much():
    counts = [len(report("chain", max_depth=d).paths) for d in (1, 2, 4, 6)]
    assert counts == sorted(counts)


# --------------------------------------------------------------------------
# Scale
# --------------------------------------------------------------------------


def test_large_manifest_set_completes_in_reasonable_time(tmp_path):
    """250 namespaces, 750 ServiceAccounts, a cluster-wide pod-create grant.

    This is the fan-out worst case: without the cap, E1 alone would derive
    hundreds of thousands of edges.
    """
    lines = [
        """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: everywhere}
rules:
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["create"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: big-binding}
subjects: [{kind: ServiceAccount, name: sa-0, namespace: ns-0}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: everywhere}
"""
    ]
    for n in range(250):
        lines.append(f"---\napiVersion: v1\nkind: Namespace\nmetadata: {{name: ns-{n}}}")
        for s in range(3):
            lines.append(
                f"---\napiVersion: v1\nkind: ServiceAccount\n"
                f"metadata: {{name: sa-{s}, namespace: ns-{n}}}"
            )
    (tmp_path / "big.yaml").write_text("\n".join(lines), encoding="utf-8")

    start = time.monotonic()
    rep = scan_path(tmp_path)
    elapsed = time.monotonic() - start

    assert elapsed < 60, f"scan took {elapsed:.1f}s"
    assert rep.stats.documents_parsed > 900
    assert rep.stats.edges < 5000, "the fan-out cap must hold the graph down"
    e1 = findings_for(rep, "E1")
    assert e1
    assert any("Fan-out capped" in d for d in e1[0].details)
    # 250 namespaces x (3 declared + 1 implied `default`) accounts, minus self.
    assert "999 ServiceAccount(s)" in e1[0].description, (
        "the capped graph must still report the true reachable count"
    )


def test_fan_out_cap_does_not_change_the_shortest_path():
    """The cap trims alternates, never the answer."""
    capped = report("chain", fan_out_cap=1)
    uncapped = report("chain", fan_out_cap=100)
    capped_best = min((p.length for p in capped.paths), default=None)
    uncapped_best = min((p.length for p in uncapped.paths), default=None)
    assert capped_best == uncapped_best


# --------------------------------------------------------------------------
# gitignore
# --------------------------------------------------------------------------


def test_gitignore_is_respected(tmp_path):
    (tmp_path / ".gitignore").write_text("vendor/\nignored.yaml\n", encoding="utf-8")
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor" / "chart.yaml").write_text("kind: Role\n", encoding="utf-8")
    (tmp_path / "ignored.yaml").write_text("kind: Role\n", encoding="utf-8")
    (tmp_path / "kept.yaml").write_text("kind: Role\n", encoding="utf-8")

    found = {p.name for p in loader.discover_manifests(tmp_path)}
    assert found == {"kept.yaml"}

    everything = {p.name for p in loader.discover_manifests(tmp_path, respect_gitignore=False)}
    assert everything == {"kept.yaml", "ignored.yaml", "chart.yaml"}


def test_vcs_and_dependency_directories_are_always_skipped(tmp_path):
    for directory in (".git", "node_modules", "__pycache__"):
        (tmp_path / directory).mkdir()
        (tmp_path / directory / "role.yaml").write_text("kind: Role\n", encoding="utf-8")
    assert loader.discover_manifests(tmp_path) == []


def test_discovery_order_is_deterministic(tmp_path):
    for name in ("c.yaml", "a.yaml", "b.yml"):
        (tmp_path / name).write_text("kind: Role\n", encoding="utf-8")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "d.yaml").write_text("kind: Role\n", encoding="utf-8")
    first = loader.discover_manifests(tmp_path)
    assert first == loader.discover_manifests(tmp_path)
    assert [p.name for p in first] == ["a.yaml", "b.yml", "c.yaml", "d.yaml"]


# --------------------------------------------------------------------------
# Offline guarantee
# --------------------------------------------------------------------------


#: Modules Bastion must never import. Anything that can open a socket, start a
#: process, or talk to a Kubernetes API belongs here.
BANNED_IMPORTS = frozenset(
    {
        "socket", "ssl", "http", "http.client", "urllib", "urllib.request", "urllib3",
        "requests", "httpx", "aiohttp", "ftplib", "telnetlib", "smtplib", "asyncio",
        "subprocess", "multiprocessing", "ctypes", "pickle", "shelve", "marshal",
        "kubernetes", "kubernetes.client", "kubernetes.config", "openshift",
        "xmlrpc", "webbrowser", "select", "signal",
    }
)

#: Callables that turn data into behaviour.
BANNED_CALLS = frozenset({"eval", "exec", "compile", "__import__", "breakpoint"})

#: Attribute calls that reach outside the process.
BANNED_ATTRIBUTE_CALLS = frozenset({"system", "popen", "spawnl", "spawnv", "execv", "execve"})


def _bastion_modules():
    import pathlib

    import bastion

    # Derive the package directory from the import, so this holds under any
    # layout (src/ or flat) and never silently walks a path that no longer exists.
    package = pathlib.Path(bastion.__file__).resolve().parent
    modules = sorted(package.rglob("*.py"))
    assert modules, "no bastion modules found — the guarantee test would check nothing"
    return modules


def test_bastion_imports_nothing_that_can_reach_a_cluster_or_a_socket():
    """The files-only guarantee, enforced structurally rather than asserted.

    Checked on the parsed syntax tree, so prose in a docstring that *mentions*
    kubeconfig does not trip it and a real import cannot hide behind one.
    """
    import ast

    offenders: list[str] = []
    for module in _bastion_modules():
        tree = ast.parse(module.read_text(encoding="utf-8"), filename=str(module))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    if root in BANNED_IMPORTS or alias.name in BANNED_IMPORTS:
                        offenders.append(f"{module.name}:{node.lineno} import {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                root = node.module.split(".")[0]
                if root in BANNED_IMPORTS or node.module in BANNED_IMPORTS:
                    offenders.append(f"{module.name}:{node.lineno} from {node.module}")
    assert offenders == [], f"forbidden import: {offenders}"


def test_bastion_never_turns_data_into_code_or_processes():
    import ast

    offenders: list[str] = []
    for module in _bastion_modules():
        tree = ast.parse(module.read_text(encoding="utf-8"), filename=str(module))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Name) and func.id in BANNED_CALLS:
                offenders.append(f"{module.name}:{node.lineno} {func.id}()")
            elif isinstance(func, ast.Attribute) and func.attr in BANNED_ATTRIBUTE_CALLS:
                offenders.append(f"{module.name}:{node.lineno} .{func.attr}()")
    assert offenders == [], f"forbidden call: {offenders}"


def test_bastion_opens_no_file_for_writing_outside_the_cli():
    """Only the CLI writes, and only to the directory it was told to."""
    import ast

    offenders: list[str] = []
    for module in _bastion_modules():
        if module.name == "cli.py":
            continue
        tree = ast.parse(module.read_text(encoding="utf-8"), filename=str(module))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in ("write_text", "write_bytes", "mkdir", "unlink", "rmdir")
            ):
                offenders.append(f"{module.name}:{node.lineno} .{node.func.attr}()")
    assert offenders == [], f"unexpected filesystem write: {offenders}"


def test_scanning_never_writes_outside_the_output_directory(tmp_path):
    before = sorted(p.name for p in fixture("escalation").iterdir())
    scan_path(fixture("escalation"))
    assert sorted(p.name for p in fixture("escalation").iterdir()) == before
