"""P1-P8, the REACHES_NODE edge, and the cross-linkage claim.

The cross-linkage test is the one that matters: the *identical* privileged pod
manifest must score higher when its ServiceAccount is on an escalation path than
when it is not. That is the difference between linting and graph reasoning.
"""

from __future__ import annotations

import pytest

from bastion.core.models import EdgeType, Priority, Severity
from bastion.parsers import loader
from bastion.parsers.workloads import POD_SPEC_PATHS, parse_workloads

from .conftest import findings_for, fixture, graph_edges, report, rule_ids


@pytest.fixture(scope="module")
def podsec_report():
    return report("podsec")


# --------------------------------------------------------------------------
# P1-P8
# --------------------------------------------------------------------------


@pytest.mark.parametrize("rule_id", [f"P{i}" for i in range(1, 9)])
def test_every_podsec_rule_fires(podsec_report, rule_id):
    assert rule_id in rule_ids(podsec_report), f"{rule_id} did not fire on the podsec fixture"


def test_p1_privileged_is_critical(podsec_report):
    p1 = findings_for(podsec_report, "P1")
    assert p1
    assert all(f.severity is Severity.CRITICAL for f in p1)
    assert any(f.resource_name == "p1-privileged" for f in p1)


def test_p2_reports_every_host_namespace(podsec_report):
    p2 = [f for f in findings_for(podsec_report, "P2") if f.resource_name == "p2-host-namespaces"]
    assert p2
    assert p2[0].severity is Severity.HIGH
    assert set(p2[0].details) == {"hostNetwork", "hostPID", "hostIPC"}


def test_p2_detects_shared_process_namespace(podsec_report):
    """Sharing a process namespace between containers exposes each container's
    /proc - and therefore its environment and command line - to its siblings."""
    p2 = [f for f in findings_for(podsec_report, "P2") if f.resource_name.endswith("namespace")]
    assert p2, "shareProcessNamespace must be reported"
    assert "shareProcessNamespace" in p2[0].details
    assert "one process namespace across every container" in p2[0].description


def test_p3_runtime_socket_is_critical(podsec_report):
    p3 = [f for f in findings_for(podsec_report, "P3") if f.resource_name == "p3-hostpath"]
    assert p3
    assert p3[0].severity is Severity.CRITICAL, "a container runtime socket is the node"
    assert "/var/run/docker.sock" in " ".join(p3[0].details)


def test_p3_treats_var_log_as_a_node_reach():
    """The kubelet serves /var/log and follows symlinks out of it."""
    rep = report("podsec")
    var_log = [f for f in findings_for(rep, "P3") if f.resource_name == "p3-var-log"]
    assert var_log
    assert var_log[0].severity is Severity.CRITICAL
    assert "/var/log" in " ".join(var_log[0].details)


def test_p4_reports_both_problems_at_high(podsec_report):
    p4 = [f for f in findings_for(podsec_report, "P4") if f.resource_name == "p4-escalation"]
    assert p4
    assert p4[0].severity is Severity.HIGH
    assert "allowPrivilegeEscalation is explicitly true" in " ".join(p4[0].details)


def test_p4_is_suppressed_on_a_privileged_container(podsec_report):
    """P1 already says something much worse; repeating it is noise."""
    assert not [
        f for f in findings_for(podsec_report, "P4") if f.resource_name == "p1-privileged"
    ]


def test_p5_names_the_dangerous_capabilities(podsec_report):
    p5 = [f for f in findings_for(podsec_report, "P5") if f.resource_name == "p5-capabilities"]
    assert p5
    assert p5[0].severity is Severity.HIGH
    assert "SYS_ADMIN" in p5[0].description


def test_p6_and_p8_are_low(podsec_report):
    for rule_id in ("P6", "P8"):
        findings = findings_for(podsec_report, rule_id)
        assert findings
        assert all(f.severity is Severity.LOW for f in findings)
        assert all(f.priority is Priority.P3 for f in findings)


def test_p7_severity_depends_on_whether_the_account_has_permissions(podsec_report):
    p7 = findings_for(podsec_report, "P7")
    assert p7
    assert all(f.severity is Severity.MEDIUM for f in p7), (
        "legacy-agent holds a Role, so its mounted token is a usable credential"
    )


def test_hardened_workload_produces_no_podsec_findings(hardened_report):
    assert not [f for f in hardened_report.findings if f.rule_id.startswith("P")]


# --------------------------------------------------------------------------
# podSpec extraction across controller kinds
# --------------------------------------------------------------------------


def test_every_declared_controller_kind_is_extracted():
    root = fixture("podsec")
    documents = loader.load_documents(loader.discover_manifests(root), root).documents
    workloads = parse_workloads(documents)
    kinds = {w.kind for w in workloads}
    assert {"Pod", "DaemonSet", "Deployment", "StatefulSet", "Job", "CronJob"} <= kinds
    for workload in workloads:
        assert workload.containers, f"{workload.kind}/{workload.name} lost its containers"


def test_pod_spec_paths_cover_every_workload_kind():
    for kind, path in POD_SPEC_PATHS.items():
        assert path, f"{kind} has no podSpec path"
        assert path[-1] == "spec"


def test_owned_pods_are_deduplicated_against_their_controller():
    import io

    from ruamel.yaml import YAML

    text = """
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: ns}
spec:
  template:
    spec:
      containers: [{name: c, image: registry.example.invalid/c:1}]
---
apiVersion: v1
kind: Pod
metadata:
  name: web-abc123
  namespace: ns
  ownerReferences: [{kind: Deployment, name: web}]
spec:
  containers: [{name: c, image: registry.example.invalid/c:1}]
"""
    documents = []
    for doc in YAML(typ="rt").load_all(io.StringIO(text)):
        documents.extend(loader._normalise(doc, "inline.yaml"))
    workloads = parse_workloads(documents)
    assert [w.kind for w in workloads] == ["Deployment"], "a Deployment and its Pod are one thing"


def test_unowned_pod_is_kept():
    import io

    from ruamel.yaml import YAML

    text = """
apiVersion: v1
kind: Pod
metadata:
  name: orphan
  namespace: ns
  ownerReferences: [{kind: Deployment, name: not-in-this-scan}]
spec:
  containers: [{name: c, image: registry.example.invalid/c:1}]
"""
    documents = []
    for doc in YAML(typ="rt").load_all(io.StringIO(text)):
        documents.extend(loader._normalise(doc, "inline.yaml"))
    assert [w.kind for w in parse_workloads(documents)] == ["Pod"]


# --------------------------------------------------------------------------
# REACHES_NODE
# --------------------------------------------------------------------------


def test_privileged_and_hostpath_workloads_reach_the_node():
    edges = [e for e in graph_edges("podsec") if e.edge_type is EdgeType.REACHES_NODE]
    sources = {e.source.name for e in edges}
    assert {"p1-privileged", "p3-hostpath", "p2-host-namespaces"} <= sources
    for edge in edges:
        assert "reach the node it runs on because" in edge.justification


def test_hardened_workload_does_not_reach_the_node():
    edges = [e for e in graph_edges("hardened") if e.edge_type is EdgeType.REACHES_NODE]
    assert edges == []


# --------------------------------------------------------------------------
# Cross-linkage - the value multiplier
# --------------------------------------------------------------------------


def test_identical_privileged_pod_scores_higher_when_its_account_is_on_a_path():
    """The two fixtures contain a byte-identical workload manifest. Only the
    RBAC beside it differs."""
    on_path = report("crosslink/on-path")
    off_path = report("crosslink/off-path")

    on = next(f for f in findings_for(on_path, "P1"))
    off = next(f for f in findings_for(off_path, "P1"))

    assert on.severity is off.severity, "the intrinsic severity is the same"
    assert on.priority is Priority.P1
    assert off.priority is Priority.P2
    assert on.priority.rank < off.priority.rank


def test_cross_linked_finding_records_why_it_was_promoted():
    on_path = report("crosslink/on-path")
    finding = next(f for f in findings_for(on_path, "P1"))
    context = finding.path_context
    assert context.on_path is True
    assert context.cross_linked is True
    assert context.shortest_path_length is not None
    assert context.terminal_label


def test_the_two_workload_manifests_are_byte_identical():
    """If these ever diverge, the cross-linkage test proves nothing."""
    a = (fixture("crosslink/on-path") / "workload.yaml").read_bytes()
    b = (fixture("crosslink/off-path") / "workload.yaml").read_bytes()
    a_body = a.split(b"---", 1)[1]
    b_body = b.split(b"---", 1)[1]
    assert a_body == b_body


def test_off_path_fixture_really_has_no_path():
    assert report("crosslink/off-path").paths == []
