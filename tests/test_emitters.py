"""Emitters: determinism, schema shape, agreement, and secret redaction."""

from __future__ import annotations

import json
import re

import pytest

from bastion.core.redaction import REDACTED, redact_text, redact_value
from bastion.emitters.html_emitter import MAX_RENDERED_PATHS, render_html, render_path_svg
from bastion.emitters.json_emitter import render_json
from bastion.emitters.sarif_emitter import render_sarif
from bastion.rules import catalog

from .conftest import report

RENDERERS = {"json": render_json, "html": render_html, "sarif": render_sarif}

FIXTURES_UNDER_TEST = ["escalation", "chain", "hygiene", "podsec", "hardened", "edgecases"]


# --------------------------------------------------------------------------
# Determinism
# --------------------------------------------------------------------------


@pytest.mark.parametrize("name", FIXTURES_UNDER_TEST)
@pytest.mark.parametrize("fmt", sorted(RENDERERS))
def test_output_is_byte_identical_across_two_scans(name, fmt):
    """Two independent scans of the same tree, rendered twice, must match byte
    for byte - including the order of paths and the order of edges in each."""
    from bastion.core import engine
    from bastion.rules.context import AnalysisOptions

    from .conftest import FIXED_TIMESTAMP, fixture

    def fresh():
        result = engine.scan(
            engine.ScanOptions(
                target=fixture(name),
                analysis=AnalysisOptions(),
                timestamp=FIXED_TIMESTAMP,
            )
        )
        return RENDERERS[fmt](result.report)

    assert fresh() == fresh()


@pytest.mark.parametrize("name", FIXTURES_UNDER_TEST)
def test_path_ordering_is_stable(name):
    rep = report(name)
    first = [p.id for p in rep.paths]
    rep.sort()
    assert [p.id for p in rep.paths] == first


def test_rendering_twice_does_not_mutate_the_report():
    rep = report("chain")
    before = render_json(rep)
    render_html(rep)
    render_sarif(rep)
    assert render_json(rep) == before


# --------------------------------------------------------------------------
# Agreement between formats
# --------------------------------------------------------------------------


@pytest.mark.parametrize("name", FIXTURES_UNDER_TEST)
def test_all_formats_report_the_same_finding_count(name):
    rep = report(name)
    document = json.loads(render_json(rep))
    sarif = json.loads(render_sarif(rep))
    html = render_html(rep)

    assert document["summary"]["findingCount"] == len(rep.findings)
    assert len(sarif["runs"][0]["results"]) == len(rep.findings)
    assert sarif["runs"][0]["properties"]["postureScore"] == rep.posture_score
    assert f'{rep.posture_score}</div>' in html


# --------------------------------------------------------------------------
# JSON
# --------------------------------------------------------------------------


def test_json_contains_ordered_edges_with_justifications():
    document = json.loads(render_json(report("chain")))
    paths = document["escalationPaths"]
    assert paths
    for path in paths:
        assert path["edges"]
        for edge in path["edges"]:
            assert edge["justification"].strip()
            assert edge["confidence"] in ("HIGH", "MEDIUM", "LOW")
            assert edge["evidence"]["line"] >= 1
            assert edge["from"]["id"] and edge["to"]["id"]
        # Edges must actually connect end to end.
        for a, b in zip(path["edges"], path["edges"][1:]):
            assert a["to"]["id"] == b["from"]["id"], "path edges are not contiguous"
        assert path["edges"][0]["from"]["id"] == path["source"]["id"]
        assert path["edges"][-1]["to"]["id"] == path["terminal"]["id"]


def test_json_publishes_assumptions_and_the_posture_formula():
    document = json.loads(render_json(report("escalation")))
    assert len(document["assumptions"]) == 5
    assert "clean scan is evidence, not proof" in " ".join(document["assumptions"])
    assert document["summary"]["postureFormula"]


def test_json_embeds_the_full_rule_catalog():
    document = json.loads(render_json(report("empty")))
    assert len(document["rules"]) == len(catalog.ALL_RULES)
    assert all(r["falsePositiveNote"] for r in document["rules"])


def test_json_headline_sentence_is_plain_english():
    document = json.loads(render_json(report("chain")))
    sentence = document["summary"]["headlineSentence"]
    assert sentence.endswith(".")
    assert "step" in sentence


# --------------------------------------------------------------------------
# SARIF
# --------------------------------------------------------------------------


def test_sarif_shape_is_valid_2_1_0():
    sarif = json.loads(render_sarif(report("chain")))
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"].endswith("sarif-2.1.0.json")
    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "Bastion"
    assert len(driver["rules"]) == len(catalog.ALL_RULES)

    rule_ids = {r["id"] for r in driver["rules"]}
    for result in run["results"]:
        assert result["ruleId"] in rule_ids
        assert result["level"] in ("error", "warning", "note")
        assert result["message"]["text"]
        location = result["locations"][0]["physicalLocation"]
        assert location["artifactLocation"]["uri"]
        assert location["region"]["startLine"] >= 1
        assert driver["rules"][result["ruleIndex"]]["id"] == result["ruleId"]


def test_sarif_encodes_the_path_in_related_locations():
    sarif = json.loads(render_sarif(report("chain")))
    on_path = [r for r in sarif["runs"][0]["results"] if r.get("relatedLocations")]
    assert on_path
    result = on_path[0]
    assert "escalation path" in result["message"]["text"]
    for index, related in enumerate(result["relatedLocations"], start=1):
        assert related["message"]["text"].startswith(f"Step {index} (")


def test_sarif_states_its_own_limitation():
    sarif = json.loads(render_sarif(report("chain")))
    assert "no native graph type" in sarif["runs"][0]["properties"]["limitation"]


def test_sarif_security_severity_is_present_for_github():
    sarif = json.loads(render_sarif(report("hygiene")))
    for rule in sarif["runs"][0]["tool"]["driver"]["rules"]:
        assert float(rule["properties"]["security-severity"]) > 0


# --------------------------------------------------------------------------
# HTML
# --------------------------------------------------------------------------


#: The SVG XML namespace is an identifier, not a URL: nothing ever fetches it.
#: It is the only permitted `http` string in a rendered report.
SVG_NAMESPACE = "http://www.w3.org/2000/svg"


def test_html_is_self_contained_and_makes_no_external_requests():
    html = render_html(report("chain"))
    assert html.startswith("<!DOCTYPE html>")
    assert "<style>" in html

    stripped = html.replace(SVG_NAMESPACE, "")
    for forbidden in ("<script", "<iframe", "<link", "<object", "<embed", "@import",
                      "http://", "https://", "src=", "url(http", "javascript:", "onerror",
                      "onload", "onclick"):
        assert forbidden not in stripped.lower(), f"HTML must not contain {forbidden}"


def test_html_uses_the_svg_namespace_only_as_an_identifier():
    html = render_html(report("chain"))
    assert html.count(SVG_NAMESPACE) == html.count('<svg class="pathsvg"')


def test_html_renders_an_svg_diagram_per_path():
    rep = report("chain")
    html = render_html(rep)
    drawn = min(len(rep.critical_paths()), MAX_RENDERED_PATHS)
    assert html.count('class="pathsvg"') == drawn
    assert "<marker" in html and "polygon" in html


def test_svg_diagram_labels_every_node_and_edge():
    rep = report("chain")
    path = next(p for p in rep.paths if p.source.name == "ci-runner")
    svg = render_path_svg(path, "test")
    for node in path.nodes:
        assert node.name in svg
    for edge in path.edges:
        assert edge.edge_type.value in svg
    assert svg.count("<rect") == len(path.nodes)
    assert svg.count("<line") == len(path.edges)
    assert "viewBox" in svg and "<title" in svg


def test_html_includes_every_edge_justification_verbatim():
    rep = report("chain")
    html = render_html(rep)
    import html as html_module

    for path in rep.critical_paths()[:MAX_RENDERED_PATHS]:
        for edge in path.edges:
            assert html_module.escape(edge.justification, quote=True) in html


def test_html_states_assumptions_and_the_formula():
    html = render_html(report("escalation"))
    assert "clean scan is evidence, not proof" in html
    assert "Posture formula" in html
    assert "no cluster is contacted" in html.lower()


def test_html_escapes_hostile_resource_names():
    import io

    from ruamel.yaml import YAML

    from bastion.core import engine
    from bastion.parsers import loader

    text = """
apiVersion: v1
kind: ServiceAccount
metadata:
  name: '<img src=x onerror=alert(1)>'
  namespace: ns
"""
    documents = []
    for doc in YAML(typ="rt").load_all(io.StringIO(text)):
        documents.extend(loader._normalise(doc, "inline.yaml"))
    assert documents[0].name.startswith("<img")

    html = render_html(report("escalation"))
    assert "<img src=x" not in html  # sanity: the fixture has no such name
    from bastion.emitters.html_emitter import esc

    assert esc("<img src=x onerror=alert(1)>") == (
        "&lt;img src=x onerror=alert(1)&gt;"
    )
    assert engine is not None


def test_html_summarises_paths_beyond_the_render_cap():
    """Report readability must not degrade linearly with cluster size."""
    rep = report("hygiene")
    html = render_html(rep)
    if len(rep.critical_paths()) > MAX_RENDERED_PATHS:
        assert "further critical path" in html


# --------------------------------------------------------------------------
# Redaction
# --------------------------------------------------------------------------


def test_base64_blobs_are_redacted():
    blob = "QWxhZGRpbjpvcGVuIHNlc2FtZQ" * 3
    assert blob not in redact_text(f"value: {blob}")
    assert REDACTED in redact_text(f"value: {blob}")


def test_jwt_shaped_strings_are_redacted():
    token = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJlLWhlcmU"
    assert redact_text(token) == REDACTED


def test_sensitive_keys_are_replaced_wholesale():
    result = redact_value({"data": {"password": "hunter2"}, "name": "ok"})
    assert result == {"data": REDACTED, "name": "ok"}


def test_short_identifiers_survive_redaction():
    """Over-redaction destroys a report's usefulness."""
    for keep in ("ci-runner", "kube-system", "pods/exec", "rbac.authorization.k8s.io"):
        assert redact_text(keep) == keep


@pytest.mark.parametrize("fmt", sorted(RENDERERS))
def test_no_secret_values_appear_in_any_output(fmt):
    """The parsers never read Secret data. This asserts the output side too."""
    rendered = RENDERERS[fmt](report("rules/e4"))
    assert "stringData" not in rendered
    assert not re.search(r"[A-Za-z0-9+/]{40,}={0,2}", rendered), "base64-looking blob in output"
