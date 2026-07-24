"""Diff mode: what did this change introduce?

The property that matters is that a diff is *quiet* when nothing meaningful
changed. A diff that reports churn every time somebody reformats a file is a
diff the team turns off, and then the gate that depends on it never fires.
"""

from __future__ import annotations

import io
import json

import pytest

from bastion.cli import EXIT_GATE, EXIT_OK, EXIT_USAGE, main
from bastion.core import diff, engine
from bastion.core.models import Priority
from bastion.rules.context import AnalysisOptions

from .conftest import FIXED_TIMESTAMP, FIXTURES, fixture, report


def compare(before: str, after: str) -> diff.DiffReport:
    return diff.compare(report(before), report(after), timestamp=FIXED_TIMESTAMP)


def run(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = main(list(argv), out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def arg(name: str) -> str:
    return str(FIXTURES / name)


@pytest.fixture(scope="module")
def regression():
    return compare("diff/before", "diff/after")


# --------------------------------------------------------------------------
# Core behaviour
# --------------------------------------------------------------------------


def test_identical_trees_produce_an_empty_diff():
    result = compare("chain", "chain")
    assert result.introduced_paths == []
    assert result.resolved_paths == []
    assert result.introduced_findings == []
    assert result.resolved_findings == []
    assert result.score_delta == 0
    assert result.is_regression() is False
    assert result.headline() == "No change to escalation paths or findings."


def test_adding_the_final_grant_introduces_paths(regression):
    assert regression.introduced_paths, "the new ClusterRoleBinding creates routes to admin"
    assert regression.resolved_paths == []
    assert regression.is_regression() is True
    assert regression.score_delta < 0


def test_the_headline_names_the_shortest_new_path(regression):
    headline = regression.headline()
    assert "introduces" in headline
    assert "cluster-admin" in headline
    assert "step(s)" in headline


def test_introduced_paths_are_exactly_the_new_ones(regression):
    before_ids = {p.id for p in report("diff/before").paths}
    after_ids = {p.id for p in report("diff/after").paths}
    assert {p.id for p in regression.introduced_paths} == after_ids - before_ids
    assert regression.unchanged_path_count == len(before_ids & after_ids)


def test_removing_a_grant_is_reported_as_resolved():
    result = compare("diff/after", "diff/before")
    assert result.resolved_paths
    assert result.introduced_paths == []
    assert result.score_delta > 0
    assert result.is_regression() is False
    assert "removes" in result.headline()


def test_worst_introduced_priority_is_reported(regression):
    assert regression.worst_introduced() is Priority.P0


# --------------------------------------------------------------------------
# Noise resistance - the property that decides whether teams keep it on
# --------------------------------------------------------------------------


def test_shifting_line_numbers_does_not_manufacture_findings(tmp_path):
    """Adding a comment at the top of a file moves every line below it."""
    original = (fixture("chain") / "chain.yaml").read_text(encoding="utf-8")
    before_dir = tmp_path / "before"
    after_dir = tmp_path / "after"
    before_dir.mkdir()
    after_dir.mkdir()
    (before_dir / "chain.yaml").write_text(original, encoding="utf-8")
    (after_dir / "chain.yaml").write_text(
        "# A newly added comment.\n# And another.\n# And a third.\n" + original, encoding="utf-8"
    )

    def scan(path):
        return engine.scan(
            engine.ScanOptions(
                target=path, analysis=AnalysisOptions(), timestamp=FIXED_TIMESTAMP
            )
        ).report

    result = diff.compare(scan(before_dir), scan(after_dir))
    assert result.introduced_findings == [], "line shifts must not read as new findings"
    assert result.introduced_paths == [], "line shifts must not read as new paths"
    assert result.score_delta == 0


def test_renaming_a_file_does_not_manufacture_findings(tmp_path):
    original = (fixture("chain") / "chain.yaml").read_text(encoding="utf-8")
    before_dir = tmp_path / "before"
    after_dir = tmp_path / "after"
    before_dir.mkdir()
    after_dir.mkdir()
    (before_dir / "chain.yaml").write_text(original, encoding="utf-8")
    (after_dir / "10-rbac.yaml").write_text(original, encoding="utf-8")

    def scan(path):
        return engine.scan(
            engine.ScanOptions(
                target=path, analysis=AnalysisOptions(), timestamp=FIXED_TIMESTAMP
            )
        ).report

    result = diff.compare(scan(before_dir), scan(after_dir))
    assert result.introduced_findings == []
    assert result.introduced_paths == []


def test_diff_is_deterministic(regression):
    again = compare("diff/before", "diff/after")
    assert [p.id for p in again.introduced_paths] == [p.id for p in regression.introduced_paths]
    assert json.dumps(again.to_dict()) == json.dumps(regression.to_dict())


# --------------------------------------------------------------------------
# Serialisation
# --------------------------------------------------------------------------


def test_diff_json_shape(regression):
    document = regression.to_dict()
    assert document["schema"] == "bastion-diff/1"
    summary = document["summary"]
    assert summary["introducedCriticalPathCount"] > 0
    assert summary["postureScoreDelta"] == regression.score_delta
    assert summary["worstIntroducedPriority"] == "P0"
    for path in document["introducedPaths"]:
        assert path["edges"]
        assert all(e["justification"] for e in path["edges"])


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def test_cli_diff_prints_the_introduced_paths():
    code, out, _ = run("diff", arg("diff/before"), arg("diff/after"))
    assert code == EXIT_OK
    assert "Introduced paths" in out
    assert "Posture score:" in out
    assert "CAN_BIND" in out


def test_cli_diff_json():
    code, out, _ = run("diff", arg("diff/before"), arg("diff/after"), "--json")
    assert code == EXIT_OK
    assert json.loads(out)["schema"] == "bastion-diff/1"


def test_cli_diff_gate_on_new_path():
    code, _, err = run(
        "diff", arg("diff/before"), arg("diff/after"), "--json", "--fail-on-new-path"
    )
    assert code == EXIT_GATE
    assert "new escalation path" in err


def test_cli_diff_gate_passes_when_nothing_new():
    code, _, err = run("diff", arg("chain"), arg("chain"), "--json", "--fail-on-new-path")
    assert code == EXIT_OK
    assert err == ""


def test_cli_diff_gate_passes_when_the_change_only_removes():
    code, _, err = run(
        "diff", arg("diff/after"), arg("diff/before"), "--json", "--fail-on-new-path"
    )
    assert code == EXIT_OK
    assert err == ""


def test_cli_diff_gate_on_new_finding_priority():
    code, _, err = run(
        "diff", arg("diff/before"), arg("diff/after"), "--json", "--fail-on-new", "P0"
    )
    assert code == EXIT_GATE
    assert "new finding(s) at or above P0" in err


def test_cli_diff_missing_path_is_a_usage_error():
    code, _, err = run("diff", arg("chain"), "nope/does/not/exist")
    assert code == EXIT_USAGE
    assert "candidate path does not exist" in err


def test_cli_diff_respects_max_depth():
    code, out, _ = run(
        "diff", arg("diff/before"), arg("diff/after"), "--json", "--max-depth", "1"
    )
    assert code == EXIT_OK
    document = json.loads(out)
    assert all(p["length"] <= 1 for p in document["introducedPaths"])
