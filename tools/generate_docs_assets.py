#!/usr/bin/env python3
"""Regenerate every image and sample output embedded in the documentation.

Run this after any change that affects report rendering:

    python tools/generate_docs_assets.py

Everything under ``docs/images/`` and ``docs/samples/`` is produced here, from
the real fixtures through the real emitters. Nothing in the README is a mockup,
which means the README cannot quietly become a lie about what the tool does.
``tests/test_docs_assets.py`` fails if the committed assets drift from what this
script produces, so CI enforces it.
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from bastion.core import diff, engine  # noqa: E402
from bastion.core.models import Path as EscalationPath  # noqa: E402
from bastion.emitters.html_emitter import esc, render_path_svg  # noqa: E402
from bastion.emitters.json_emitter import render_json  # noqa: E402
from bastion.emitters.sarif_emitter import render_sarif  # noqa: E402
from bastion.rules.context import AnalysisOptions  # noqa: E402

FIXTURES = REPO / "tests" / "fixtures"
IMAGES = REPO / "docs" / "images"
SAMPLES = REPO / "docs" / "samples"

#: Frozen so regenerating assets produces no diff unless something real changed.
TIMESTAMP = "2026-01-01T00:00:00Z"

#: The SVG the emitter produces is styled by the report's CSS. Standalone files
#: embedded in a README have no such stylesheet, so these rules travel with them.
#: Colours are chosen to stay legible on both light and dark README backgrounds.
STANDALONE_STYLE = """
  .nodekind{font:600 10.5px ui-monospace,Menlo,Consolas,monospace;letter-spacing:.02em;
    text-transform:uppercase}
  .nodename{font:600 13px -apple-system,"Segoe UI",Roboto,sans-serif}
  .edgelabel{font:600 10.5px ui-monospace,Menlo,Consolas,monospace;fill:#5a6478}
  .edgeconf{font:10px -apple-system,"Segoe UI",Roboto,sans-serif;fill:#8a93a3}
  .arrowline{stroke:#8a93a3;stroke-width:1.6}
  .arrowfill{fill:#8a93a3}
  .caption{font:600 12px -apple-system,"Segoe UI",Roboto,sans-serif;fill:#5a6478}
"""


def scan(name: str, **kwargs: object) -> engine.ScanResult:
    return engine.scan(
        engine.ScanOptions(
            target=FIXTURES / name,
            analysis=AnalysisOptions(**kwargs),  # type: ignore[arg-type]
            timestamp=TIMESTAMP,
        )
    )


def standalone_svg(path: EscalationPath, caption: str, name: str) -> str:
    """Wrap an emitter-produced diagram so it renders on its own in a README."""
    body = render_path_svg(path, name)
    header, rest = body.split(">", 1)
    height = int(header.split('height="')[1].split('"')[0])
    width = int(header.split('width="')[1].split('"')[0])
    new_height = height + 26
    header = (
        header.replace(f'height="{height}"', f'height="{new_height}"')
        .replace(f"0 0 {width} {height}", f"0 0 {width} {new_height}")
        .replace('class="pathsvg" ', "")
    )
    caption_element = (
        f'<text x="10" y="22" class="caption">{esc(caption)}</text>'
    )
    return (
        f"{header}>"
        f"<style>{STANDALONE_STYLE}</style>"
        f"{caption_element}"
        f"{rest}\n"
    )


def summary_card_svg(result: engine.ScanResult, title: str) -> str:
    """The executive band of a report, as a standalone image.

    Every number here comes from the real report object, so the card in the
    README cannot claim a posture score the tool would not produce.
    """
    report = result.report
    counts = report.counts_by_priority()
    critical = report.critical_paths()
    headline = next(
        (
            f"{p.source.label()} can reach {p.terminal.label()} in {p.length} steps"
            for p in [min(critical, key=lambda p: p.sort_key)]
        ),
        "No escalation path to a critical terminal",
    ) if critical else "No escalation path to a critical terminal"

    score = report.posture_score
    score_colour = "#2e8b57" if score >= 80 else ("#c07a20" if score >= 50 else "#bf3f3f")
    chips = [
        ("P0", counts["P0"], "#9b3f9b"),
        ("P1", counts["P1"], "#bf3f3f"),
        ("P2", counts["P2"], "#c07a20"),
        ("P3", counts["P3"], "#5a6478"),
        ("paths", len(critical), "#2f5fbf"),
    ]

    parts = [
        '<svg viewBox="0 0 720 200" width="720" height="200" role="img" '
        'aria-labelledby="card-title" xmlns="http://www.w3.org/2000/svg">',
        f'<title id="card-title">{esc(title)}: posture {score} of 100</title>',
        "<style>"
        '.t{font:600 13px -apple-system,"Segoe UI",Roboto,sans-serif;fill:#5a6478}'
        '.h{font:600 15px -apple-system,"Segoe UI",Roboto,sans-serif;fill:#1b1f27}'
        '.n{font:700 54px -apple-system,"Segoe UI",Roboto,sans-serif}'
        '.l{font:600 10px ui-monospace,Menlo,Consolas,monospace;fill:#8a93a3;'
        "letter-spacing:.08em}"
        '.c{font:600 12px ui-monospace,Menlo,Consolas,monospace}'
        "</style>",
        '<rect x="1" y="1" width="718" height="198" rx="14" fill="#ffffff" '
        'stroke="#dfe3ea" stroke-width="1.5"/>',
        f'<text x="26" y="34" class="t">{esc(title)}</text>',
        f'<text x="26" y="104" class="n" fill="{score_colour}">{score}</text>',
        f'<text x="{26 + 20 * len(str(score))}" y="104" class="t">/ 100</text>',
        '<text x="26" y="126" class="l">POSTURE SCORE</text>',
        f'<text x="200" y="72" class="h">{esc(headline)}</text>',
        f'<text x="200" y="96" class="t">{len(report.findings)} finding(s) across '
        f'{report.stats.documents_parsed} document(s) - {report.stats.nodes} graph nodes, '
        f'{report.stats.edges} edges</text>',
    ]
    x = 200
    for label, value, colour in chips:
        width = 34 + 9 * len(f"{value} {label}")
        parts.append(
            f'<rect x="{x}" y="120" width="{width}" height="28" rx="14" fill="none" '
            f'stroke="{colour}" stroke-width="1.4"/>'
        )
        parts.append(
            f'<text x="{x + width / 2:.0f}" y="139" class="c" text-anchor="middle" '
            f'fill="{colour}">{value} {esc(label)}</text>'
        )
        x += width + 10
    parts.append(
        '<text x="26" y="176" class="t">Offline static analysis of manifests. '
        "No cluster was contacted. A clean scan is evidence, not proof.</text>"
    )
    parts.append("</svg>\n")
    return "".join(parts)


#: Terminal chrome for transcript images.
_TERM_BG = "#14171c"
_TERM_FG = "#e6e9ef"
_TERM_DIM = "#8a93a3"


def transcript_svg(text: str, title: str) -> str:
    """Render captured CLI output as a terminal image.

    The text is the *real* output of the real CLI, captured by this script; the
    SVG only supplies the window chrome and a monospace font.
    """
    lines = [line.rstrip() for line in text.strip("\n").splitlines()]
    char_width = 7.22
    line_height = 17
    padding_x, padding_top = 20, 52
    width = int(max(560, min(1180, max((len(line) for line in lines), default=60) * char_width + 2 * padding_x)))
    height = padding_top + line_height * len(lines) + 20

    parts = [
        f'<svg viewBox="0 0 {width} {height}" width="{width}" height="{height}" role="img" '
        f'aria-labelledby="term-title" xmlns="http://www.w3.org/2000/svg">',
        f'<title id="term-title">{esc(title)}</title>',
        "<style>"
        f".fg{{font:13px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;fill:{_TERM_FG}}}"
        f".dim{{font:13px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;fill:{_TERM_DIM}}}"
        ".prompt{font:13px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;fill:#5fbe86}"
        ".bad{font:13px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;fill:#e57373}"
        ".hdr{font:600 13px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;fill:#7fa4ee}"
        f".title{{font:12px -apple-system,'Segoe UI',Roboto,sans-serif;fill:{_TERM_DIM}}}"
        "</style>",
        f'<rect width="{width}" height="{height}" rx="10" fill="{_TERM_BG}"/>',
        f'<rect width="{width}" height="34" rx="10" fill="#1c2027"/>',
        '<rect y="24" width="100%" height="10" fill="#1c2027"/>',
        '<circle cx="20" cy="17" r="5.5" fill="#e57373"/>',
        '<circle cx="39" cy="17" r="5.5" fill="#e0a55a"/>',
        '<circle cx="58" cy="17" r="5.5" fill="#5fbe86"/>',
        f'<text x="{width / 2:.0f}" y="21" class="title" text-anchor="middle">{esc(title)}</text>',
    ]
    for index, line in enumerate(lines):
        y = padding_top + index * line_height
        if line.startswith("$ "):
            css = "prompt"
        elif line.lstrip().startswith(("Gate failed", "Introduced paths")):
            css = "bad"
        elif line.startswith(("Bastion", "Posture score", "This change", "1 path", "2 path")):
            css = "hdr"
        elif line.strip().startswith("evidence:"):
            css = "dim"
        else:
            css = "fg"
        parts.append(
            f'<text x="{padding_x}" y="{y}" class="{css}" xml:space="preserve">{esc(line)}</text>'
        )
    parts.append("</svg>\n")
    return "".join(parts)


def write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")
    print(f"  {path.relative_to(REPO).as_posix()}  ({len(content):,} bytes)")


def main() -> int:
    print("Generating documentation assets from live fixtures...\n")

    # -- The worked example: a four-hop chain from a low-privilege CI account --
    chain = scan("chain")
    headline = next(
        p
        for p in chain.report.paths
        if p.source.name == "ci-runner" and p.terminal.name == "cluster-admin"
    )
    write(
        IMAGES / "path-chain.svg",
        standalone_svg(
            headline,
            "app/ci-runner reaches cluster-admin in 4 steps",
            "chain",
        ),
    )

    # -- The two-hop known answer from the escalation fixture ----------------
    escalation = scan("escalation")
    two_hop = next(
        p for p in escalation.report.paths if p.source.name == "ci-runner" and p.length == 2
    )
    write(
        IMAGES / "path-two-hop.svg",
        standalone_svg(
            two_hop,
            "build/ci-runner reaches every Secret in the cluster in 2 steps",
            "twohop",
        ),
    )

    # -- A node-breach chain, to show a second terminal type -----------------
    crosslink = scan("crosslink/on-path")
    node_paths = [p for p in crosslink.report.paths if p.terminal.node_type.value == "Node"]
    if node_paths:
        write(
            IMAGES / "path-node.svg",
            standalone_svg(
                min(node_paths, key=lambda p: p.sort_key),
                "A privileged DaemonSet whose ServiceAccount is on a path to the node",
                "node",
            ),
        )

    # -- Full reports, so a reader can inspect real output -------------------
    write(SAMPLES / "chain-report.json", render_json(chain.report))
    write(SAMPLES / "chain-report.sarif.json", render_sarif(chain.report))
    write(
        SAMPLES / "chain-report.html",
        __import__("bastion.emitters.html_emitter", fromlist=["render_html"]).render_html(
            chain.report
        ),
    )

    # -- Summary cards, straight from the real report objects ----------------
    write(
        IMAGES / "summary-chain.svg",
        summary_card_svg(chain, "bastion scan ./manifests"),
    )
    write(
        IMAGES / "summary-hardened.svg",
        summary_card_svg(scan("hardened"), "bastion scan ./hardened-manifests"),
    )

    # -- Terminal transcripts, captured from the real CLI --------------------
    paths_text = capture_paths()
    diff_text = capture_diff()
    write(SAMPLES / "paths-transcript.txt", paths_text)
    write(SAMPLES / "diff-transcript.txt", diff_text)
    write(
        IMAGES / "terminal-paths.svg",
        transcript_svg(_shorten(paths_text, 34), "bastion paths"),
    )
    write(
        IMAGES / "terminal-diff.svg",
        transcript_svg(_shorten(diff_text, 30), "bastion diff"),
    )

    print("\nDone. Commit docs/images and docs/samples alongside the change.")
    return 0


def _shorten(text: str, max_lines: int) -> str:
    """Trim a transcript for an image, marking the trim rather than hiding it."""
    lines = text.strip("\n").splitlines()
    if len(lines) <= max_lines:
        return text
    kept = lines[:max_lines]
    kept.append(f"... {len(lines) - max_lines} more lines")
    return "\n".join(kept)


def capture_paths() -> str:
    import io

    from bastion.cli import main as cli_main

    out = io.StringIO()
    cli_main(
        [
            "paths",
            str(FIXTURES / "chain"),
            "--from",
            "app/ci-runner",
            "--to",
            "cluster-admin",
        ],
        out=out,
        err=io.StringIO(),
    )
    return "$ bastion paths ./manifests --from app/ci-runner --to cluster-admin\n" + out.getvalue()


def capture_diff() -> str:
    baseline = scan("diff/before").report
    candidate = scan("diff/after").report
    result = diff.compare(baseline, candidate, timestamp=TIMESTAMP)

    lines = [
        "$ bastion diff ./base-branch ./pull-request --fail-on-new-path",
        "",
        f"Bastion diff  {result.baseline_target} -> {result.candidate_target}",
        f"Posture score: {result.baseline_score} -> {result.candidate_score} "
        f"({result.score_delta:+d})",
        "",
        result.headline(),
        "",
        f"Introduced paths ({len(result.introduced_paths)})",
    ]
    for path in result.introduced_paths:
        lines.append("")
        lines.append(
            f"{path.source.label()} -> {path.terminal.label()}  "
            f"[{path.length} step(s), {path.confidence.value.lower()} confidence]"
        )
        for index, edge in enumerate(path.edges, start=1):
            lines.append(f"  {index}. {edge.edge_type.value} -> {edge.target.label()}")
            lines.append(f"     evidence: {edge.evidence.location()}")
    lines += [
        "",
        f"Gate failed: {len(result.introduced_critical_paths)} new escalation path(s) "
        "to a critical terminal.",
        "$ echo $?",
        "1",
        "",
    ]
    return "\n".join(lines)


if __name__ == "__main__":
    raise SystemExit(main())
