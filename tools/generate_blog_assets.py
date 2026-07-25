#!/usr/bin/env python3
"""Generate the hero images for the content kit (content/assets/).

Reuses the width-estimation helpers from generate_docs_assets so these images
inherit the same no-overlap / no-overflow guarantee, checked by the geometry
tests. Run after changing either file:

    python tools/generate_blog_assets.py
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from tools.generate_docs_assets import _text_w, esc  # noqa: E402

ASSETS = REPO / "content" / "assets"


def _wrap(text: str, max_px: float, size: float, weight: str = "normal") -> list[str]:
    """Greedy word-wrap to fit ``max_px``."""
    words, lines, cur = text.split(), [], ""
    for w in words:
        trial = f"{cur} {w}".strip()
        if _text_w(trial, size, weight) <= max_px or not cur:
            cur = trial
        else:
            lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    return lines


def write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")
    print(f"  {path.relative_to(REPO).as_posix()}  ({len(content):,} bytes)")


def linter_vs_graph() -> str:
    """The flagship hero: a wall of disconnected lint vs one explained chain."""
    W, H = 960, 470
    mid = W // 2
    p: list[str] = [
        f'<svg viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img" '
        'aria-labelledby="lvg-title" xmlns="http://www.w3.org/2000/svg">',
        '<title id="lvg-title">A per-resource linter reports disconnected findings; '
        'Bastion reports one explained path to cluster-admin</title>',
        "<style>"
        '.h{font:700 20px -apple-system,"Segoe UI",Roboto,sans-serif}'
        '.sub{font:400 13px -apple-system,"Segoe UI",Roboto,sans-serif;fill:#8a93a3}'
        '.lint{font:600 12px ui-monospace,Menlo,Consolas,monospace;fill:#5a6478}'
        '.node{font:600 12.5px -apple-system,"Segoe UI",Roboto,sans-serif}'
        '.kind{font:600 9.5px ui-monospace,Menlo,Consolas,monospace;letter-spacing:.04em}'
        '.edge{font:600 10px ui-monospace,Menlo,Consolas,monospace;fill:#5a6478}'
        '.foot{font:600 13px -apple-system,"Segoe UI",Roboto,sans-serif}'
        "</style>",
        f'<rect width="{W}" height="{H}" rx="0" fill="#ffffff"/>',
        f'<line x1="{mid}" y1="60" x2="{mid}" y2="{H - 30}" stroke="#e6e9ef" stroke-width="1.5"/>',
        # -- Left column: the linter --
        '<text x="40" y="42" class="h" fill="#c07a20">A per-resource linter</text>',
        '<text x="40" y="62" class="sub">sees a pile of findings, one box at a time</text>',
    ]
    lint_lines = [
        "[WARN] Role has a wildcard verb",
        "[WARN] SA token is auto-mounted",
        "[WARN] no NetworkPolicy",
        "[WARN] can create pods",
        "[WARN] can exec into pods",
        "[WARN] can create bindings",
        "[WARN] no resource limits",
    ]
    y = 96
    for line in lint_lines:
        p.append(f'<rect x="40" y="{y - 15}" width="360" height="26" rx="6" '
                 'fill="#fbf6ee" stroke="#e7d9c0" stroke-width="1"/>')
        p.append(f'<text x="54" y="{y + 3}" class="lint">{esc(line)}</text>')
        y += 36
    p.append(f'<text x="40" y="{y + 14}" class="foot" fill="#c07a20">'
             '7 findings. None of them connected.</text>')

    # -- Right column: the graph --
    rx = mid + 40
    p.append(f'<text x="{rx}" y="42" class="h" fill="#2f5fbf">Bastion</text>')
    p.append(f'<text x="{rx}" y="62" class="sub">sees one path, and explains every step</text>')

    chain = [
        ("SERVICEACCOUNT", "ci-runner", "#e8effb", "#2f5fbf", "#1d3f80"),
        ("SERVICEACCOUNT", "debugger", "#e8effb", "#2f5fbf", "#1d3f80"),
        ("DEPLOYMENT", "controller", "#eaf4ec", "#3f8f57", "#255c36"),
        ("SERVICEACCOUNT", "controller-sa", "#e8effb", "#2f5fbf", "#1d3f80"),
        ("TERMINAL", "cluster-admin", "#f6e6f6", "#9b3f9b", "#6d1f6d"),
    ]
    edges = ["CAN_CREATE", "CAN_EXEC", "RUNS_AS", "CAN_BIND"]
    box_w, box_h = 360, 40
    bx = rx
    by = 88
    step = 66
    for i, (kind, name, fill, stroke, ink) in enumerate(chain):
        p.append(f'<rect x="{bx}" y="{by}" width="{box_w}" height="{box_h}" rx="8" '
                 f'fill="{fill}" stroke="{stroke}" stroke-width="1.5"/>')
        p.append(f'<text x="{bx + 14}" y="{by + 16}" class="kind" fill="{stroke}">'
                 f'{esc(kind)}</text>')
        p.append(f'<text x="{bx + 14}" y="{by + 32}" class="node" fill="{ink}">'
                 f'{esc(name)}</text>')
        if i < len(edges):
            ey = by + box_h
            ny = by + step
            p.append(f'<line x1="{bx + 30}" y1="{ey}" x2="{bx + 30}" y2="{ny}" '
                     'stroke="#8a93a3" stroke-width="1.6"/>')
            p.append(f'<polygon points="{bx + 26},{ny - 6} {bx + 34},{ny - 6} '
                     f'{bx + 30},{ny}" fill="#8a93a3"/>')
            p.append(f'<text x="{bx + 44}" y="{ey + 21}" class="edge">'
                     f'{esc(edges[i])}</text>')
        by += step
    p.append("</svg>\n")
    return "".join(p)


def three_facts() -> str:
    """A compact stat strip for social cards and blog headers."""
    W, H = 900, 160
    facts = [
        ("9", "real Helm charts scanned", "#2f5fbf"),
        ("0", "RBAC findings from kube-score", "#bf3f3f"),
        ("47", "escalation paths Bastion found", "#2e8b57"),
    ]
    col = W // 3
    p = [
        f'<svg viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img" '
        'aria-labelledby="tf-title" xmlns="http://www.w3.org/2000/svg">',
        '<title id="tf-title">9 charts scanned, 0 RBAC findings from a linter, '
        '47 escalation paths from Bastion</title>',
        "<style>"
        '.big{font:800 52px -apple-system,"Segoe UI",Roboto,sans-serif}'
        '.cap{font:600 13px -apple-system,"Segoe UI",Roboto,sans-serif;fill:#5a6478}'
        "</style>",
        f'<rect width="{W}" height="{H}" fill="#0f1218"/>',
    ]
    for i, (num, cap, colour) in enumerate(facts):
        cx = col * i + col // 2
        p.append(f'<text x="{cx}" y="82" class="big" fill="{colour}" '
                 f'text-anchor="middle">{num}</text>')
        for j, line in enumerate(_wrap(cap, col - 60, 13, "600")):
            p.append(f'<text x="{cx}" y="{112 + j * 18}" class="cap" '
                     f'text-anchor="middle" fill="#c9d1de">{esc(line)}</text>')
        if i:
            p.append(f'<line x1="{col * i}" y1="40" x2="{col * i}" y2="{H - 30}" '
                     'stroke="#242a34" stroke-width="1"/>')
    p.append("</svg>\n")
    return "".join(p)


def main() -> int:
    print("Generating blog assets...\n")
    write(ASSETS / "linter-vs-graph.svg", linter_vs_graph())
    write(ASSETS / "three-facts.svg", three_facts())
    print("\nDone.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
