"""Command-line interface.

Four commands, and one of them exists because it is the question people actually
ask: ``bastion paths --from <subject> --to cluster-admin``. Everything routes
through :mod:`bastion.core.engine`, so ``paths`` and ``scan`` can never disagree
about the graph.

Exit codes: ``0`` clean (or below the gate), ``1`` the ``--fail-on`` threshold
was met, ``2`` usage error, ``130`` interrupted.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import sys
from collections.abc import Sequence
from pathlib import Path as FsPath
from typing import TextIO

from bastion import __version__
from bastion.core import diff, engine
from bastion.core.graph import terminal_predicate_for
from bastion.core.models import Finding, Path, Priority, Report
from bastion.emitters.html_emitter import render_html
from bastion.emitters.json_emitter import headline_sentence, render_json
from bastion.emitters.sarif_emitter import render_sarif
from bastion.rules import catalog
from bastion.rules.context import AnalysisOptions

EXIT_OK = 0
EXIT_GATE = 1
EXIT_USAGE = 2
EXIT_INTERRUPT = 130

DEFAULT_OUT_DIR = "bastion-report"
FORMATS = ("json", "html", "sarif", "all")


# --------------------------------------------------------------------------
# Terminal presentation
# --------------------------------------------------------------------------


class Style:
    """ANSI styling that disables itself when it would be noise."""

    def __init__(self, stream: TextIO, enabled: bool | None = None) -> None:
        if enabled is None:
            enabled = (
                hasattr(stream, "isatty")
                and stream.isatty()
                and os.environ.get("NO_COLOR") is None
                and os.environ.get("TERM") != "dumb"
            )
        self.enabled = bool(enabled)

    def _wrap(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.enabled else text

    def bold(self, text: str) -> str:
        return self._wrap("1", text)

    def dim(self, text: str) -> str:
        return self._wrap("2", text)

    def red(self, text: str) -> str:
        return self._wrap("31", text)

    def green(self, text: str) -> str:
        return self._wrap("32", text)

    def yellow(self, text: str) -> str:
        return self._wrap("33", text)

    def blue(self, text: str) -> str:
        return self._wrap("34", text)

    def magenta(self, text: str) -> str:
        return self._wrap("35", text)

    def priority(self, priority: Priority) -> str:
        text = priority.value
        return {
            Priority.P0: self.magenta,
            Priority.P1: self.red,
            Priority.P2: self.yellow,
            Priority.P3: self.dim,
        }[priority](text)


def _print_path(path: Path, style: Style, out: TextIO) -> None:
    """Render one chain the way a person would explain it out loud."""
    out.write(
        f"\n{style.bold(path.source.label())} "
        f"{style.dim('->')} {style.bold(path.terminal.label())}  "
        f"{style.dim(f'[{path.length} step(s), {path.confidence.value.lower()} confidence]')}\n"
    )
    for index, edge in enumerate(path.edges, start=1):
        out.write(
            f"  {style.bold(str(index) + '.')} {style.blue(edge.edge_type.value)} "
            f"{style.dim('->')} {edge.target.label()}\n"
        )
        for line in _wrap(edge.justification, 92):
            out.write(f"     {line}\n")
        out.write(
            f"     {style.dim('evidence: ' + edge.evidence.location() + '  ' + edge.evidence.resource_ref)}\n"
        )


def _wrap(text: str, width: int) -> list[str]:
    words = text.split()
    lines: list[str] = []
    current = ""
    for word in words:
        if current and len(current) + 1 + len(word) > width:
            lines.append(current)
            current = word
        else:
            current = f"{current} {word}".strip()
    if current:
        lines.append(current)
    return lines


def _print_summary(report: Report, style: Style, out: TextIO) -> None:
    counts = report.counts_by_priority()
    critical = report.critical_paths()
    out.write(f"\n{style.bold('Bastion')} {report.version}  target: {report.target}\n")
    out.write(
        style.dim(
            f"{report.stats.files_scanned} file(s), {report.stats.documents_parsed} document(s), "
            f"{report.stats.nodes} graph nodes, {report.stats.edges} edges\n"
        )
    )
    score = report.posture_score
    colour = style.green if score >= 80 else (style.yellow if score >= 50 else style.red)
    out.write(f"\nPosture score: {colour(style.bold(str(score) + '/100'))}\n")
    out.write(f"{style.bold(headline_sentence(report))}\n")
    out.write(
        "\nFindings: "
        + "  ".join(f"{style.priority(Priority(p))} {counts[p]}" for p in ("P0", "P1", "P2", "P3"))
        + f"   critical paths: {style.bold(str(len(critical)))}\n"
    )


def _print_findings(report: Report, style: Style, out: TextIO, limit: int = 15) -> None:
    if not report.findings:
        out.write(f"\n{style.green('No findings.')}\n")
        return
    out.write(f"\n{style.bold('Top findings')}\n")
    for finding in report.findings[:limit]:
        on_path = ""
        if finding.path_context.on_path:
            marker = "cross-linked" if finding.path_context.cross_linked else "on path"
            on_path = style.red(
                f"  [{marker}: {finding.path_context.shortest_path_length} step(s) to "
                f"{finding.path_context.terminal_label}]"
            )
        namespace = finding.resource_namespace or "cluster"
        out.write(
            f"  {style.priority(finding.priority)} {style.bold(finding.rule_id)} "
            f"{finding.resource_kind} {namespace}/{finding.resource_name}"
            f"{on_path}\n"
            f"     {style.dim(finding.evidence.location())}  {finding.title}\n"
        )
    if len(report.findings) > limit:
        out.write(style.dim(f"  ... and {len(report.findings) - limit} more (see the report)\n"))


# --------------------------------------------------------------------------
# Argument parsing
# --------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bastion",
        description=(
            "Kubernetes RBAC and pod-security attack-path analyzer. Reads manifests and "
            "cluster exports from disk; never contacts a cluster."
        ),
        epilog=(
            "Bastion reports escalation paths. It never walks them. "
            "A clean scan is evidence, not proof."
        ),
    )
    parser.add_argument("--version", action="version", version=f"bastion {__version__}")
    subparsers = parser.add_subparsers(dest="command")

    scan = subparsers.add_parser(
        "scan", help="analyse a manifest tree and write a report", description="Analyse manifests."
    )
    scan.add_argument("path", nargs="?", default=".", help="file or directory to scan (default: .)")
    scan.add_argument("--format", choices=FORMATS, default="html", help="output format")
    scan.add_argument("--out", default=DEFAULT_OUT_DIR, help=f"output directory (default: {DEFAULT_OUT_DIR})")
    scan.add_argument(
        "--fail-on",
        choices=[p.value for p in Priority],
        default=None,
        help="exit 1 when a finding at or above this priority exists",
    )
    scan.add_argument("--max-depth", type=int, default=6, help="path search depth (default: 6)")
    _add_common_analysis_flags(scan)
    scan.add_argument("--quiet", action="store_true", help="only print errors and the gate result")
    scan.add_argument(
        "--no-gitignore", action="store_true", help="do not honour .gitignore when discovering files"
    )
    scan.add_argument(
        "--stdout",
        action="store_true",
        help="write the report to stdout instead of files (single format only)",
    )

    paths = subparsers.add_parser(
        "paths",
        help="show how a subject reaches a high-value terminal",
        description="Answer 'how does this identity reach cluster-admin?'",
    )
    paths.add_argument("path", nargs="?", default=".", help="file or directory to scan (default: .)")
    paths.add_argument(
        "--from",
        dest="source",
        default=None,
        help="subject to start from, e.g. 'ci-runner', 'build/ci-runner' or a full node id",
    )
    paths.add_argument(
        "--to",
        dest="terminal",
        default="cluster-admin",
        help="terminal: cluster-admin, node, secrets or any (default: cluster-admin)",
    )
    paths.add_argument("--max-depth", type=int, default=6, help="path search depth (default: 6)")
    paths.add_argument(
        "--alternates", type=int, default=2, help="alternate paths per terminal (default: 2)"
    )
    paths.add_argument("--json", action="store_true", help="emit the paths as JSON")
    _add_common_analysis_flags(paths)

    diff = subparsers.add_parser(
        "diff",
        help="compare two manifest trees and report newly introduced paths",
        description=(
            "Answer the question a reviewer actually has: does this change create a new "
            "route to cluster-admin? Compare the base branch against the pull request."
        ),
    )
    diff.add_argument("baseline", help="the manifest tree as it is today (e.g. the base branch)")
    diff.add_argument("candidate", help="the manifest tree as it would be (e.g. the PR)")
    diff.add_argument("--max-depth", type=int, default=6, help="path search depth (default: 6)")
    diff.add_argument("--json", action="store_true", help="emit the diff as JSON")
    diff.add_argument(
        "--fail-on-new",
        choices=[p.value for p in Priority],
        default=None,
        help="exit 1 when the change introduces a finding at or above this priority",
    )
    diff.add_argument(
        "--fail-on-new-path",
        action="store_true",
        help="exit 1 when the change introduces any new path to a critical terminal",
    )
    _add_common_analysis_flags(diff)

    rules = subparsers.add_parser("rules", help="print the rule catalog")
    rules.add_argument(
        "action", nargs="?", choices=["list"], default="list", help="only 'list' is supported"
    )
    rules.add_argument("--json", action="store_true", help="emit the catalog as JSON")

    subparsers.add_parser("version", help="print the version")
    return parser


def _add_common_analysis_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--namespace",
        action="append",
        default=[],
        metavar="NS",
        help="restrict analysis to this namespace (repeatable)",
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--ignore-system",
        dest="ignore_system",
        action="store_true",
        default=True,
        help="skip system: subjects and roles (default)",
    )
    group.add_argument(
        "--no-ignore-system",
        dest="ignore_system",
        action="store_false",
        help="include system: subjects and roles",
    )


def _analysis_options(args: argparse.Namespace) -> AnalysisOptions:
    return AnalysisOptions(
        include_system=not getattr(args, "ignore_system", True),
        namespaces=tuple(sorted(set(getattr(args, "namespace", []) or []))),
        max_depth=max(1, getattr(args, "max_depth", 6)),
        alternates=max(0, getattr(args, "alternates", 2)),
    )


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------


def cmd_scan(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    target = FsPath(args.path)
    if not target.exists():
        err.write(f"bastion: scan path does not exist: {target}\n")
        return EXIT_USAGE

    style = Style(out)
    result = engine.scan(
        engine.ScanOptions(
            target=target,
            analysis=_analysis_options(args),
            respect_gitignore=not args.no_gitignore,
        )
    )
    report = result.report

    formats = ("json", "html", "sarif") if args.format == "all" else (args.format,)

    if args.stdout:
        if len(formats) != 1:
            err.write("bastion: --stdout requires a single --format (not 'all')\n")
            return EXIT_USAGE
        out.write(_render(formats[0], report))
    else:
        out_dir = FsPath(args.out)
        out_dir.mkdir(parents=True, exist_ok=True)
        written = []
        for fmt in formats:
            destination = out_dir / f"bastion-report.{_suffix(fmt)}"
            destination.write_text(_render(fmt, report), encoding="utf-8")
            written.append(destination)
        if not args.quiet:
            _print_summary(report, style, out)
            _print_top_paths(report, style, out)
            _print_findings(report, style, out)
            for warning in report.warnings:
                out.write(style.yellow(f"warning: {warning}\n"))
            out.write("\nWrote:\n")
            for destination in written:
                out.write(f"  {destination}\n")

    return _gate(report, args.fail_on, style, out, err, quiet=args.quiet)


def _print_top_paths(report: Report, style: Style, out: TextIO, limit: int = 3) -> None:
    critical = report.critical_paths()
    if not critical:
        return
    out.write(f"\n{style.bold('Escalation paths')} (showing {min(limit, len(critical))} of {len(critical)})\n")
    for path in critical[:limit]:
        _print_path(path, style, out)


def _suffix(fmt: str) -> str:
    return {"json": "json", "html": "html", "sarif": "sarif.json"}[fmt]


def _render(fmt: str, report: Report) -> str:
    return {"json": render_json, "html": render_html, "sarif": render_sarif}[fmt](report)


def _gate(
    report: Report,
    fail_on: str | None,
    style: Style,
    out: TextIO,
    err: TextIO,
    quiet: bool = False,
) -> int:
    if not fail_on:
        return EXIT_OK
    threshold = Priority(fail_on)
    tripping: list[Finding] = [f for f in report.findings if f.priority.rank <= threshold.rank]
    if not tripping:
        if not quiet:
            out.write(style.green(f"\nGate passed: no findings at or above {threshold.value}.\n"))
        return EXIT_OK
    err.write(
        style.red(
            f"\nGate failed: {len(tripping)} finding(s) at or above {threshold.value}.\n"
        )
    )
    for finding in tripping[:10]:
        namespace = finding.resource_namespace or "cluster"
        err.write(
            f"  {finding.priority.value} {finding.rule_id} {finding.resource_kind} "
            f"{namespace}/{finding.resource_name}  {finding.evidence.location()}\n"
        )
    if len(tripping) > 10:
        err.write(f"  ... and {len(tripping) - 10} more\n")
    return EXIT_GATE


def cmd_paths(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    target = FsPath(args.path)
    if not target.exists():
        err.write(f"bastion: scan path does not exist: {target}\n")
        return EXIT_USAGE
    try:
        predicate = terminal_predicate_for(args.terminal)
    except ValueError as exc:
        err.write(f"bastion: {exc}\n")
        return EXIT_USAGE

    style = Style(out)
    result = engine.scan(
        engine.ScanOptions(target=target, analysis=_analysis_options(args))
    )
    paths = engine.query_paths(
        result,
        source=args.source,
        terminal=predicate,
        max_depth=args.max_depth,
        alternates=args.alternates,
    )

    if args.json:
        import json as _json

        out.write(
            _json.dumps(
                {
                    "target": result.report.target,
                    "from": args.source,
                    "to": args.terminal,
                    "maxDepth": args.max_depth,
                    "pathCount": len(paths),
                    "paths": [p.to_dict() for p in paths],
                },
                indent=2,
                ensure_ascii=False,
            )
            + "\n"
        )
        return EXIT_OK

    if not paths:
        subject = args.source or "any subject"
        out.write(
            f"\nNo path from {style.bold(subject)} to {style.bold(args.terminal)} within "
            f"{args.max_depth} steps in the scanned manifests.\n"
        )
        if args.source and not _subject_exists(result, args.source):
            out.write(
                style.yellow(
                    f"note: no subject matching '{args.source}' is present in the scan. "
                    "Known subjects:\n"
                )
            )
            for node in result.context.source_subjects()[:20]:
                out.write(f"  {node.label()}\n")
        out.write(
            style.dim(
                "\nThis is evidence, not proof: RBAC that exists in the cluster but not in "
                "these manifests is invisible to Bastion.\n"
            )
        )
        return EXIT_OK

    out.write(
        f"\n{style.bold(str(len(paths)))} path(s) to {style.bold(args.terminal)} "
        f"within {args.max_depth} steps:\n"
    )
    for path in paths:
        _print_path(path, style, out)
    return EXIT_OK


def _subject_exists(result: engine.ScanResult, query: str) -> bool:
    return any(
        engine._matches_subject(node, query) for node in result.context.source_subjects()
    )


def cmd_diff(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    baseline_path = FsPath(args.baseline)
    candidate_path = FsPath(args.candidate)
    for label, path in (("baseline", baseline_path), ("candidate", candidate_path)):
        if not path.exists():
            err.write(f"bastion: {label} path does not exist: {path}\n")
            return EXIT_USAGE

    style = Style(out)
    options = _analysis_options(args)
    baseline = engine.scan(engine.ScanOptions(target=baseline_path, analysis=options)).report
    candidate = engine.scan(engine.ScanOptions(target=candidate_path, analysis=options)).report
    result = diff.compare(baseline, candidate)

    if args.json:
        import json as _json

        out.write(_json.dumps(result.to_dict(), indent=2, ensure_ascii=False) + "\n")
    else:
        _print_diff(result, style, out)

    if args.fail_on_new_path and result.introduced_critical_paths:
        err.write(
            style.red(
                f"\nGate failed: {len(result.introduced_critical_paths)} new escalation "
                "path(s) to a critical terminal.\n"
            )
        )
        return EXIT_GATE
    if args.fail_on_new:
        threshold = Priority(args.fail_on_new)
        tripping = [
            f for f in result.introduced_findings if f.priority.rank <= threshold.rank
        ]
        if tripping:
            err.write(
                style.red(
                    f"\nGate failed: {len(tripping)} new finding(s) at or above "
                    f"{threshold.value}.\n"
                )
            )
            for finding in tripping[:10]:
                namespace = finding.resource_namespace or "cluster"
                err.write(
                    f"  {finding.priority.value} {finding.rule_id} {finding.resource_kind} "
                    f"{namespace}/{finding.resource_name}  {finding.evidence.location()}\n"
                )
            return EXIT_GATE
    return EXIT_OK


def _print_diff(result: diff.DiffReport, style: Style, out: TextIO) -> None:
    out.write(
        f"\n{style.bold('Bastion diff')}  {result.baseline_target} -> {result.candidate_target}\n"
    )
    delta = result.score_delta
    if delta > 0:
        rendered = style.green(f"+{delta}")
    elif delta < 0:
        rendered = style.red(str(delta))
    else:
        rendered = style.dim("no change")
    out.write(
        f"Posture score: {result.baseline_score} -> {result.candidate_score}  ({rendered})\n"
    )
    out.write(f"\n{style.bold(result.headline())}\n")

    if result.introduced_paths:
        out.write(
            f"\n{style.red(style.bold('Introduced paths'))} "
            f"({len(result.introduced_paths)})\n"
        )
        for path in result.introduced_paths:
            _print_path(path, style, out)
    if result.introduced_findings:
        out.write(
            f"\n{style.bold('Introduced findings')} ({len(result.introduced_findings)})\n"
        )
        for finding in result.introduced_findings[:15]:
            namespace = finding.resource_namespace or "cluster"
            out.write(
                f"  {style.priority(finding.priority)} {style.bold(finding.rule_id)} "
                f"{finding.resource_kind} {namespace}/{finding.resource_name}\n"
                f"     {style.dim(finding.evidence.location())}  {finding.title}\n"
            )
    if result.resolved_paths or result.resolved_findings:
        out.write(
            f"\n{style.green('Resolved')}: {len(result.resolved_paths)} path(s), "
            f"{len(result.resolved_findings)} finding(s)\n"
        )
    out.write(
        style.dim(
            f"\nUnchanged: {result.unchanged_path_count} path(s), "
            f"{result.unchanged_finding_count} finding(s)\n"
        )
    )


def cmd_rules(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    if args.json:
        import json as _json

        out.write(
            _json.dumps(
                [
                    {
                        "id": spec.id,
                        "family": spec.family,
                        "title": spec.title,
                        "description": spec.description,
                        "severity": spec.severity.value,
                        "confidence": spec.confidence.value,
                        "remediation": spec.remediation,
                        "falsePositiveNote": spec.false_positive_note,
                    }
                    for spec in catalog.ALL_RULES
                ],
                indent=2,
                ensure_ascii=False,
            )
            + "\n"
        )
        return EXIT_OK

    style = Style(out)
    out.write(f"\n{style.bold('Bastion rule catalog')} ({len(catalog.ALL_RULES)} rules)\n")
    for family, specs in catalog.rules_by_family().items():
        out.write(f"\n{style.bold(catalog.FAMILY_TITLES.get(family, family))}\n")
        for spec in specs:
            out.write(
                f"\n  {style.bold(spec.id)}  {spec.title}\n"
                f"     {style.dim(f'severity {spec.severity.value} | confidence {spec.confidence.value}')}\n"
            )
            for line in _wrap(spec.description, 88):
                out.write(f"     {line}\n")
            out.write(f"     {style.yellow('False positives:')}\n")
            for line in _wrap(spec.false_positive_note, 88):
                out.write(f"       {line}\n")
            out.write(f"     {style.green('Fix:')}\n")
            for line in _wrap(spec.remediation, 88):
                out.write(f"       {line}\n")
    out.write("\n")
    return EXIT_OK


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------


def _tolerate_narrow_encoding(stream: TextIO) -> None:
    """Never let a legacy console encoding turn a report into a crash.

    Bastion's own output is ASCII, but resource names come from the user's
    manifests and can be anything. On a cp1252 console an unencodable name would
    otherwise raise UnicodeEncodeError halfway through a report.
    """
    reconfigure = getattr(stream, "reconfigure", None)
    if reconfigure is None:
        return
    with contextlib.suppress(ValueError, OSError):  # non-reconfigurable stream
        reconfigure(errors="replace")


def main(
    argv: Sequence[str] | None = None,
    out: TextIO | None = None,
    err: TextIO | None = None,
) -> int:
    out = out if out is not None else sys.stdout
    err = err if err is not None else sys.stderr
    _tolerate_narrow_encoding(out)
    _tolerate_narrow_encoding(err)
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.command is None:
        parser.print_help(out)
        return EXIT_USAGE

    try:
        if args.command == "scan":
            return cmd_scan(args, out, err)
        if args.command == "paths":
            return cmd_paths(args, out, err)
        if args.command == "diff":
            return cmd_diff(args, out, err)
        if args.command == "rules":
            return cmd_rules(args, out, err)
        if args.command == "version":
            out.write(f"bastion {__version__}\n")
            return EXIT_OK
    except KeyboardInterrupt:  # pragma: no cover - interactive only
        err.write("\nbastion: interrupted\n")
        return EXIT_INTERRUPT
    except BrokenPipeError:  # pragma: no cover - piping into head, etc.
        return EXIT_OK

    parser.print_help(out)
    return EXIT_USAGE


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
