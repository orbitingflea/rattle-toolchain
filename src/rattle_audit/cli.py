from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from rattle_audit.audit import DEFAULT_EXCLUDES, AuditReport, audit_paths, parse_allow_spec


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rattle-audit",
        description=(
            "Audit Rattle BUILD, .rt, .antt, and .verdict.axioms files for soundness "
            "escapes, declared axioms, foreign FFI, and missing rattle_test targets."
        ),
    )
    parser.add_argument(
        "paths",
        nargs="*",
        default=["."],
        help="Files or directories to audit (default: current directory).",
    )
    parser.add_argument(
        "--allow",
        action="append",
        default=[],
        metavar="RULE[:SUBJECT[@PATH]]",
        help="Allowlist a known axiom or trust boundary (repeatable).",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="Additional directory or file glob to exclude (repeatable).",
    )
    parser.add_argument(
        "--verdict-axioms",
        action="append",
        default=[],
        type=Path,
        metavar="FILE",
        help="Explicit compiler-generated `.verdict.axioms` file to audit (repeatable).",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Treat warnings (such as missing `rattle_test`) as failures.",
    )
    parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    return parser


def _format_text(report: AuditReport) -> str:
    lines = [f"{f.path}:{f.line}: {f.severity} [{f.rule}]: {f.message}" for f in report.findings]
    errors = sum(1 for f in report.findings if f.severity == "error")
    warnings = sum(1 for f in report.findings if f.severity == "warning")
    lines.append(
        f"rattle-audit: scanned {report.scanned_files} files, "
        f"{errors} error(s), {warnings} warning(s), {len(report.suppressed)} allowed"
    )
    return "\n".join(lines) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for `rattle-audit`."""
    args = _build_parser().parse_args(argv)
    try:
        allows = tuple(parse_allow_spec(spec) for spec in args.allow)
        report = audit_paths(
            tuple(Path(p) for p in args.paths),
            allows=allows,
            exclude=(*DEFAULT_EXCLUDES, *args.exclude),
            verdict_files=tuple(args.verdict_axioms),
        )
    except (FileNotFoundError, OSError, ValueError) as exc:
        sys.stderr.write(f"rattle-audit: error: {exc}\n")
        return 2

    if args.as_json:
        sys.stdout.write(json.dumps(report.to_dict(), indent=2) + "\n")
    else:
        sys.stdout.write(_format_text(report))
    return report.exit_code(strict=args.strict)
