from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

from rattle_audit.audit import audit_paths, load_config, parse_allow_spec
from rattle_audit.model import AuditConfig, AuditReport


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rattle-audit",
        description=(
            "Audit Rattle (.rt), AnTT (.antt), Bazel BUILD, and .verdict.axioms files "
            "for soundness escapes, FFI/logic axioms, proof holes, and missing test targets."
        ),
    )
    parser.add_argument(
        "paths",
        nargs="*",
        default=["."],
        help="Files or directories to audit (default: current directory).",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help=(
            "Path to a TOML config file "
            "(auto-discovers `.rattle-audit.toml` in a single target directory)."
        ),
    )
    parser.add_argument(
        "--no-config",
        action="store_true",
        help="Ignore any `.rattle-audit.toml` file in the target directory.",
    )
    parser.add_argument(
        "--allow",
        action="append",
        default=[],
        metavar="RULE[:SUBJECT[@PATH]]",
        help="Allowlist a known trust boundary or escape (repeatable).",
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
        "--check-contracts",
        action="store_true",
        help="Warn on public `.rt` functions lacking `requires`/`ensures`/`io`/`#[never_panics]`.",
    )
    parser.add_argument(
        "--check-unsafe-blocks",
        action="store_true",
        help="Report logic-verified `unsafe` blocks/items in `.rt` files as info diagnostics.",
    )
    parser.add_argument(
        "--include-info",
        action="store_true",
        help="Include info-level diagnostics in output.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Treat warnings (such as missing `rattle_test` or `asm fn`) as blocking failures.",
    )
    parser.add_argument(
        "--no-fail-on-stale-allow",
        action="store_true",
        help="Downgrade stale allowlist entries from error to warning.",
    )
    parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    return parser


def _resolve_config_path(
    explicit: Path | None, no_config: bool, targets: tuple[Path, ...]
) -> Path | None:
    if no_config:
        return None
    if explicit is not None:
        return explicit
    if len(targets) == 1 and targets[0].is_dir():
        candidate = targets[0] / ".rattle-audit.toml"
        if candidate.is_file():
            return candidate
    return None


def format_text_report(report: AuditReport, *, include_info: bool = False) -> str:
    """Render an AuditReport as compact, human-readable diagnostics."""
    lines: list[str] = []
    visible = report.active_findings(include_info=include_info)
    for finding in visible:
        loc = f"{finding.path}:{finding.line}:{finding.col}"
        lines.append(
            f"{loc}: {finding.severity.value} [{finding.rule}] ({finding.category.value}): "
            f"{finding.message}"
        )
        if finding.snippet:
            lines.append(f"  | {finding.snippet}")

    counts = report.counts()
    summary = (
        f"rattle-audit: scanned {counts['scanned_files']} files, "
        f"{counts['errors']} error(s), {counts['warnings']} warning(s), "
        f"{counts['suppressed']} allowed"
    )
    if counts["stale_allows"]:
        summary += f", {counts['stale_allows']} stale allow(s)"
    lines.append(summary)
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the rattle-audit CLI and return a POSIX exit status."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    target_paths = tuple(Path(p) for p in args.paths)

    try:
        config_path = _resolve_config_path(args.config, args.no_config, target_paths)
        cfg = load_config(config_path) if config_path is not None else AuditConfig()
        cli_allows = tuple(parse_allow_spec(spec) for spec in args.allow)
        cfg = replace(
            cfg,
            allow=(*cfg.allow, *cli_allows),
            exclude=(*cfg.exclude, *args.exclude),
            check_contracts=cfg.check_contracts or args.check_contracts,
            check_unsafe_blocks=cfg.check_unsafe_blocks or args.check_unsafe_blocks,
            strict=cfg.strict or args.strict,
            fail_on_stale_allow=False if args.no_fail_on_stale_allow else cfg.fail_on_stale_allow,
            verdict_axioms_paths=tuple(args.verdict_axioms),
        )
        anchor = config_path.parent if config_path is not None else None
        report = audit_paths(target_paths, cfg, anchor_root=anchor)
    except (OSError, ValueError) as exc:
        print(f"rattle-audit: error: {exc}", file=sys.stderr)
        return 2

    include_info = args.include_info or cfg.check_unsafe_blocks
    if args.as_json:
        print(json.dumps(report.to_dict(include_info=include_info), indent=2))
    else:
        print(format_text_report(report, include_info=include_info))

    return 1 if report.has_blocking(strict=cfg.strict) else 0


if __name__ == "__main__":
    raise SystemExit(main())
