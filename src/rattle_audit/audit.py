from __future__ import annotations

import os
import tomllib
from dataclasses import replace
from fnmatch import fnmatchcase
from pathlib import Path

from rattle_audit.antt_scan import scan_antt_file, scan_verdict_axioms_file
from rattle_audit.bazel_scan import BazelScanResult, scan_bazel_file
from rattle_audit.model import AllowRule, AuditConfig, AuditReport, Category, Finding, Severity
from rattle_audit.rattle_scan import scan_rattle_file

_BUILD_FILENAMES = frozenset({"BUILD", "BUILD.bazel"})


def parse_allow_spec(spec: str) -> AllowRule:
    """Parse CLI allow syntax `RULE`, `RULE:SUBJECT`, or `RULE:SUBJECT@PATH`."""
    raw = spec.strip()
    if not raw:
        raise ValueError("Allow rule specification must not be empty.")
    if ":" not in raw:
        return AllowRule(rule=raw)
    rule, rest = raw.split(":", 1)
    if not rule:
        raise ValueError(f"Missing rule name in allow spec `{spec}`.")
    if "@" in rest:
        subject, path = rest.rsplit("@", 1)
        return AllowRule(rule=rule, subject=subject or "*", path=path or "*")
    return AllowRule(rule=rule, subject=rest or "*")


def load_config(path: Path) -> AuditConfig:
    """Load an AuditConfig from a TOML configuration file."""
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Config file {path} must be a TOML table.")

    defaults = AuditConfig()
    allow_entries = data.get("allow", [])
    if not isinstance(allow_entries, list):
        raise ValueError("`allow` must be an array of tables.")
    allows: list[AllowRule] = []
    for entry in allow_entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("rule"), str):
            raise ValueError("Each `[[allow]]` entry must define a string `rule`.")
        subject = entry.get("subject", "*")
        path_glob = entry.get("path", "*")
        reason = entry.get("reason", "")
        if (
            not isinstance(subject, str)
            or not isinstance(path_glob, str)
            or not isinstance(reason, str)
        ):
            raise ValueError("`subject`, `path`, and `reason` in `[[allow]]` must be strings.")
        allows.append(AllowRule(rule=entry["rule"], subject=subject, path=path_glob, reason=reason))

    exclude_raw = data.get("exclude")
    if exclude_raw is None:
        exclude = defaults.exclude
    elif isinstance(exclude_raw, list) and all(isinstance(x, str) for x in exclude_raw):
        exclude = tuple(exclude_raw)
    else:
        raise ValueError("`exclude` must be a list of glob strings.")

    def _bool_opt(key: str, default: bool) -> bool:
        val = data.get(key, default)
        if not isinstance(val, bool):
            raise ValueError(f"`{key}` must be a boolean.")
        return val

    return AuditConfig(
        allow=tuple(allows),
        exclude=exclude,
        check_contracts=_bool_opt("check_contracts", defaults.check_contracts),
        check_unsafe_blocks=_bool_opt("check_unsafe_blocks", defaults.check_unsafe_blocks),
        strict=_bool_opt("strict", defaults.strict),
        fail_on_stale_allow=_bool_opt("fail_on_stale_allow", defaults.fail_on_stale_allow),
    )


def _is_excluded(rel_posix: str, name: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatchcase(name, pat) or fnmatchcase(rel_posix, pat) for pat in patterns)


def _display_path(file_path: Path, base_root: Path) -> str:
    try:
        return file_path.relative_to(base_root).as_posix()
    except ValueError:
        return file_path.as_posix()


def _is_scannable_file(path: Path) -> bool:
    name = path.name
    return (
        name in _BUILD_FILENAMES
        or name.endswith(".rt")
        or name.endswith(".antt")
        or name.endswith(".verdict.axioms")
    )


def _resolve_display_base(resolved_roots: tuple[Path, ...]) -> Path | None:
    if len(resolved_roots) <= 1:
        return None
    base_dirs = [r if r.is_dir() else r.parent for r in resolved_roots]
    try:
        common = Path(os.path.commonpath(base_dirs))
    except ValueError:
        return None
    if common in base_dirs:
        return common.parent if common.parent != common else common
    return common


def _collect_files(roots: tuple[Path, ...], exclude: tuple[str, ...]) -> list[tuple[Path, Path]]:
    resolved_roots = tuple(raw.resolve() for raw in roots)
    shared_base = _resolve_display_base(resolved_roots)
    collected: list[tuple[Path, Path]] = []
    seen: set[Path] = set()

    for raw_root, root in zip(roots, resolved_roots, strict=True):
        if root.is_file():
            if root not in seen and _is_scannable_file(root):
                seen.add(root)
                collected.append((root, shared_base or root.parent))
            continue

        if not root.is_dir():
            raise FileNotFoundError(f"Path does not exist: {raw_root}")

        display_root = shared_base or root
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            current_dir = Path(dirpath)
            rel_dir = current_dir.relative_to(root)
            kept_dirs: list[str] = []
            for dname in sorted(dirnames):
                rel_posix = (rel_dir / dname).as_posix() if str(rel_dir) != "." else dname
                if not _is_excluded(rel_posix, dname, exclude):
                    kept_dirs.append(dname)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                fpath = current_dir / fname
                if fpath.is_symlink():
                    continue
                rel_posix = (rel_dir / fname).as_posix() if str(rel_dir) != "." else fname
                if _is_excluded(rel_posix, fname, exclude):
                    continue
                if fpath not in seen and _is_scannable_file(fpath):
                    seen.add(fpath)
                    collected.append((fpath, display_root))

    collected.sort(key=lambda pair: _display_path(pair[0], pair[1]))
    return collected


def _check_missing_tests(
    bazel_by_pkg: dict[Path, tuple[str, BazelScanResult]],
    tests_by_src_file: dict[Path, tuple[str, int, int]],
) -> list[Finding]:
    findings: list[Finding] = []
    for pkg_dir, (build_display, result) in sorted(bazel_by_pkg.items()):
        if not result.crates or result.tested_crates:
            continue
        src_dir = pkg_dir / "src"
        matching_tests: list[tuple[str, int, int]] = []
        for rt_path, test_info in sorted(tests_by_src_file.items()):
            try:
                rt_path.relative_to(src_dir)
            except ValueError:
                continue
            matching_tests.append(test_info)
        if not matching_tests:
            continue

        sample_path, sample_line, _ = matching_tests[0]
        for crate in result.crates:
            findings.append(
                Finding(
                    rule="bazel.missing_test_target",
                    severity=Severity.WARNING,
                    category=Category.TEST_COVERAGE,
                    path=build_display,
                    line=crate.line,
                    col=crate.col,
                    subject=crate.name,
                    message=(
                        f"Target `{crate.name}` has `#[test]` functions (e.g. "
                        f"`{sample_path}:{sample_line}`) but no `rattle_test` target; "
                        "Rattle builds do not run unit tests automatically."
                    ),
                )
            )
    return findings


def audit_paths(paths: tuple[Path, ...], config: AuditConfig | None = None) -> AuditReport:
    """Audit Rattle, AnTT, Bazel, and verdict axiom files under the given paths."""
    cfg = config or AuditConfig()
    files = _collect_files(paths, cfg.exclude)

    raw_findings: list[Finding] = []
    bazel_by_pkg: dict[Path, tuple[str, BazelScanResult]] = {}
    tests_by_src_file: dict[Path, tuple[str, int, int]] = {}
    scanned_paths: set[Path] = set()

    for fpath, base_root in files:
        scanned_paths.add(fpath)
        display = _display_path(fpath, base_root)
        name = fpath.name
        if name in _BUILD_FILENAMES:
            bazel_res = scan_bazel_file(fpath, display)
            raw_findings.extend(bazel_res.findings)
            bazel_by_pkg[fpath.parent] = (display, bazel_res)
        elif name.endswith(".rt"):
            rt_res = scan_rattle_file(
                fpath,
                display,
                check_contracts=cfg.check_contracts,
                check_unsafe_blocks=cfg.check_unsafe_blocks,
            )
            raw_findings.extend(rt_res.findings)
            if rt_res.first_test_loc is not None:
                tests_by_src_file[fpath] = (
                    display,
                    rt_res.first_test_loc[0],
                    rt_res.first_test_loc[1],
                )
        elif name.endswith(".antt"):
            raw_findings.extend(scan_antt_file(fpath, display))
        elif name.endswith(".verdict.axioms"):
            raw_findings.extend(scan_verdict_axioms_file(fpath, display))

    for extra_verdict in cfg.verdict_axioms_paths:
        resolved = extra_verdict.resolve()
        if not resolved.is_file():
            raise FileNotFoundError(f"Verdict axioms file does not exist: {extra_verdict}")
        if resolved not in scanned_paths:
            scanned_paths.add(resolved)
            raw_findings.extend(scan_verdict_axioms_file(resolved, extra_verdict.as_posix()))

    raw_findings.extend(_check_missing_tests(bazel_by_pkg, tests_by_src_file))

    matched_allows: set[int] = set()
    active: list[Finding] = []
    suppressed: list[Finding] = []

    for finding in raw_findings:
        matched_idx: int | None = None
        for idx, rule in enumerate(cfg.allow):
            if rule.matches(finding):
                matched_idx = idx
                matched_allows.add(idx)
                break
        if matched_idx is not None:
            suppressed.append(replace(finding, allowed_by=cfg.allow[matched_idx].label()))
        else:
            active.append(finding)

    stale_allows: list[AllowRule] = []
    for idx, rule in enumerate(cfg.allow):
        if idx not in matched_allows:
            stale_allows.append(rule)
            active.append(
                Finding(
                    rule="config.stale_allow",
                    severity=Severity.ERROR if cfg.fail_on_stale_allow else Severity.WARNING,
                    category=Category.CONFIG,
                    path="<config>",
                    line=1,
                    col=1,
                    subject=rule.label(),
                    message=(
                        f"Allowlist entry `{rule.label()}` matched zero findings; "
                        "remove stale soundness exceptions."
                    ),
                )
            )

    active.sort(key=lambda item: item.sort_key())
    suppressed.sort(key=lambda item: item.sort_key())

    return AuditReport(
        scanned_files=len(scanned_paths),
        findings=tuple(active),
        suppressed=tuple(suppressed),
        stale_allows=tuple(stale_allows),
    )
