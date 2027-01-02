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
_CONFIG_KEYS = frozenset(
    {
        "allow",
        "exclude",
        "check_contracts",
        "check_unsafe_blocks",
        "strict",
        "fail_on_stale_allow",
    }
)
_ALLOW_KEYS = frozenset({"rule", "subject", "path", "reason"})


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

    unknown_top = sorted(set(data) - _CONFIG_KEYS)
    if unknown_top:
        raise ValueError(f"Unknown config key(s) in {path}: {', '.join(unknown_top)}")

    defaults = AuditConfig()
    allow_entries = data.get("allow", [])
    if not isinstance(allow_entries, list):
        raise ValueError("`allow` must be an array of tables.")
    allows: list[AllowRule] = []
    for entry in allow_entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("rule"), str):
            raise ValueError("Each `[[allow]]` entry must define a string `rule`.")
        unknown_allow = sorted(set(entry) - _ALLOW_KEYS)
        if unknown_allow:
            raise ValueError(f"Unknown `[[allow]]` key(s) in {path}: {', '.join(unknown_allow)}")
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
        exclude = (*defaults.exclude, *exclude_raw)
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
        or name.endswith(".bzl")
        or name.endswith(".rt")
        or name.endswith(".rs")
        or name.endswith(".antt")
        or name.endswith(".verdict.axioms")
    )


def _resolve_display_base(
    resolved_roots: tuple[Path, ...], anchor_root: Path | None
) -> Path | None:
    if anchor_root is not None:
        resolved_anchor = anchor_root.resolve()
        if all(r == resolved_anchor or resolved_anchor in r.parents for r in resolved_roots):
            return resolved_anchor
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


def _raise_walk_error(err: OSError) -> None:
    raise err


def _collect_files(
    roots: tuple[Path, ...],
    exclude: tuple[str, ...],
    anchor_root: Path | None = None,
) -> tuple[list[tuple[Path, Path]], set[Path]]:
    resolved_roots = tuple(raw.resolve() for raw in roots)
    shared_base = _resolve_display_base(resolved_roots, anchor_root)
    collected: list[tuple[Path, Path]] = []
    explicit_files: set[Path] = set()
    seen: set[Path] = set()

    for raw_root, root in zip(roots, resolved_roots, strict=True):
        if root.is_file():
            if not _is_scannable_file(root):
                raise ValueError(
                    f"Unsupported file type `{raw_root}`; expected .rt, .rs, .antt, "
                    "BUILD/BUILD.bazel, .bzl, or .verdict.axioms."
                )
            explicit_files.add(root)
            if root not in seen:
                seen.add(root)
                collected.append((root, shared_base or root.parent))
            continue

        if not root.is_dir():
            raise FileNotFoundError(f"Path does not exist: {raw_root}")

        display_root = shared_base or root
        for dirpath, dirnames, filenames in os.walk(
            root, followlinks=False, onerror=_raise_walk_error
        ):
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
    return (collected, explicit_files)


def _has_rt_ancestor(fpath: Path, stop_dir: Path, rt_dirs: set[Path]) -> bool:
    cur = fpath.parent
    while True:
        if cur in rt_dirs:
            return True
        if cur == stop_dir or cur.parent == cur:
            return False
        cur = cur.parent


def _is_rattle_rs_file(
    fpath: Path,
    base_root: Path,
    explicit_files: set[Path],
    bazel_by_pkg: dict[Path, tuple[str, Path, BazelScanResult]],
    rt_dirs: set[Path],
) -> bool:
    if fpath in explicit_files:
        return True
    cur = fpath.parent
    while True:
        if cur in bazel_by_pkg:
            res = bazel_by_pkg[cur][2]
            if fpath in res.rattle_src_files:
                return True
            if res.has_rattle_targets:
                return res.has_dynamic_rattle_srcs
            if res.has_unknown_bzl_load:
                return _has_rt_ancestor(fpath, cur, rt_dirs)
            return False
        if cur == base_root or cur.parent == cur:
            break
        cur = cur.parent
    return _has_rt_ancestor(fpath, base_root, rt_dirs)


def _workspace_root_for(pkg_dir: Path, scan_root: Path) -> Path:
    cur = pkg_dir
    while True:
        if (
            (cur / "MODULE.bazel").is_file()
            or (cur / "WORKSPACE").is_file()
            or (cur / "WORKSPACE.bazel").is_file()
        ):
            return cur
        if cur == scan_root or cur.parent == cur:
            return scan_root
        cur = cur.parent


def _check_missing_tests(
    bazel_by_pkg: dict[Path, tuple[str, Path, BazelScanResult]],
    tests_by_src_file: dict[Path, tuple[str, int, int]],
) -> list[Finding]:
    tested_by_pkg: dict[Path, set[str]] = {}
    for pkg_dir, (_, scan_root, result) in bazel_by_pkg.items():
        ws_root = _workspace_root_for(pkg_dir, scan_root)
        for ref in result.tested_crates:
            target_pkg = pkg_dir if ref.package is None else (ws_root / ref.package).resolve()
            tested_by_pkg.setdefault(target_pkg, set()).add(ref.name)

    findings: list[Finding] = []
    for pkg_dir, (build_display, _, result) in sorted(bazel_by_pkg.items()):
        if not result.crates:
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

        tested_names = tested_by_pkg.get(pkg_dir, set())
        sample_path, sample_line, _ = matching_tests[0]
        for crate in result.crates:
            if crate.name in tested_names:
                continue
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


def audit_paths(
    paths: tuple[Path, ...],
    config: AuditConfig | None = None,
    *,
    anchor_root: Path | None = None,
) -> AuditReport:
    """Audit Rattle, AnTT, Bazel, and verdict axiom files under the given paths."""
    cfg = config or AuditConfig()
    files, explicit_files = _collect_files(paths, cfg.exclude, anchor_root=anchor_root)

    raw_findings: list[Finding] = []
    bazel_by_pkg: dict[Path, tuple[str, Path, BazelScanResult]] = {}
    tests_by_src_file: dict[Path, tuple[str, int, int]] = {}
    scanned_paths: set[Path] = set()
    rt_dirs = {fpath.parent for fpath, _ in files if fpath.name.endswith(".rt")}

    bzl_files = [(f, b) for f, b in files if f.name.endswith(".bzl")]
    bzl_macros_by_path: dict[Path, frozenset[str]] = {}
    bzl_results: dict[Path, BazelScanResult] = {}
    changed = True
    while changed:
        changed = False
        for fpath, base_root in bzl_files:
            display = _display_path(fpath, base_root)
            ws_root = _workspace_root_for(fpath.parent, base_root)
            res = scan_bazel_file(
                fpath, display, ws_root=ws_root, bzl_macros_by_path=bzl_macros_by_path
            )
            bzl_results[fpath] = res
            if bzl_macros_by_path.get(fpath) != res.rattle_macros:
                bzl_macros_by_path[fpath] = res.rattle_macros
                changed = True

    for fpath, _ in bzl_files:
        scanned_paths.add(fpath)
        raw_findings.extend(bzl_results[fpath].findings)

    for fpath, base_root in files:
        if fpath.name in _BUILD_FILENAMES:
            scanned_paths.add(fpath)
            display = _display_path(fpath, base_root)
            ws_root = _workspace_root_for(fpath.parent, base_root)
            bazel_res = scan_bazel_file(
                fpath, display, ws_root=ws_root, bzl_macros_by_path=bzl_macros_by_path
            )
            raw_findings.extend(bazel_res.findings)
            bazel_by_pkg[fpath.parent] = (display, base_root, bazel_res)

    for fpath, base_root in files:
        name = fpath.name
        if name in _BUILD_FILENAMES or name.endswith(".bzl"):
            continue
        if name.endswith(".rs") and not _is_rattle_rs_file(
            fpath, base_root, explicit_files, bazel_by_pkg, rt_dirs
        ):
            continue
        scanned_paths.add(fpath)
        display = _display_path(fpath, base_root)
        if name.endswith(".rt") or name.endswith(".rs"):
            is_rt = name.endswith(".rt")
            rt_res = scan_rattle_file(
                fpath,
                display,
                check_contracts=cfg.check_contracts and is_rt,
                check_unsafe_blocks=cfg.check_unsafe_blocks and is_rt,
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
        first_match: int | None = None
        for idx, rule in enumerate(cfg.allow):
            if rule.matches(finding):
                matched_allows.add(idx)
                if first_match is None:
                    first_match = idx
        if first_match is not None:
            suppressed.append(replace(finding, allowed_by=cfg.allow[first_match].label()))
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
