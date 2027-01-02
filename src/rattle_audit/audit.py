from __future__ import annotations

import os
import re
from dataclasses import dataclass, replace
from fnmatch import fnmatchcase
from pathlib import Path

from rattle_audit.scanners import (
    Finding,
    scan_antt,
    scan_bazel,
    scan_rattle_rt,
    scan_verdict_axioms,
)

DEFAULT_EXCLUDES = (".git", ".hg", ".venv", "venv", "__pycache__", "node_modules", "bazel-*")
_BUILD_NAMES = frozenset({"BUILD", "BUILD.bazel"})


@dataclass(frozen=True, slots=True)
class AllowRule:
    """An allowlist pattern matching `RULE[:SUBJECT[@PATH]]`."""

    rule: str
    subject: str = "*"
    path: str = "*"

    def label(self) -> str:
        if self.subject == "*" and self.path == "*":
            return self.rule
        if self.path == "*":
            return f"{self.rule}:{self.subject}"
        return f"{self.rule}:{self.subject}@{self.path}"

    def matches(self, finding: Finding) -> bool:
        if not fnmatchcase(finding.rule, self.rule) or not fnmatchcase(finding.path, self.path):
            return False
        subject_re = "^" + re.escape(self.subject).replace(r"\*", ".*") + "$"
        return re.match(subject_re, finding.subject) is not None


@dataclass(frozen=True, slots=True)
class AuditReport:
    """Aggregated findings, allowlisted trust boundaries, and stale rules."""

    scanned_files: int
    findings: tuple[Finding, ...]
    suppressed: tuple[Finding, ...]
    stale_allows: tuple[AllowRule, ...]

    def exit_code(self, *, strict: bool = False) -> int:
        if any(f.severity == "error" for f in self.findings):
            return 1
        return 1 if strict and any(f.severity == "warning" for f in self.findings) else 0

    def to_dict(self) -> dict[str, object]:
        return {
            "summary": {
                "scanned_files": self.scanned_files,
                "errors": sum(1 for f in self.findings if f.severity == "error"),
                "warnings": sum(1 for f in self.findings if f.severity == "warning"),
                "suppressed": len(self.suppressed),
                "stale_allows": len(self.stale_allows),
            },
            "findings": [f.to_dict() for f in self.findings],
            "suppressed": [f.to_dict() for f in self.suppressed],
        }


def parse_allow_spec(spec: str) -> AllowRule:
    """Parse `RULE`, `RULE:SUBJECT`, or `RULE:SUBJECT@PATH`."""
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


def _is_scannable(path: Path) -> bool:
    return path.name in _BUILD_NAMES or path.name.endswith((".rt", ".antt", ".verdict.axioms"))


def _workspace_root_for(pkg_dir: Path, scan_root: Path) -> Path:
    cur = pkg_dir
    while True:
        if any((cur / m).is_file() for m in ("MODULE.bazel", "WORKSPACE", "WORKSPACE.bazel")):
            return cur
        if cur.parent == cur:
            return scan_root
        cur = cur.parent


def _raise_walk_error(err: OSError) -> None:
    raise err


def _collect_files(paths: tuple[Path, ...], exclude: tuple[str, ...]) -> list[tuple[Path, Path]]:
    resolved = tuple(p.resolve() for p in paths)
    shared_base: Path | None = None
    if len(resolved) > 1:
        dirs = [r if r.is_dir() else r.parent for r in resolved]
        try:
            common = Path(os.path.commonpath(dirs))
            shared_base = common.parent if (common in dirs and common.parent != common) else common
        except ValueError:
            shared_base = None

    files: list[tuple[Path, Path]] = []
    seen: set[Path] = set()
    for raw, root in zip(paths, resolved, strict=True):
        if root.is_file():
            if not _is_scannable(root):
                raise ValueError(
                    f"Unsupported file type `{raw}`; "
                    "expected BUILD, .rt, .antt, or .verdict.axioms."
                )
            if root not in seen:
                seen.add(root)
                files.append((root, shared_base or root.parent))
        elif root.is_dir():
            base = shared_base or root
            root_st = root.stat()
            visited_dirs: set[tuple[int, int]] = {(root_st.st_dev, root_st.st_ino)}
            for dirpath, dirnames, filenames in os.walk(
                root, followlinks=True, onerror=_raise_walk_error
            ):
                cur = Path(dirpath)
                rel = cur.relative_to(root)
                kept_dirs: list[str] = []
                for d in sorted(dirnames):
                    if any(
                        fnmatchcase(d, p) or fnmatchcase((rel / d).as_posix(), p) for p in exclude
                    ):
                        continue
                    dst = (cur / d).stat()
                    key = (dst.st_dev, dst.st_ino)
                    if key not in visited_dirs:
                        visited_dirs.add(key)
                        kept_dirs.append(d)
                dirnames[:] = kept_dirs
                for fname in sorted(filenames):
                    if fname == "BUILD" and (cur / "BUILD.bazel").is_file():
                        continue
                    fpath = cur / fname
                    rel_p = fname if str(rel) == "." else (rel / fname).as_posix()
                    if not _is_scannable(fpath) or not fpath.is_file():
                        continue
                    if any(fnmatchcase(fname, p) or fnmatchcase(rel_p, p) for p in exclude):
                        continue
                    if fpath not in seen:
                        seen.add(fpath)
                        files.append((fpath, base))
        else:
            raise FileNotFoundError(f"Path does not exist: {raw}")
    return files


def audit_paths(
    paths: tuple[Path, ...],
    *,
    allows: tuple[AllowRule, ...] = (),
    exclude: tuple[str, ...] = DEFAULT_EXCLUDES,
    verdict_files: tuple[Path, ...] = (),
) -> AuditReport:
    """Audit BUILD, `.rt`, `.antt`, and `.verdict.axioms` files under the given paths."""
    raw_findings: list[Finding] = []
    bazel_by_pkg: dict[
        Path, tuple[str, Path, list[tuple[str, int]], list[tuple[str | None, str]]]
    ] = {}
    rt_tests: dict[Path, tuple[str, int]] = {}
    scanned: set[Path] = set()

    for fpath, base in _collect_files(paths, exclude):
        scanned.add(fpath)
        display = fpath.relative_to(base).as_posix() if base in fpath.parents else fpath.as_posix()
        if fpath.name in _BUILD_NAMES:
            bf, crates, tested = scan_bazel(fpath, display)
            raw_findings.extend(bf)
            bazel_by_pkg[fpath.parent] = (display, base, crates, tested)
        elif fpath.name.endswith(".rt"):
            rf, first_test = scan_rattle_rt(fpath, display)
            raw_findings.extend(rf)
            if first_test is not None:
                rt_tests[fpath] = (display, first_test)
        elif fpath.name.endswith(".antt"):
            raw_findings.extend(scan_antt(fpath, display))
        elif fpath.name.endswith(".verdict.axioms"):
            raw_findings.extend(scan_verdict_axioms(fpath, display))

    for vf in verdict_files:
        rvf = vf.resolve()
        if not rvf.is_file():
            raise FileNotFoundError(f"Verdict axioms file does not exist: {vf}")
        if rvf not in scanned:
            scanned.add(rvf)
            raw_findings.extend(scan_verdict_axioms(rvf, vf.as_posix()))

    tested_by_pkg: dict[Path, set[str]] = {}
    for pkg_dir, (_, scan_root, _, tested_refs) in bazel_by_pkg.items():
        ws_root = _workspace_root_for(pkg_dir, scan_root)
        for ref_pkg, ref_name in tested_refs:
            target_pkg = pkg_dir if ref_pkg is None else (ws_root / ref_pkg).resolve()
            tested_by_pkg.setdefault(target_pkg, set()).add(ref_name)

    tests_by_pkg: dict[Path, list[tuple[str, int]]] = {}
    for rt_path, info in sorted(rt_tests.items()):
        cur = rt_path.parent
        while cur not in bazel_by_pkg and cur.parent != cur:
            cur = cur.parent
        if cur in bazel_by_pkg and (cur / "src") in rt_path.parents:
            tests_by_pkg.setdefault(cur, []).append(info)

    for pkg_dir, (build_display, _, crates, _) in sorted(bazel_by_pkg.items()):
        pkg_tests = tests_by_pkg.get(pkg_dir)
        if not crates or not pkg_tests:
            continue
        tested_names = tested_by_pkg.get(pkg_dir, set())
        if any(name in tested_names for name, _ in crates):
            continue
        sample_path, sample_line = pkg_tests[0]
        crate_name, crate_line = crates[0]
        msg = (
            f"Target `{crate_name}` has `#[test]` in "
            f"`{sample_path}:{sample_line}` but no `rattle_test`."
        )
        raw_findings.append(
            Finding(
                "bazel.missing_test_target",
                "warning",
                build_display,
                crate_line,
                crate_name,
                msg,
            )
        )

    matched: set[int] = set()
    active: list[Finding] = []
    suppressed: list[Finding] = []
    for finding in raw_findings:
        first_idx: int | None = None
        for idx, rule in enumerate(allows):
            if rule.matches(finding):
                matched.add(idx)
                if first_idx is None:
                    first_idx = idx
        if first_idx is not None:
            suppressed.append(replace(finding, allowed_by=allows[first_idx].label()))
        else:
            active.append(finding)

    stale = tuple(rule for idx, rule in enumerate(allows) if idx not in matched)
    for rule in stale:
        msg = f"Allowlist `{rule.label()}` matched zero findings."
        active.append(Finding("config.stale_allow", "error", "<config>", 1, rule.label(), msg))

    active.sort(key=lambda f: (f.path, f.line, f.rule, f.subject))
    suppressed.sort(key=lambda f: (f.path, f.line, f.rule, f.subject))
    return AuditReport(len(scanned), tuple(active), tuple(suppressed), stale)
