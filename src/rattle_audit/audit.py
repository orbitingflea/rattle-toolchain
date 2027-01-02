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

DEFAULT_DIR_EXCLUDES = (".git", ".hg", ".venv", "venv", "__pycache__", "node_modules", "bazel-*")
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

    def exit_code(self) -> int:
        return 1 if self.findings else 0

    def to_dict(self) -> dict[str, object]:
        return {
            "summary": {
                "scanned_files": self.scanned_files,
                "errors": len(self.findings),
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


def _is_contained_file(path: Path, real_root: Path) -> bool:
    if not path.is_file():
        return False
    return path.resolve().is_relative_to(real_root)


def _raise_walk_error(err: OSError) -> None:
    raise err


def _collect_files(paths: tuple[Path, ...], exclude: tuple[str, ...]) -> list[tuple[Path, Path]]:
    unique: list[tuple[Path, Path]] = []
    seen_roots: set[Path] = set()
    for raw in paths:
        ap = Path(os.path.abspath(raw))
        if ap not in seen_roots:
            seen_roots.add(ap)
            unique.append((raw, ap))

    shared_base: Path | None = None
    if len(unique) > 1:
        dirs = [p if p.is_dir() else p.parent for _, p in unique]
        try:
            common = Path(os.path.commonpath(dirs))
            shared_base = common.parent if (common in dirs and common.parent != common) else common
        except ValueError:
            shared_base = None

    dir_excludes = (*DEFAULT_DIR_EXCLUDES, *exclude)
    candidates: list[tuple[Path, Path]] = []
    seen_paths: set[Path] = set()
    for raw, root in unique:
        if root.is_file():
            if not _is_scannable(root):
                raise ValueError(
                    f"Unsupported file type `{raw}`; "
                    "expected BUILD, .rt, .antt, or .verdict.axioms."
                )
            if root not in seen_paths:
                seen_paths.add(root)
                candidates.append((root, shared_base or root.parent))
        elif root.is_dir():
            base = shared_base or root
            real_root = root.resolve()
            for dirpath, dirnames, filenames in os.walk(
                root, followlinks=False, onerror=_raise_walk_error
            ):
                cur = Path(dirpath)
                rel = cur.relative_to(root)
                dirnames[:] = [
                    d
                    for d in sorted(dirnames)
                    if not (cur / d).is_symlink()
                    and not any(
                        fnmatchcase(d, p) or fnmatchcase((rel / d).as_posix(), p)
                        for p in dir_excludes
                    )
                ]
                for fname in sorted(filenames):
                    if fname == "BUILD" and _is_contained_file(cur / "BUILD.bazel", real_root):
                        continue
                    fpath = cur / fname
                    rel_p = fname if str(rel) == "." else (rel / fname).as_posix()
                    if not _is_scannable(fpath) or not _is_contained_file(fpath, real_root):
                        continue
                    if any(fnmatchcase(fname, p) or fnmatchcase(rel_p, p) for p in exclude):
                        continue
                    if fpath not in seen_paths:
                        seen_paths.add(fpath)
                        candidates.append((fpath, base))
        else:
            raise FileNotFoundError(f"Path does not exist: {raw}")

    files: list[tuple[Path, Path]] = []
    seen_real: set[Path] = set()
    for is_link in (False, True):
        for fpath, base in candidates:
            if fpath.is_symlink() is not is_link:
                continue
            real = fpath.resolve()
            if real not in seen_real:
                seen_real.add(real)
                files.append((fpath, base))
    return files


def audit_paths(
    paths: tuple[Path, ...],
    *,
    allows: tuple[AllowRule, ...] = (),
    exclude: tuple[str, ...] = (),
    verdict_files: tuple[Path, ...] = (),
) -> AuditReport:
    """Audit BUILD, `.rt`, `.antt`, and `.verdict.axioms` files under the given paths."""
    raw_findings: list[Finding] = []
    collected = _collect_files(paths, exclude)
    scanned_count = len(collected)
    scanned_verdicts: set[Path] = set()

    for fpath, base in collected:
        display = fpath.relative_to(base).as_posix() if base in fpath.parents else fpath.as_posix()
        if fpath.name in _BUILD_NAMES:
            raw_findings.extend(scan_bazel(fpath, display))
        elif fpath.name.endswith(".rt"):
            raw_findings.extend(scan_rattle_rt(fpath, display))
        elif fpath.name.endswith(".antt"):
            raw_findings.extend(scan_antt(fpath, display))
        elif fpath.name.endswith(".verdict.axioms"):
            scanned_verdicts.add(fpath.resolve())
            raw_findings.extend(scan_verdict_axioms(fpath, display))

    for vf in verdict_files:
        rvf = vf.resolve()
        if not rvf.is_file():
            raise FileNotFoundError(f"Verdict axioms file does not exist: {vf}")
        if rvf not in scanned_verdicts:
            scanned_verdicts.add(rvf)
            scanned_count += 1
            raw_findings.extend(scan_verdict_axioms(rvf, vf.as_posix()))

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
    return AuditReport(scanned_count, tuple(active), tuple(suppressed), stale)
