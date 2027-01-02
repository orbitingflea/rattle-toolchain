"""End-to-end release verification: checksums, tar safety/layout, notices, and smoke runs."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .archive import (
    ArchiveError,
    ArchiveReport,
    inspect_archive,
    parse_sha256sums,
    safe_extract,
)
from .cache import CacheError, ensure_archive, fetch_text_url
from .manifest import (
    COMPONENTS,
    Manifest,
    ReleaseSpec,
    default_repo_root,
    verify_repo_notices,
)

_NODE_VERSION_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)")
_SMOKE_RATTLE_SRC = "pub fn add(a: u64, b: u64) -> u64 {\n    a + b\n}\n"
_NODE_WASM_CHECK_JS = """
const fs = require("node:fs");
const bytes = fs.readFileSync(process.argv[1]);
WebAssembly.instantiate(bytes).then(({ instance }) => {
  const fn = instance.exports.add;
  if (typeof fn !== "function") {
    throw new Error("missing exported function add");
  }
  const got = fn(19n, 23n);
  if (got !== 42n) {
    throw new Error(`expected 42n, got ${got}`);
  }
  console.log("wasm-ok:42");
}).catch((err) => {
  console.error(err);
  process.exit(1);
});
""".strip()


@dataclass(frozen=True)
class CheckResult:
    """Outcome of a single verification check."""

    name: str
    status: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {"name": self.name, "status": self.status, "detail": self.detail}


@dataclass(frozen=True)
class VerificationReport:
    """Aggregate result of `verify`."""

    release_tag: str
    source: str
    checks: tuple[CheckResult, ...]
    archives: tuple[ArchiveReport, ...]

    @property
    def ok(self) -> bool:
        return all(check.status != "failed" for check in self.checks)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "release_tag": self.release_tag,
            "source": self.source,
            "checks": [c.to_dict() for c in self.checks],
            "archives": [
                {
                    "component": a.component,
                    "filename": a.path.name,
                    "member_count": a.member_count,
                    "file_count": a.file_count,
                    "total_uncompressed_bytes": a.total_uncompressed_bytes,
                    "checked_tar_count": a.checked_tar_count,
                    "determinism_warnings": list(a.determinism_warnings),
                }
                for a in self.archives
            ],
        }


def _detect_node_version() -> tuple[str, tuple[int, int, int]] | None:
    node = shutil.which("node")
    if not node:
        return None
    proc = subprocess.run(
        [node, "--version"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    match = _NODE_VERSION_RE.match(proc.stdout.strip())
    if not match:
        return None
    return node, (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def _run_native_smoke(compiler_root: Path, work_dir: Path) -> CheckResult:
    rattle_bin = compiler_root / "build" / "rattle"
    src_path = work_dir / "smoke.rt"
    rti_path = work_dir / "smoke.rti"
    src_path.write_text(_SMOKE_RATTLE_SRC, encoding="utf-8")

    try:
        proc = subprocess.run(
            [
                str(rattle_bin),
                "interface",
                "--crate-name",
                "smoke",
                "--output",
                str(rti_path),
                str(src_path),
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        return CheckResult(
            "smoke:compiler",
            "failed",
            f"build/rattle execution failed: {exc}",
        )
    if proc.returncode != 0:
        stderr = (proc.stderr or proc.stdout).strip()
        return CheckResult(
            "smoke:compiler",
            "failed",
            f"build/rattle interface exited {proc.returncode}: {stderr}",
        )
    if not rti_path.is_file() or rti_path.stat().st_size == 0:
        return CheckResult(
            "smoke:compiler",
            "failed",
            "build/rattle produced missing or empty smoke.rti",
        )
    return CheckResult(
        "smoke:compiler",
        "ok",
        f"build/rattle compiled smoke.rti ({rti_path.stat().st_size} bytes)",
    )


def _run_wasm_smoke(
    compiler_root: Path,
    wasm_root: Path,
    work_dir: Path,
    *,
    require_wasm_smoke: bool,
) -> CheckResult:
    detected = _detect_node_version()
    if detected is None:
        status = "failed" if require_wasm_smoke else "skipped"
        return CheckResult("smoke:wasm", status, "node executable not found on PATH")
    node_bin, version = detected
    if version < (22, 6, 0):
        status = "failed" if require_wasm_smoke else "skipped"
        ver_str = ".".join(str(part) for part in version)
        return CheckResult(
            "smoke:wasm",
            status,
            f"node {ver_str} is below required 22.6.0",
        )

    src_path = work_dir / "smoke_wasm.rt"
    src_path.write_text(_SMOKE_RATTLE_SRC, encoding="utf-8")
    out1 = work_dir / "out1.wasm"
    out2 = work_dir / "out2.wasm"
    cli_ts = wasm_root / "src" / "cli.ts"

    env = dict(os.environ)
    env["RATTLE_HOME"] = str(compiler_root)

    for out_path in (out1, out2):
        try:
            proc = subprocess.run(
                [
                    node_bin,
                    "--experimental-strip-types",
                    "--no-warnings",
                    str(cli_ts),
                    "build",
                    "--no-threads",
                    "--no-names",
                    "--export-all",
                    str(src_path),
                    str(out_path),
                ],
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            return CheckResult(
                "smoke:wasm",
                "failed",
                f"ygg-rattle-wasm execution failed: {exc}",
            )
        if proc.returncode != 0:
            stderr = (proc.stderr or proc.stdout).strip()
            return CheckResult(
                "smoke:wasm",
                "failed",
                f"ygg-rattle-wasm build exited {proc.returncode}: {stderr}",
            )

    for out_path in (out1, out2):
        if not out_path.is_file():
            return CheckResult(
                "smoke:wasm",
                "failed",
                f"ygg-rattle-wasm did not write expected output {out_path.name}",
            )
    bytes1 = out1.read_bytes()
    bytes2 = out2.read_bytes()
    if not bytes1:
        return CheckResult("smoke:wasm", "failed", "compiled .wasm output is empty")
    if bytes1 != bytes2:
        return CheckResult(
            "smoke:wasm",
            "failed",
            "ygg-rattle-wasm output is not byte-for-byte reproducible across two builds",
        )

    try:
        run_proc = subprocess.run(
            [node_bin, "-e", _NODE_WASM_CHECK_JS, str(out1)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        return CheckResult(
            "smoke:wasm",
            "failed",
            f"compiled wasm execution failed: {exc}",
        )
    if run_proc.returncode != 0 or "wasm-ok:42" not in run_proc.stdout:
        stderr = (run_proc.stderr or run_proc.stdout).strip()
        return CheckResult(
            "smoke:wasm",
            "failed",
            f"compiled wasm execution check failed: {stderr}",
        )

    return CheckResult(
        "smoke:wasm",
        "ok",
        f"reproducible {len(bytes1)}-byte wasm build and execution verified (add(19, 23) == 42)",
    )


def _check_sha256sums_against_manifest(
    sums_text: str, release: ReleaseSpec
) -> CheckResult:
    try:
        parsed = parse_sha256sums(sums_text)
    except ArchiveError as exc:
        return CheckResult("checksums:file", "failed", str(exc))

    expected = release.expected_sha256sums()
    if parsed != expected:
        missing = sorted(set(expected) - set(parsed))
        extra = sorted(set(parsed) - set(expected))
        mismatched = sorted(
            name
            for name in set(expected) & set(parsed)
            if expected[name] != parsed[name]
        )
        parts: list[str] = []
        if missing:
            parts.append(f"missing={missing}")
        if extra:
            parts.append(f"extra={extra}")
        if mismatched:
            parts.append(f"mismatched={mismatched}")
        return CheckResult(
            "checksums:file",
            "failed",
            f"{release.checksums_file} disagrees with manifest ({'; '.join(parts)})",
        )
    return CheckResult(
        "checksums:file",
        "ok",
        f"{release.checksums_file} matches all {len(expected)} manifest digests",
    )


def verify_release(
    manifest: Manifest,
    release: ReleaseSpec,
    *,
    components: Sequence[str] = COMPONENTS,
    local_dir: Path | None = None,
    base_url: str | None = None,
    repo_root: Path | None = None,
    check_notices: bool = True,
    run_smoke: bool = True,
    require_wasm_smoke: bool = False,
    strict_determinism: bool = False,
) -> VerificationReport:
    """Verify checksums, archive safety/layout, repository notices, and smoke tests."""
    checks: list[CheckResult] = []
    archive_reports: list[ArchiveReport] = []
    source_desc = str(local_dir) if local_dir is not None else (
        base_url or f"github:{manifest.repository}@{release.tag}"
    )

    if check_notices:
        root = repo_root or default_repo_root()
        notice_errors = verify_repo_notices(root)
        if notice_errors:
            checks.append(
                CheckResult("repo:notices", "failed", "; ".join(notice_errors))
            )
        else:
            checks.append(
                CheckResult(
                    "repo:notices",
                    "ok",
                    "LICENSE, NOTICE, and all cited LICENSES/* files exist and are non-empty",
                )
            )

    if local_dir is not None:
        sums_path = local_dir / release.checksums_file
        if not sums_path.is_file():
            checks.append(
                CheckResult(
                    "checksums:file",
                    "failed",
                    f"Missing {release.checksums_file} in {local_dir}",
                )
            )
        else:
            try:
                sums_text = sums_path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                checks.append(
                    CheckResult(
                        "checksums:file",
                        "failed",
                        f"Failed to read {release.checksums_file}: {exc}",
                    )
                )
            else:
                checks.append(_check_sha256sums_against_manifest(sums_text, release))
    else:
        sums_url = (
            f"{base_url.rstrip('/')}/{release.checksums_file}"
            if base_url
            else release.checksums_url(manifest.repository)
        )
        try:
            sums_text = fetch_text_url(sums_url)
            checks.append(_check_sha256sums_against_manifest(sums_text, release))
        except CacheError as exc:
            checks.append(CheckResult("checksums:file", "failed", str(exc)))

    resolved_archives: dict[str, Path] = {}
    with tempfile.TemporaryDirectory(prefix="rattle-verify-") as tmp:
        tmp_path = Path(tmp)
        effective_cache = tmp_path / "remote-cache" if local_dir is None else None

        for comp in components:
            asset = release.assets[comp]
            try:
                archive_path = ensure_archive(
                    manifest,
                    release,
                    comp,
                    cache_dir=effective_cache,
                    source_dir=local_dir,
                    base_url=base_url,
                    verify_existing=True,
                )
                resolved_archives[comp] = archive_path
                checks.append(
                    CheckResult(
                        f"sha256:{comp}",
                        "ok",
                        f"{asset.filename} ({asset.size} bytes) matches pinned SHA-256",
                    )
                )
            except (CacheError, ArchiveError) as exc:
                checks.append(CheckResult(f"sha256:{comp}", "failed", str(exc)))
                continue

            if not (run_smoke and comp in ("compiler", "wasm")):
                try:
                    report = inspect_archive(
                        archive_path,
                        comp,
                        asset.extract_root,
                        strict_determinism=strict_determinism,
                    )
                    archive_reports.append(report)
                    detail = (
                        f"{report.member_count} entries, {report.file_count} files"
                        + (
                            f", {report.checked_tar_count} checked proof tars"
                            if comp == "checked"
                            else ""
                        )
                    )
                    checks.append(CheckResult(f"archive:{comp}", "ok", detail))
                except ArchiveError as exc:
                    checks.append(CheckResult(f"archive:{comp}", "failed", str(exc)))

        wasm_smoke_ran = False
        if run_smoke and ("compiler" in resolved_archives or "wasm" in resolved_archives):
            compiler_root: Path | None = None
            wasm_root: Path | None = None

            if "compiler" in resolved_archives:
                asset = release.assets["compiler"]
                try:
                    extract_dir = tmp_path / "compiler"
                    report = safe_extract(
                        resolved_archives["compiler"],
                        extract_dir,
                        "compiler",
                        asset.extract_root,
                        strict_determinism=strict_determinism,
                    )
                    archive_reports.append(report)
                    checks.append(
                        CheckResult(
                            "archive:compiler",
                            "ok",
                            f"{report.member_count} entries, {report.file_count} files",
                        )
                    )
                    compiler_root = extract_dir / asset.extract_root
                except ArchiveError as exc:
                    checks.append(CheckResult("archive:compiler", "failed", str(exc)))

            if "wasm" in resolved_archives:
                asset = release.assets["wasm"]
                try:
                    extract_dir = tmp_path / "wasm"
                    report = safe_extract(
                        resolved_archives["wasm"],
                        extract_dir,
                        "wasm",
                        asset.extract_root,
                        strict_determinism=strict_determinism,
                    )
                    archive_reports.append(report)
                    checks.append(
                        CheckResult(
                            "archive:wasm",
                            "ok",
                            f"{report.member_count} entries, {report.file_count} files",
                        )
                    )
                    wasm_root = extract_dir / asset.extract_root
                except ArchiveError as exc:
                    checks.append(CheckResult("archive:wasm", "failed", str(exc)))

            smoke_dir = tmp_path / "smoke"
            smoke_dir.mkdir()
            if compiler_root is not None:
                checks.append(_run_native_smoke(compiler_root, smoke_dir))
            if compiler_root is not None and wasm_root is not None:
                wasm_smoke_ran = True
                checks.append(
                    _run_wasm_smoke(
                        compiler_root,
                        wasm_root,
                        smoke_dir,
                        require_wasm_smoke=require_wasm_smoke,
                    )
                )
            elif wasm_root is not None:
                reason = (
                    "compiler archive failed extraction"
                    if "compiler" in components
                    else "compiler component not included in verification run"
                )
                status = "failed" if require_wasm_smoke else "skipped"
                wasm_smoke_ran = True
                checks.append(CheckResult("smoke:wasm", status, reason))

        if require_wasm_smoke and not wasm_smoke_ran:
            reason = (
                "smoke tests disabled via --no-smoke"
                if not run_smoke
                else "required components (compiler and wasm) were not both verified"
            )
            checks.append(CheckResult("smoke:wasm", "failed", reason))

    return VerificationReport(
        release_tag=release.tag,
        source=source_desc,
        checks=tuple(checks),
        archives=tuple(archive_reports),
    )
