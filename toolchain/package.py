"""Deterministic release archive builder with symlink dereferencing and self-verification."""

from __future__ import annotations

import errno
import gzip
import json
import os
import re
import stat
import subprocess
import tarfile
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from .archive import (
    ArchiveError,
    ArchiveReport,
    format_sha256sums,
    inspect_archive,
    require_tool,
    sha256_file,
)
from .manifest import (
    STDLIB_CRATES,
    AssetSpec,
    ReleaseSpec,
    UpstreamSpec,
)

_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_SAFE_TAG_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_CHECKED_FILE_RE = re.compile(r"^[0-9a-f]{64}\.tar$")
_WASM_ROOT_FILES: tuple[str, ...] = ("LICENSE", "README.md", "package.json")
_WASM_ROOT_DIRS: tuple[str, ...] = ("host", "runtime", "src")
_WASM_EXCLUDE_DIRS = frozenset({"__pycache__"})
_WASM_EXCLUDE_FILES = frozenset({".DS_Store"})


class PackageError(RuntimeError):
    """Raised when upstream inputs are incomplete or packaging fails."""


@dataclass(frozen=True)
class PackageResult:
    """Outputs written by `package_release`."""

    release: ReleaseSpec
    checksums_path: Path
    manifest_entry_path: Path
    archive_reports: tuple[ArchiveReport, ...]


def _ancestor_dir_ids(
    resolved_dir: Path, boundary_resolved: Path
) -> set[tuple[int, int]]:
    ids: set[tuple[int, int]] = set()
    cur = resolved_dir
    while True:
        try:
            anc_stat = os.stat(cur)
        except OSError as exc:
            raise PackageError(
                f"Unreadable directory during packaging: {cur}: {exc}"
            ) from exc
        ids.add((anc_stat.st_dev, anc_stat.st_ino))
        if cur == boundary_resolved or cur.parent == cur:
            break
        cur = cur.parent
    return ids


def _scan_sorted_entries(cur_path: Path) -> list[os.DirEntry[str]]:
    try:
        with os.scandir(cur_path) as it:
            return sorted(it, key=lambda entry: entry.name)
    except OSError as exc:
        raise PackageError(f"Unreadable directory during packaging: {exc}") from exc


def _collect_dereferenced_entries(
    base_dir: Path,
    archive_prefix: str,
    *,
    boundary_dir: Path | None = None,
    exclude_dirs: frozenset[str] = frozenset(),
    exclude_files: frozenset[str] = frozenset(),
) -> list[tuple[str, Path | None]]:
    """Collect sorted `(arcname, source_file_or_None_for_dir)` pairs, following symlinks inside boundary_dir."""
    entries: dict[str, Path | None] = {}
    root_arc = archive_prefix.rstrip("/")
    if root_arc:
        entries[root_arc] = None
    boundary_resolved = (boundary_dir or base_dir).resolve()
    try:
        base_resolved = base_dir.resolve(strict=True)
        root_stat = os.stat(base_resolved)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise PackageError(
                f"Symlink cycle detected in package input: {base_dir}"
            ) from exc
        raise PackageError(
            f"Unreadable directory during packaging: {base_dir}: {exc}"
        ) from exc
    if not stat.S_ISDIR(root_stat.st_mode):
        raise PackageError(f"Package input is not a directory: {base_dir}")
    if not base_resolved.is_relative_to(boundary_resolved):
        raise PackageError(
            f"Directory symlink escapes source tree: {base_dir} -> {base_resolved}"
        )

    ancestors = _ancestor_dir_ids(base_resolved, boundary_resolved)
    stack: list[
        tuple[Path, Path, str, Iterator[os.DirEntry[str]], tuple[tuple[int, int], ...]]
    ] = [(base_dir, base_resolved, root_arc, iter(_scan_sorted_entries(base_dir)), ())]

    while stack:
        cur_path, cur_resolved, cur_arc, children, added_ancestors = stack[-1]
        entry = next(children, None)
        if entry is None:
            stack.pop()
            ancestors.difference_update(added_ancestors)
            continue

        entry_path = cur_path / entry.name
        try:
            st = entry.stat(follow_symlinks=True)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOENT, errno.ENOTDIR):
                if entry.name in exclude_files:
                    continue
                if exc.errno == errno.ELOOP:
                    raise PackageError(
                        f"Symlink cycle detected in package input: {entry_path}"
                    ) from exc
                raise PackageError(
                    f"Expected regular file after dereferencing: {entry_path}"
                ) from exc
            raise PackageError(
                f"Unreadable entry during packaging: {entry_path}: {exc}"
            ) from exc

        is_symlink = entry.is_symlink()
        entry_arc = f"{cur_arc}/{entry.name}" if cur_arc else entry.name
        if stat.S_ISDIR(st.st_mode):
            if entry.name in exclude_dirs:
                continue
            if is_symlink:
                resolved_dir = entry_path.resolve()
                if not resolved_dir.is_relative_to(boundary_resolved):
                    raise PackageError(
                        f"Directory symlink escapes source tree: {entry_path} -> {resolved_dir}"
                    )
            else:
                resolved_dir = cur_resolved / entry.name
            dir_id = (st.st_dev, st.st_ino)
            if dir_id in ancestors:
                raise PackageError(
                    f"Symlink cycle detected in package input: {entry_path}"
                )
            entries[entry_arc] = None
            new_ancestors = (
                _ancestor_dir_ids(resolved_dir, boundary_resolved) - ancestors
                if is_symlink
                else {dir_id}
            )
            ancestors.update(new_ancestors)
            stack.append(
                (
                    entry_path,
                    resolved_dir,
                    entry_arc,
                    iter(_scan_sorted_entries(entry_path)),
                    tuple(new_ancestors),
                )
            )
            continue

        if entry.name in exclude_files:
            continue
        if not stat.S_ISREG(st.st_mode):
            raise PackageError(
                f"Expected regular file after dereferencing: {entry_path}"
            )
        if is_symlink:
            src = entry_path.resolve()
            if not src.is_relative_to(boundary_resolved):
                raise PackageError(
                    f"File symlink escapes source tree: {entry_path} -> {src}"
                )
        else:
            src = cur_resolved / entry.name
        entries[entry_arc] = src

    return sorted(entries.items(), key=lambda pair: pair[0])


def _write_deterministic_tar(
    stream: BinaryIO, entries: list[tuple[str, Path | None]]
) -> None:
    with tarfile.open(fileobj=stream, mode="w|", format=tarfile.PAX_FORMAT) as tf:
        for arcname, src in entries:
            if src is None:
                info = tarfile.TarInfo(name=arcname)
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                info.size = 0
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                info.mtime = 0
                tf.addfile(info)
            else:
                st = src.stat()
                info = tarfile.TarInfo(name=arcname)
                info.type = tarfile.REGTYPE
                info.mode = 0o755 if (st.st_mode & stat.S_IXUSR) else 0o644
                info.size = st.st_size
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                info.mtime = 0
                with src.open("rb") as handle:
                    tf.addfile(info, handle)


def _write_tar_zst(
    output_path: Path, entries: list[tuple[str, Path | None]], *, zstd_level: int
) -> None:
    zstd = require_tool("zstd")
    tmp_path = output_path.parent / f".{output_path.name}.tmp.{os.getpid()}"
    proc = subprocess.Popen(
        [zstd, f"-{zstd_level}", "-f", "-o", str(tmp_path)],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    assert proc.stdin is not None
    assert proc.stderr is not None
    body_failed = False
    try:
        _write_deterministic_tar(proc.stdin, entries)
    except BaseException:
        body_failed = True
        proc.terminate()
        raise
    finally:
        proc.stdin.close()
        stderr_bytes = proc.stderr.read()
        proc.stderr.close()
        rc = proc.wait()
        if body_failed:
            tmp_path.unlink(missing_ok=True)
    if not body_failed and rc != 0:
        tmp_path.unlink(missing_ok=True)
        err_msg = stderr_bytes.decode("utf-8", errors="replace").strip()
        raise PackageError(f"zstd compression failed for {output_path.name}: {err_msg}")
    os.replace(tmp_path, output_path)


def _write_tar_gz(output_path: Path, entries: list[tuple[str, Path | None]]) -> None:
    tmp_path = output_path.parent / f".{output_path.name}.tmp.{os.getpid()}"
    try:
        with tmp_path.open("wb") as raw_out, gzip.GzipFile(
            filename="", mode="wb", fileobj=raw_out, mtime=0
        ) as gz:
            _write_deterministic_tar(gz, entries)
        os.replace(tmp_path, output_path)
    except OSError:
        tmp_path.unlink(missing_ok=True)
        raise


def _resolve_rattle_subtree(rattle_dir: Path) -> tuple[Path, Path, Path]:
    """Return `(rattle_pkg_dir, license_file, notice_file)` supporting both repo root and `rattle/` subdir."""
    rattle_root = rattle_dir.resolve()
    if (rattle_dir / "rattle" / "library").is_dir():
        pkg_dir = rattle_dir / "rattle"
    else:
        pkg_dir = rattle_dir

    license_file = (
        pkg_dir / "LICENSE"
        if (pkg_dir / "LICENSE").is_file()
        else rattle_dir / "LICENSE"
    )
    notice_file = (
        pkg_dir / "NOTICE" if (pkg_dir / "NOTICE").is_file() else rattle_dir / "NOTICE"
    )
    resolved_files: list[Path] = []
    for label, path in (("LICENSE", license_file), ("NOTICE", notice_file)):
        if not path.is_file():
            raise PackageError(f"Missing required {label} in {rattle_dir}")
        resolved = path.resolve()
        if not resolved.is_relative_to(rattle_root):
            raise PackageError(f"{label} symlink escapes source tree: {path} -> {resolved}")
        resolved_files.append(resolved)
    return pkg_dir, resolved_files[0], resolved_files[1]


def _build_compiler_entries(
    rattle_dir: Path,
    pkg_dir: Path,
    license_file: Path,
    notice_file: Path,
    extract_root: str,
) -> list[tuple[str, Path | None]]:
    rattle_root = rattle_dir.resolve()
    rattle_bin = (pkg_dir / "build" / "rattle").resolve()
    if not rattle_bin.is_file():
        raise PackageError(f"Missing prebuilt Rattle binary: {pkg_dir / 'build' / 'rattle'}")
    if not rattle_bin.is_relative_to(rattle_root):
        raise PackageError(f"Rattle binary symlink escapes source tree: {rattle_bin}")
    if not (rattle_bin.stat().st_mode & stat.S_IXUSR):
        raise PackageError(f"Rattle binary is not executable: {rattle_bin}")

    entries: dict[str, Path | None] = {
        extract_root: None,
        f"{extract_root}/LICENSE": license_file,
        f"{extract_root}/NOTICE": notice_file,
        f"{extract_root}/build": None,
        f"{extract_root}/build/rattle": rattle_bin,
        f"{extract_root}/library": None,
    }
    for crate in STDLIB_CRATES:
        crate_src = pkg_dir / "library" / crate / "src"
        if not (crate_src / "lib.rt").is_file():
            raise PackageError(
                f"Missing standard library crate entry: {crate_src / 'lib.rt'}"
            )
        entries[f"{extract_root}/library/{crate}"] = None
        for arc, src in _collect_dereferenced_entries(
            crate_src,
            f"{extract_root}/library/{crate}/src",
            boundary_dir=rattle_dir,
        ):
            entries[arc] = src

    return sorted(entries.items(), key=lambda pair: pair[0])


def _build_checked_entries(
    rattle_dir: Path, pkg_dir: Path, license_file: Path, notice_file: Path
) -> list[tuple[str, Path | None]]:
    checked_dir = pkg_dir / "build" / "checked"
    if not checked_dir.is_dir():
        raise PackageError(f"Missing checked proof directory: {checked_dir}")
    rattle_root = rattle_dir.resolve()

    entries: dict[str, Path | None] = {
        "LICENSE": license_file,
        "NOTICE": notice_file,
        "build": None,
        "build/checked": None,
    }
    tar_count = 0
    for child in sorted(checked_dir.iterdir(), key=lambda p: p.name):
        if not _CHECKED_FILE_RE.match(child.name):
            continue
        resolved = child.resolve()
        if not resolved.is_relative_to(rattle_root):
            raise PackageError(f"Checked archive symlink escapes source tree: {child}")
        if not resolved.is_file() or resolved.stat().st_size < 512:
            raise PackageError(f"Invalid or empty checked proof archive: {child}")
        try:
            with tarfile.open(resolved, mode="r|") as inner:
                if next(iter(inner), None) is None:
                    raise PackageError(f"Empty checked proof tar archive: {child}")
                for _ in inner:
                    pass
        except (tarfile.TarError, EOFError, OSError) as exc:
            raise PackageError(
                f"Checked proof file is not a valid tar archive: {child} ({exc})"
            ) from exc
        entries[f"build/checked/{child.name}"] = resolved
        tar_count += 1

    if tar_count == 0:
        raise PackageError(f"No <sha256>.tar proof archives found in {checked_dir}")
    return sorted(entries.items(), key=lambda pair: pair[0])


def _build_wasm_entries(wasm_dir: Path, extract_root: str) -> list[tuple[str, Path | None]]:
    for rel in ("LICENSE", "package.json", "src/cli.ts", "host/node.js", "runtime/ygg_runtime.rt"):
        if not (wasm_dir / rel).is_file():
            raise PackageError(f"Missing required ygg-rattle-wasm file: {wasm_dir / rel}")

    wasm_root = wasm_dir.resolve()
    entries: dict[str, Path | None] = {extract_root: None}

    for filename in _WASM_ROOT_FILES:
        candidate = wasm_dir / filename
        if not candidate.exists():
            continue
        resolved = candidate.resolve()
        if not resolved.is_file():
            raise PackageError(f"Expected regular file in ygg-rattle-wasm: {candidate}")
        if not resolved.is_relative_to(wasm_root):
            raise PackageError(f"File symlink escapes source tree: {candidate} -> {resolved}")
        entries[f"{extract_root}/{filename}"] = resolved

    for dirname in _WASM_ROOT_DIRS:
        sub = wasm_dir / dirname
        if not sub.is_dir():
            raise PackageError(f"Missing required ygg-rattle-wasm directory: {sub}")
        for arc, src in _collect_dereferenced_entries(
            sub,
            f"{extract_root}/{dirname}",
            boundary_dir=wasm_dir,
            exclude_dirs=_WASM_EXCLUDE_DIRS,
            exclude_files=_WASM_EXCLUDE_FILES,
        ):
            entries[arc] = src

    return sorted(entries.items(), key=lambda pair: pair[0])


def package_release(
    *,
    rattle_dir: Path,
    wasm_dir: Path,
    rattle_commit: str,
    wasm_commit: str,
    out_dir: Path,
    tag: str | None = None,
    platform: str = "x86_64-linux",
    zstd_level: int = 3,
) -> PackageResult:
    """Build deterministic release archives, SHA256SUMS.txt, and a manifest entry."""
    if not _HEX40_RE.match(rattle_commit):
        raise PackageError("rattle_commit must be a 40-char lowercase hex SHA")
    if not _HEX40_RE.match(wasm_commit):
        raise PackageError("wasm_commit must be a 40-char lowercase hex SHA")
    if not 1 <= zstd_level <= 19:
        raise PackageError("zstd_level must be between 1 and 19")

    rattle_short = rattle_commit[:9]
    wasm_short = wasm_commit[:7]
    release_tag = tag or f"rattle-{rattle_short}-wasm-{wasm_short}"
    if not _SAFE_TAG_RE.match(release_tag) or release_tag in (".", ".."):
        raise PackageError(f"Unsafe release tag: {release_tag!r}")
    if not _SAFE_TAG_RE.match(platform) or platform in (".", ".."):
        raise PackageError(f"Unsafe platform name: {platform!r}")

    out_resolved = out_dir.resolve()
    if out_resolved.is_relative_to(rattle_dir.resolve()) or out_resolved.is_relative_to(
        wasm_dir.resolve()
    ):
        raise PackageError(
            "out_dir must not be inside rattle_dir or wasm_dir"
        )
    out_dir.mkdir(parents=True, exist_ok=True)

    pkg_dir, license_file, notice_file = _resolve_rattle_subtree(rattle_dir)

    compiler_root = f"rattle-{rattle_short}"
    wasm_root = f"ygg-rattle-wasm-{wasm_short}"

    compiler_filename = f"rattle-compiler-{rattle_short}-{platform}.tar.zst"
    checked_filename = f"rattle-checked-{rattle_short}-{platform}.tar.zst"
    wasm_filename = f"ygg-rattle-wasm-{wasm_short}.tar.gz"

    compiler_path = out_dir / compiler_filename
    checked_path = out_dir / checked_filename
    wasm_path = out_dir / wasm_filename

    compiler_entries = _build_compiler_entries(
        rattle_dir, pkg_dir, license_file, notice_file, compiler_root
    )
    checked_entries = _build_checked_entries(
        rattle_dir, pkg_dir, license_file, notice_file
    )
    wasm_entries = _build_wasm_entries(wasm_dir, wasm_root)

    _write_tar_zst(compiler_path, compiler_entries, zstd_level=zstd_level)
    _write_tar_zst(checked_path, checked_entries, zstd_level=zstd_level)
    _write_tar_gz(wasm_path, wasm_entries)

    try:
        reports = (
            inspect_archive(
                compiler_path, "compiler", compiler_root, strict_determinism=True
            ),
            inspect_archive(checked_path, "checked", "", strict_determinism=True),
            inspect_archive(wasm_path, "wasm", wasm_root, strict_determinism=True),
        )
    except ArchiveError as exc:
        raise PackageError(f"Generated archive failed self-verification: {exc}") from exc

    assets = {
        "compiler": AssetSpec(
            component="compiler",
            filename=compiler_filename,
            sha256=sha256_file(compiler_path),
            size=compiler_path.stat().st_size,
            extract_root=compiler_root,
        ),
        "checked": AssetSpec(
            component="checked",
            filename=checked_filename,
            sha256=sha256_file(checked_path),
            size=checked_path.stat().st_size,
            extract_root="",
        ),
        "wasm": AssetSpec(
            component="wasm",
            filename=wasm_filename,
            sha256=sha256_file(wasm_path),
            size=wasm_path.stat().st_size,
            extract_root=wasm_root,
        ),
    }

    release = ReleaseSpec(
        tag=release_tag,
        platform=platform,
        rattle=UpstreamSpec(
            repo="https://github.com/anthropics/rattle",
            commit=rattle_commit,
            license="Apache-2.0",
        ),
        ygg_rattle_wasm=UpstreamSpec(
            repo="https://github.com/mozabes/ygg-rattle-wasm",
            commit=wasm_commit,
            license="MIT",
        ),
        checksums_file="SHA256SUMS.txt",
        assets=assets,
    )

    checksums_path = out_dir / "SHA256SUMS.txt"
    checksums_path.write_text(
        format_sha256sums(release.expected_sha256sums()), encoding="utf-8"
    )

    manifest_entry_path = out_dir / "release-entry.json"
    manifest_entry_path.write_text(
        json.dumps({release_tag: release.to_dict()}, indent=2) + "\n",
        encoding="utf-8",
    )

    return PackageResult(
        release=release,
        checksums_path=checksums_path,
        manifest_entry_path=manifest_entry_path,
        archive_reports=reports,
    )
