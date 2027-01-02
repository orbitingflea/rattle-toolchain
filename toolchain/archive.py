"""Streaming archive inspection, safety/layout validation, extraction, and SHA-256 helpers."""

from __future__ import annotations

import gzip
import hashlib
import os
import re
import shutil
import stat
import subprocess
import tarfile
import zlib
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import IO

from .manifest import STDLIB_CRATES

_SHA256_LINE_RE = re.compile(r"^([0-9a-f]{64})  (.+)$")
_CHECKED_TAR_RE = re.compile(r"^build/checked/[0-9a-f]{64}\.tar$")
_HASH_CHUNK_BYTES = 1 << 20


class ArchiveError(RuntimeError):
    """Raised on corrupt, missing, unsafe, or unsupported release archives."""


@dataclass(frozen=True)
class ArchiveReport:
    """Summary of a validated archive."""

    path: Path
    component: str
    member_count: int
    file_count: int
    total_uncompressed_bytes: int
    checked_tar_count: int
    determinism_warnings: tuple[str, ...]


def sha256_file(path: Path) -> str:
    """Compute lowercase SHA-256 hex digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_HASH_CHUNK_BYTES):
            digest.update(chunk)
    return digest.hexdigest()


def parse_sha256sums(text: str) -> dict[str, str]:
    """Parse GNU sha256sum output (`<hex>  <filename>`) into filename -> digest."""
    entries: dict[str, str] = {}
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        match = _SHA256_LINE_RE.match(raw_line)
        if not match:
            raise ArchiveError(f"Malformed SHA256SUMS line {lineno}: {raw_line!r}")
        digest, filename = match.group(1), match.group(2)
        if filename in entries:
            raise ArchiveError(f"Duplicate filename in SHA256SUMS: {filename!r}")
        entries[filename] = digest
    if not entries:
        raise ArchiveError("SHA256SUMS is empty")
    return entries


def format_sha256sums(entries: dict[str, str]) -> str:
    """Format filename -> digest entries as canonical GNU sha256sum text."""
    return "".join(f"{digest}  {name}\n" for name, digest in entries.items())


def require_tool(name: str) -> str:
    """Return executable path on PATH or fail loudly."""
    found = shutil.which(name)
    if not found:
        raise ArchiveError(f"Required executable {name!r} was not found on PATH")
    return found


@contextmanager
def open_archive_stream(path: Path) -> Iterator[tarfile.TarFile]:
    """Stream-open a `.tar.zst`, `.tar.gz`, or `.tar` archive for forward reading."""
    name = path.name
    if name.endswith(".tar.zst"):
        zstd = require_tool("zstd")
        proc = subprocess.Popen(
            [zstd, "-dc", str(path)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert proc.stdout is not None
        assert proc.stderr is not None
        body_failed = False
        try:
            with tarfile.open(fileobj=proc.stdout, mode="r|") as tf:
                yield tf
            while proc.stdout.read(_HASH_CHUNK_BYTES):
                pass
        except BaseException:
            body_failed = True
            proc.terminate()
            raise
        finally:
            proc.stdout.close()
            stderr_bytes = proc.stderr.read()
            proc.stderr.close()
            rc = proc.wait()
        if not body_failed and rc != 0:
            err_msg = stderr_bytes.decode("utf-8", errors="replace").strip()
            raise ArchiveError(f"zstd decompression failed for {path.name}: {err_msg}")
    elif name.endswith((".tar.gz", ".tgz")):
        with tarfile.open(path, mode="r|gz") as tf:
            yield tf
    elif name.endswith(".tar"):
        with tarfile.open(path, mode="r|") as tf:
            yield tf
    else:
        raise ArchiveError(f"Unsupported archive format: {path.name}")


def _normalize_member_name(raw_name: str) -> str:
    if raw_name in (".", "./"):
        return ""
    if raw_name.startswith("./"):
        return raw_name[2:]
    return raw_name


def _validate_member_safety(member: tarfile.TarInfo) -> str:
    if member.issym() or member.islnk():
        raise ArchiveError(
            f"Archive contains forbidden link {member.name!r} -> {member.linkname!r}"
        )
    if member.isdev() or member.isfifo():
        raise ArchiveError(f"Archive contains forbidden special file: {member.name!r}")
    if not (member.isfile() or member.isdir()):
        raise ArchiveError(
            f"Archive contains unsupported entry type {member.type!r}: {member.name!r}"
        )
    raw = member.name
    if raw.startswith("/") or "\\" in raw:
        raise ArchiveError(f"Archive contains unsafe path: {raw!r}")
    normalized = _normalize_member_name(raw).rstrip("/")
    if not normalized:
        return ""
    raw_parts = normalized.split("/")
    if any(part == ".." for part in raw_parts):
        raise ArchiveError(f"Archive contains path traversal: {raw!r}")
    if any(part in ("", ".") for part in raw_parts):
        raise ArchiveError(f"Archive contains non-canonical path: {raw!r}")
    return normalized


def _validate_member_root(
    archive_name: str, raw_name: str, norm: str, extract_root: str
) -> None:
    if extract_root:
        prefix = f"{extract_root}/"
        if norm != extract_root and not norm.startswith(prefix):
            raise ArchiveError(
                f"{archive_name}: entry {raw_name!r} escapes expected root {extract_root!r}"
            )
        return
    if norm not in ("LICENSE", "NOTICE", "build", "build/checked") and not norm.startswith(
        "build/checked/"
    ):
        raise ArchiveError(f"{archive_name}: unexpected root-level entry {raw_name!r}")


def _validate_component_files(
    archive_name: str,
    component: str,
    extract_root: str,
    seen_files: set[str],
    file_modes: dict[str, int],
    checked_tar_count: int,
) -> None:
    prefix = f"{extract_root}/" if extract_root else ""
    if component == "compiler":
        required = [
            f"{prefix}LICENSE",
            f"{prefix}NOTICE",
            f"{prefix}build/rattle",
            *(f"{prefix}library/{crate}/src/lib.rt" for crate in STDLIB_CRATES),
        ]
        missing = [rel for rel in required if rel not in seen_files]
        if missing:
            raise ArchiveError(
                f"{archive_name}: missing compiler files: {', '.join(missing)}"
            )
        rattle_mode = file_modes.get(f"{prefix}build/rattle", 0)
        if not (rattle_mode & stat.S_IXUSR):
            raise ArchiveError(f"{archive_name}: build/rattle is not executable")
    elif component == "checked":
        missing = [rel for rel in ("LICENSE", "NOTICE") if rel not in seen_files]
        if missing:
            raise ArchiveError(
                f"{archive_name}: missing checked files: {', '.join(missing)}"
            )
        if checked_tar_count == 0:
            raise ArchiveError(
                f"{archive_name}: contains zero build/checked/*.tar proof archives"
            )
    elif component == "wasm":
        required = [
            f"{prefix}LICENSE",
            f"{prefix}package.json",
            f"{prefix}src/cli.ts",
            f"{prefix}host/node.js",
            f"{prefix}runtime/ygg_runtime.rt",
        ]
        missing = [rel for rel in required if rel not in seen_files]
        if missing:
            raise ArchiveError(
                f"{archive_name}: missing ygg-rattle-wasm files: {', '.join(missing)}"
            )
    else:
        raise ArchiveError(f"Unknown component {component!r}")


def _validate_inner_tar_stream(stream: IO[bytes], archive_name: str, norm: str) -> None:
    try:
        with tarfile.open(fileobj=stream, mode="r|") as inner:
            count = 0
            for inner_member in inner:
                _validate_member_safety(inner_member)
                count += 1
            if count == 0:
                raise ArchiveError(f"{archive_name}: empty checked proof tar {norm!r}")
    except ArchiveError:
        raise
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise ArchiveError(
            f"{archive_name}: invalid or truncated checked proof tar {norm!r}: {exc}"
        ) from exc


def _scan_or_extract(
    path: Path,
    component: str,
    extract_root: str,
    *,
    dest_dir: Path | None,
    strict_determinism: bool,
) -> ArchiveReport:
    if not path.is_file():
        raise ArchiveError(f"Archive does not exist: {path}")

    dest_resolved: Path | None = None
    if dest_dir is not None:
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest_resolved = dest_dir.resolve()

    seen_files: set[str] = set()
    file_modes: dict[str, int] = {}
    checked_tar_count = 0
    member_count = 0
    file_count = 0
    total_bytes = 0
    non_zero_owner = False
    non_zero_mtime = False
    seen_all: set[str] = set()
    duplicates: list[str] = []

    try:
        with open_archive_stream(path) as tf:
            for member in tf:
                member_count += 1
                norm = _validate_member_safety(member)

                if member.uid != 0 or member.gid != 0:
                    non_zero_owner = True
                if member.mtime != 0:
                    non_zero_mtime = True
                if not norm:
                    continue

                if norm in seen_all:
                    duplicates.append(norm)
                else:
                    seen_all.add(norm)

                _validate_member_root(path.name, member.name, norm, extract_root)

                is_checked_tar = (
                    member.isfile()
                    and component == "checked"
                    and norm.startswith("build/checked/")
                )
                if member.isfile():
                    file_count += 1
                    total_bytes += member.size
                    seen_files.add(norm)
                    file_modes[norm] = member.mode
                    if is_checked_tar:
                        if not _CHECKED_TAR_RE.match(norm):
                            raise ArchiveError(
                                f"{path.name}: unexpected checked proof entry {norm!r}"
                            )
                        if member.size < 512:
                            raise ArchiveError(
                                f"{path.name}: invalid checked proof tar {norm!r}"
                            )
                        checked_tar_count += 1

                if dest_resolved is not None:
                    target = (dest_resolved / norm).resolve()
                    if target != dest_resolved and dest_resolved not in target.parents:
                        raise ArchiveError(
                            f"{path.name}: resolved path escapes target: {norm!r}"
                        )
                    if member.isdir():
                        target.mkdir(parents=True, exist_ok=True)
                    else:
                        target.parent.mkdir(parents=True, exist_ok=True)
                        extracted = tf.extractfile(member)
                        if extracted is None:
                            raise ArchiveError(
                                f"{path.name}: unreadable file {norm!r}"
                            )
                        with extracted, target.open("wb") as out:
                            shutil.copyfileobj(
                                extracted, out, length=_HASH_CHUNK_BYTES
                            )
                        if is_checked_tar:
                            with target.open("rb") as verify_handle:
                                _validate_inner_tar_stream(
                                    verify_handle, path.name, norm
                                )
                        mode = stat.S_IMODE(member.mode) & 0o777
                        os.chmod(target, mode or 0o644)
                elif is_checked_tar:
                    extracted = tf.extractfile(member)
                    if extracted is None:
                        raise ArchiveError(f"{path.name}: unreadable file {norm!r}")
                    with extracted:
                        _validate_inner_tar_stream(extracted, path.name, norm)
    except (tarfile.TarError, gzip.BadGzipFile, zlib.error, EOFError) as exc:
        raise ArchiveError(f"{path.name}: corrupt or truncated archive: {exc}") from exc

    warnings: list[str] = []
    if non_zero_owner:
        warnings.append("archive has non-zero uid/gid entries")
    if non_zero_mtime:
        warnings.append("archive has non-zero mtime entries")
    if duplicates:
        raise ArchiveError(
            f"{path.name}: archive contains duplicate entries: {', '.join(duplicates[:5])}"
        )
    if strict_determinism and warnings:
        raise ArchiveError(
            f"{path.name}: determinism check failed: {'; '.join(warnings)}"
        )

    _validate_component_files(
        path.name,
        component,
        extract_root,
        seen_files,
        file_modes,
        checked_tar_count,
    )

    return ArchiveReport(
        path=path,
        component=component,
        member_count=member_count,
        file_count=file_count,
        total_uncompressed_bytes=total_bytes,
        checked_tar_count=checked_tar_count,
        determinism_warnings=tuple(warnings),
    )


def inspect_archive(
    path: Path,
    component: str,
    extract_root: str,
    *,
    strict_determinism: bool = False,
) -> ArchiveReport:
    """Validate archive safety, layout, and determinism without extracting."""
    return _scan_or_extract(
        path,
        component,
        extract_root,
        dest_dir=None,
        strict_determinism=strict_determinism,
    )


def safe_extract(
    path: Path,
    dest_dir: Path,
    component: str,
    extract_root: str,
    *,
    strict_determinism: bool = False,
) -> ArchiveReport:
    """Validate and safely extract a release archive into dest_dir."""
    return _scan_or_extract(
        path,
        component,
        extract_root,
        dest_dir=dest_dir,
        strict_determinism=strict_determinism,
    )
