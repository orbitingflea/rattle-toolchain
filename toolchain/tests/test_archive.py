"""Tests for tar safety, layout validation, extraction, and SHA256SUMS parsing."""

from __future__ import annotations

import io
import subprocess
import tarfile
from pathlib import Path

import pytest

from toolchain.archive import (
    ArchiveError,
    format_sha256sums,
    inspect_archive,
    open_archive_stream,
    parse_sha256sums,
    safe_extract,
)


def _write_tar_gz(path: Path, members: list[tuple[tarfile.TarInfo, bytes | None]]) -> Path:
    with tarfile.open(path, "w:gz") as tf:
        for info, payload in members:
            if payload is None:
                tf.addfile(info)
            else:
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
    return path


def _file_info(name: str, mode: int = 0o644, uid: int = 0, mtime: int = 0) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name=name)
    info.type = tarfile.REGTYPE
    info.mode = mode
    info.uid = uid
    info.gid = uid
    info.mtime = mtime
    return info


def test_sha256sums_roundtrip_and_errors() -> None:
    d1 = "a" * 64
    d2 = "b" * 64
    text = format_sha256sums({"one.tar.zst": d1, "two.tar.gz": d2})
    assert parse_sha256sums(text) == {"one.tar.zst": d1, "two.tar.gz": d2}

    with pytest.raises(ArchiveError, match="Malformed"):
        parse_sha256sums("not-a-valid-line\n")
    with pytest.raises(ArchiveError, match="Duplicate"):
        parse_sha256sums(f"{d1}  dup.tar\n{d2}  dup.tar\n")
    with pytest.raises(ArchiveError, match="empty"):
        parse_sha256sums("   \n\n")


def test_rejects_symlink_in_archive(tmp_path: Path) -> None:
    sym = tarfile.TarInfo("ygg-rattle-wasm-1234567/link")
    sym.type = tarfile.SYMTYPE
    sym.linkname = "/etc/passwd"
    archive = _write_tar_gz(tmp_path / "bad.tar.gz", [(sym, None)])
    with pytest.raises(ArchiveError, match="forbidden link"):
        inspect_archive(archive, "wasm", "ygg-rattle-wasm-1234567")


def test_rejects_symlink_in_zst_archive_preserving_error(tmp_path: Path) -> None:
    tar_path = tmp_path / "bad.tar"
    zst_path = tmp_path / "bad.tar.zst"
    with tarfile.open(tar_path, "w") as tf:
        sym = tarfile.TarInfo("rattle-111111111/link")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/etc/passwd"
        tf.addfile(sym)
        payload = b"x" * (2 << 20)
        big = _file_info("rattle-111111111/LICENSE")
        big.size = len(payload)
        tf.addfile(big, io.BytesIO(payload))
    subprocess.run(["zstd", "-1", "-f", str(tar_path), "-o", str(zst_path)], check=True)
    with pytest.raises(ArchiveError, match="forbidden link"):
        inspect_archive(zst_path, "compiler", "rattle-111111111")


def test_rejects_path_traversal_and_absolute_paths(tmp_path: Path) -> None:
    traversal = _write_tar_gz(
        tmp_path / "trav.tar.gz",
        [(_file_info("ygg-rattle-wasm-1234567/../../evil"), b"x")],
    )
    with pytest.raises(ArchiveError, match="path traversal"):
        inspect_archive(traversal, "wasm", "ygg-rattle-wasm-1234567")

    absolute = _write_tar_gz(
        tmp_path / "abs.tar.gz",
        [(_file_info("/etc/passwd"), b"x")],
    )
    with pytest.raises(ArchiveError, match="unsafe path"):
        inspect_archive(absolute, "wasm", "ygg-rattle-wasm-1234567")

    double_slash = _write_tar_gz(
        tmp_path / "dbl.tar.gz",
        [(_file_info("ygg-rattle-wasm-1234567//src/cli.ts"), b"x")],
    )
    with pytest.raises(ArchiveError, match="non-canonical path"):
        inspect_archive(double_slash, "wasm", "ygg-rattle-wasm-1234567")


def test_rejects_corrupt_archive_and_non_tar_checked_proof(tmp_path: Path) -> None:
    corrupt = tmp_path / "corrupt.tar.gz"
    corrupt.write_bytes(b"not-a-gzip-file")
    with pytest.raises(ArchiveError, match="corrupt or truncated"):
        inspect_archive(corrupt, "wasm", "ygg-rattle-wasm-1234567")

    bad_checked = _write_tar_gz(
        tmp_path / "bad-checked.tar.gz",
        [
            (_file_info("LICENSE"), b"Apache"),
            (_file_info("NOTICE"), b"Notice"),
            (_file_info(f"build/checked/{'b' * 64}.tar"), b"not-a-tar" * 100),
        ],
    )
    with pytest.raises(ArchiveError, match="invalid or truncated checked proof tar"):
        inspect_archive(bad_checked, "checked", "")


def test_rejects_root_escape_and_duplicates(tmp_path: Path) -> None:
    escaped = _write_tar_gz(
        tmp_path / "escape.tar.gz",
        [(_file_info("wrong-root/LICENSE"), b"MIT")],
    )
    with pytest.raises(ArchiveError, match="escapes expected root"):
        inspect_archive(escaped, "wasm", "ygg-rattle-wasm-1234567")

    root = "ygg-rattle-wasm-1234567"
    duped = _write_tar_gz(
        tmp_path / "dup.tar.gz",
        [
            (_file_info(f"{root}/LICENSE"), b"MIT"),
            (_file_info(f"{root}/LICENSE"), b"MIT"),
            (_file_info(f"{root}/package.json"), b"{}"),
            (_file_info(f"{root}/src/cli.ts"), b""),
            (_file_info(f"{root}/host/node.js"), b""),
            (_file_info(f"{root}/runtime/ygg_runtime.rt"), b""),
        ],
    )
    with pytest.raises(ArchiveError, match="duplicate entries"):
        inspect_archive(duped, "wasm", root)


def test_strict_determinism_checks_uid_and_mtime(tmp_path: Path) -> None:
    root = "ygg-rattle-wasm-1234567"
    archive = _write_tar_gz(
        tmp_path / "nondet.tar.gz",
        [
            (_file_info(f"{root}/LICENSE", uid=1000, mtime=12345), b"MIT"),
            (_file_info(f"{root}/package.json"), b"{}"),
            (_file_info(f"{root}/src/cli.ts"), b""),
            (_file_info(f"{root}/host/node.js"), b""),
            (_file_info(f"{root}/runtime/ygg_runtime.rt"), b""),
        ],
    )
    report = inspect_archive(archive, "wasm", root, strict_determinism=False)
    assert len(report.determinism_warnings) == 2

    with pytest.raises(ArchiveError, match="determinism check failed"):
        inspect_archive(archive, "wasm", root, strict_determinism=True)


def test_safe_extract_unpacks_valid_wasm_archive(tmp_path: Path) -> None:
    root = "ygg-rattle-wasm-1234567"
    archive = _write_tar_gz(
        tmp_path / "ok.tar.gz",
        [
            (_file_info(f"{root}/LICENSE"), b"MIT"),
            (_file_info(f"{root}/package.json"), b"{}"),
            (_file_info(f"{root}/src/cli.ts"), b"console.log(1);"),
            (_file_info(f"{root}/host/node.js"), b""),
            (_file_info(f"{root}/runtime/ygg_runtime.rt"), b""),
        ],
    )
    dest = tmp_path / "out"
    report = safe_extract(archive, dest, "wasm", root, strict_determinism=True)
    assert report.file_count == 5
    assert (dest / root / "src" / "cli.ts").read_text(encoding="utf-8") == "console.log(1);"


def test_open_archive_stream_handles_padded_zst_and_catches_trailing_corruption(
    tmp_path: Path,
) -> None:
    root = "ygg-rattle-wasm-1234567"
    tar_path = tmp_path / "padded.tar"
    zst_path = tmp_path / "padded.tar.zst"
    with tarfile.open(tar_path, "w") as tf:
        for rel, payload in (
            (f"{root}/LICENSE", b"MIT"),
            (f"{root}/package.json", b"{}"),
            (f"{root}/src/cli.ts", b"console.log(1);"),
            (f"{root}/host/node.js", b""),
            (f"{root}/runtime/ygg_runtime.rt", b""),
        ):
            info = _file_info(rel)
            info.size = len(payload)
            tf.addfile(info, io.BytesIO(payload))
    with tar_path.open("ab") as handle:
        handle.write(b"\0" * (256 * 1024))
    subprocess.run(["zstd", "-1", "-f", str(tar_path), "-o", str(zst_path)], check=True)

    with open_archive_stream(zst_path) as tf:
        names = [m.name for m in tf]
    assert f"{root}/src/cli.ts" in names
    report = inspect_archive(zst_path, "wasm", root, strict_determinism=True)
    assert report.file_count == 5

    corrupt_zst = tmp_path / "corrupt-tail.tar.zst"
    corrupt_zst.write_bytes(zst_path.read_bytes() + b"not-a-valid-zstd-frame")
    with pytest.raises(ArchiveError, match="zstd decompression failed"):
        inspect_archive(corrupt_zst, "wasm", root)
