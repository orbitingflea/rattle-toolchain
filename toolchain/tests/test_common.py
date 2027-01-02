"""Tests for shared stdlib DAG, hardened locking, symlink-safe hashing, and Node detection."""

from __future__ import annotations

import os
import stat
import subprocess
import sys
from pathlib import Path
from types import MappingProxyType

import pytest

from toolchain.common import (
    ALL_LIBRARY_CRATES,
    MIN_NODE_VERSION,
    STDLIB_CRATES,
    STDLIB_DAG,
    STDLIB_DEPS,
    collect_source_files,
    compute_stdlib_fingerprint,
    detect_node_version,
    file_lock,
)


class _CustomError(RuntimeError):
    pass


def test_canonical_stdlib_dag_consistency() -> None:
    assert STDLIB_CRATES == tuple(name for name, _ in STDLIB_DAG)
    assert ALL_LIBRARY_CRATES == ",".join(STDLIB_CRATES)
    seen: set[str] = set()
    for crate, deps in STDLIB_DAG:
        assert STDLIB_DEPS[crate] == deps
        assert set(deps).issubset(seen)
        seen.add(crate)
    assert isinstance(STDLIB_DEPS, MappingProxyType)


def test_file_lock_hardening_and_timeout(tmp_path: Path) -> None:
    lock_path = tmp_path / "locks" / "work.lock"
    with file_lock(lock_path, shared=True, error_type=_CustomError) as first_id:
        with file_lock(lock_path, shared=True, error_type=_CustomError) as second_id:
            assert second_id == first_id
        with (
            pytest.raises(subprocess.TimeoutExpired),
            file_lock(lock_path, shared=False, timeout=0.05, error_type=_CustomError),
        ):
            pass

        alias = tmp_path / "locks" / "alias.lock"
        alias.symlink_to(lock_path)
        with (
            pytest.raises(_CustomError, match="aliased lock file"),
            file_lock(
                alias,
                shared=False,
                distinct_from=(first_id,),
                error_type=_CustomError,
            ),
        ):
            pass

    lock_path.chmod(0o444)
    with (
        file_lock(lock_path, shared=False, timeout=1.0, error_type=_CustomError),
        pytest.raises(subprocess.TimeoutExpired),
        file_lock(lock_path, shared=False, timeout=0.05, error_type=_CustomError),
    ):
        pass

    fifo = tmp_path / "pipe.lock"
    os.mkfifo(fifo)
    with (
        pytest.raises(_CustomError, match="not a regular file"),
        file_lock(fifo, timeout=0.1, error_type=_CustomError),
    ):
        pass


def test_collect_source_files_symlinks_cycles_and_deep_tree(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "lib.rt").write_text("fn a() {}\n", encoding="utf-8")
    (src / "notes.txt").write_text("ignore\n", encoding="utf-8")

    external = tmp_path / "external"
    external.mkdir()
    (external / "ext.rt").write_text("fn ext() {}\n", encoding="utf-8")
    (src / "linked").symlink_to(external, target_is_directory=True)
    (src / "linked_dup").symlink_to(external, target_is_directory=True)
    (src / "self_loop").symlink_to(src, target_is_directory=True)
    (src / "broken").symlink_to(tmp_path / "missing")

    rt_files = collect_source_files(src)
    rel_rt = [p.relative_to(src).as_posix() for p in rt_files]
    assert rel_rt == ["lib.rt", "linked/ext.rt", "linked_dup/ext.rt"]

    all_files = collect_source_files(src, suffixes=None)
    rel_all = [p.relative_to(src).as_posix() for p in all_files]
    assert rel_all == ["lib.rt", "linked/ext.rt", "linked_dup/ext.rt", "notes.txt"]

    deep_root = tmp_path / "deep"
    cur = deep_root
    depth = sys.getrecursionlimit() + 50
    for _ in range(depth):
        cur = cur / "a"
        cur.mkdir(parents=True, exist_ok=True)
    leaf = cur / "leaf.rt"
    leaf.write_text("fn deep() {}\n", encoding="utf-8")
    assert collect_source_files(deep_root) == [leaf]


def test_compute_stdlib_fingerprint_tracks_symlinked_sources_and_extras(
    tmp_path: Path,
) -> None:
    compiler = tmp_path / "rattle"
    compiler.write_bytes(b"fake-compiler")
    lib_dir = tmp_path / "library"
    for crate in STDLIB_CRATES:
        src = lib_dir / crate / "src"
        src.mkdir(parents=True)
        (src / "lib.rt").write_text(f"// {crate}\n", encoding="utf-8")

    ext = tmp_path / "ext"
    ext.mkdir()
    ext_file = ext / "extra.rt"
    ext_file.write_text("fn v1() {}\n", encoding="utf-8")
    (lib_dir / "core" / "src" / "linked").symlink_to(ext, target_is_directory=True)
    (lib_dir / "core" / "src" / "cycle").symlink_to(
        lib_dir / "core" / "src", target_is_directory=True
    )

    fp1 = compute_stdlib_fingerprint(compiler, lib_dir, namespace="test-v1", length=24)
    assert len(fp1) == 24
    ext_file.write_text("fn v2() {}\n", encoding="utf-8")
    fp2 = compute_stdlib_fingerprint(compiler, lib_dir, namespace="test-v1", length=24)
    assert fp2 != fp1

    fp_extra = compute_stdlib_fingerprint(
        compiler,
        lib_dir,
        namespace="test-v1",
        extra=(("max_type_depth", "128"),),
        length=24,
    )
    assert fp_extra != fp2

    (lib_dir / "std" / "src" / "lib.rt").unlink()
    with pytest.raises(_CustomError, match="Missing stdlib crate source"):
        compute_stdlib_fingerprint(
            compiler,
            lib_dir,
            namespace="test-v1",
            require_lib_rt=True,
            error_type=_CustomError,
        )


def _write_fake_node(bin_dir: Path, body: str) -> Path:
    bin_dir.mkdir(parents=True, exist_ok=True)
    node = bin_dir / "node"
    node.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
    node.chmod(stat.S_IRWXU)
    return node


def test_detect_node_version_bounds_and_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bin_dir = tmp_path / "bin"
    monkeypatch.setenv("PATH", str(bin_dir))

    with pytest.raises(_CustomError, match="not found on PATH"):
        detect_node_version(error_type=_CustomError)

    _write_fake_node(bin_dir, "echo v22.14.0")
    node_bin, version = detect_node_version(error_type=_CustomError)
    assert Path(node_bin) == bin_dir / "node"
    assert version == (22, 14, 0)
    assert version >= MIN_NODE_VERSION

    _write_fake_node(bin_dir, "echo v22.6")
    _, short_version = detect_node_version(error_type=_CustomError)
    assert short_version == (22, 6, 0)

    _write_fake_node(bin_dir, "echo v20.11.1")
    with pytest.raises(_CustomError, match="found 20.11.1"):
        detect_node_version(error_type=_CustomError)

    _write_fake_node(bin_dir, "echo not-a-version")
    with pytest.raises(_CustomError, match="Unrecognized Node.js version"):
        detect_node_version(error_type=_CustomError)

    _write_fake_node(bin_dir, "echo boom >&2; exit 2")
    with pytest.raises(_CustomError, match="boom"):
        detect_node_version(error_type=_CustomError)

    _write_fake_node(
        bin_dir, f'exec "{sys.executable}" -c "import time; time.sleep(5)"'
    )
    with pytest.raises(_CustomError, match="timed out") as exc_info:
        detect_node_version(timeout=0.1, error_type=_CustomError)
    assert isinstance(exc_info.value.__cause__, subprocess.TimeoutExpired)
