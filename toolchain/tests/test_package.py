"""Tests for deterministic release packaging and symlink dereferencing."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from toolchain.archive import open_archive_stream, parse_sha256sums
from toolchain.package import PackageError, package_release
from toolchain.tests.conftest import (
    RATTLE_COMMIT,
    WASM_COMMIT,
    create_synthetic_upstreams,
)


def test_package_is_reproducible_and_dereferences_symlinks(tmp_path: Path) -> None:
    rattle_dir, wasm_dir = create_synthetic_upstreams(tmp_path)
    out1 = tmp_path / "dist1"
    out2 = tmp_path / "dist2"

    res1 = package_release(
        rattle_dir=rattle_dir,
        wasm_dir=wasm_dir,
        rattle_commit=RATTLE_COMMIT,
        wasm_commit=WASM_COMMIT,
        out_dir=out1,
        zstd_level=1,
    )
    res2 = package_release(
        rattle_dir=rattle_dir,
        wasm_dir=wasm_dir,
        rattle_commit=RATTLE_COMMIT,
        wasm_commit=WASM_COMMIT,
        out_dir=out2,
        zstd_level=1,
    )

    assert res1.release.tag == f"rattle-{RATTLE_COMMIT[:9]}-wasm-{WASM_COMMIT[:7]}"
    for comp in ("compiler", "checked", "wasm"):
        assert res1.release.assets[comp].sha256 == res2.release.assets[comp].sha256
        assert res1.release.assets[comp].size == res2.release.assets[comp].size
    assert res1.checksums_path.read_text(encoding="utf-8") == res2.checksums_path.read_text(
        encoding="utf-8"
    )
    assert parse_sha256sums(res1.checksums_path.read_text(encoding="utf-8")) == (
        res1.release.expected_sha256sums()
    )

    compiler_archive = out1 / res1.release.assets["compiler"].filename
    with open_archive_stream(compiler_archive) as tf:
        members = list(tf)
    assert all(not m.issym() and not m.islnk() for m in members)
    names = {m.name for m in members}
    assert f"rattle-{RATTLE_COMMIT[:9]}/library/core/src/linked.rt" in names

    wasm_archive = out1 / res1.release.assets["wasm"].filename
    with open_archive_stream(wasm_archive) as tf:
        wasm_names = {m.name for m in tf}
    assert f"ygg-rattle-wasm-{WASM_COMMIT[:7]}/src/cli_link.ts" in wasm_names
    assert not any(".git" in n or "node_modules" in n or "/build" in n for n in wasm_names)


def test_package_rejects_bad_inputs(tmp_path: Path) -> None:
    rattle_dir, wasm_dir = create_synthetic_upstreams(tmp_path)
    with pytest.raises(PackageError, match="rattle_commit"):
        package_release(
            rattle_dir=rattle_dir,
            wasm_dir=wasm_dir,
            rattle_commit="short",
            wasm_commit=WASM_COMMIT,
            out_dir=tmp_path / "out",
        )

    os.chmod(rattle_dir / "rattle" / "build" / "rattle", 0o644)
    with pytest.raises(PackageError, match="not executable"):
        package_release(
            rattle_dir=rattle_dir,
            wasm_dir=wasm_dir,
            rattle_commit=RATTLE_COMMIT,
            wasm_commit=WASM_COMMIT,
            out_dir=tmp_path / "out2",
        )
