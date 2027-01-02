"""Tests for deterministic release packaging and symlink dereferencing."""

from __future__ import annotations

import os
import sys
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


def test_package_preserves_dotfiles_and_blocks_escapes_and_nested_out_dir(
    tmp_path: Path,
) -> None:
    rattle_dir, wasm_dir = create_synthetic_upstreams(tmp_path)
    (wasm_dir / "src" / ".config").write_text("dot\n", encoding="utf-8")
    (wasm_dir / "src" / "config").write_text("plain\n", encoding="utf-8")
    (wasm_dir / ".env").write_text("SECRET=1\n", encoding="utf-8")
    (wasm_dir / ".git" / "HEAD").unlink()
    (wasm_dir / ".git").rmdir()
    (wasm_dir / ".git").write_text("gitdir: /work/host/path\n", encoding="utf-8")
    (rattle_dir / "rattle" / "library" / "core" / "BUILD.bazel").write_text(
        "# bazel\n", encoding="utf-8"
    )

    with pytest.raises(PackageError, match="must not be inside"):
        package_release(
            rattle_dir=rattle_dir,
            wasm_dir=wasm_dir,
            rattle_commit=RATTLE_COMMIT,
            wasm_commit=WASM_COMMIT,
            out_dir=wasm_dir / "dist",
        )

    out_dir = tmp_path / "dist-dot"
    res = package_release(
        rattle_dir=rattle_dir,
        wasm_dir=wasm_dir,
        rattle_commit=RATTLE_COMMIT,
        wasm_commit=WASM_COMMIT,
        out_dir=out_dir,
        zstd_level=1,
    )
    wasm_archive = out_dir / res.release.assets["wasm"].filename
    with open_archive_stream(wasm_archive) as tf:
        wasm_names = {m.name for m in tf}
    assert f"ygg-rattle-wasm-{WASM_COMMIT[:7]}/src/.config" in wasm_names
    assert f"ygg-rattle-wasm-{WASM_COMMIT[:7]}/src/config" in wasm_names
    assert f"ygg-rattle-wasm-{WASM_COMMIT[:7]}/.git" not in wasm_names
    assert f"ygg-rattle-wasm-{WASM_COMMIT[:7]}/.env" not in wasm_names

    compiler_archive = out_dir / res.release.assets["compiler"].filename
    with open_archive_stream(compiler_archive) as tf:
        compiler_names = {m.name for m in tf}
    assert f"rattle-{RATTLE_COMMIT[:9]}/library/core/BUILD.bazel" not in compiler_names

    outside = tmp_path / "secret.txt"
    outside.write_text("outside\n", encoding="utf-8")
    os.symlink(outside, wasm_dir / "src" / "escape.ts")
    with pytest.raises(PackageError, match="escapes source tree"):
        package_release(
            rattle_dir=rattle_dir,
            wasm_dir=wasm_dir,
            rattle_commit=RATTLE_COMMIT,
            wasm_commit=WASM_COMMIT,
            out_dir=tmp_path / "dist-escape",
        )


def test_package_rejects_mutual_symlink_cycle_and_allows_diamond_dag(
    tmp_path: Path,
) -> None:
    rattle_dir, wasm_dir = create_synthetic_upstreams(tmp_path)
    shared = wasm_dir / "src" / "shared"
    shared.mkdir()
    (shared / "util.ts").write_text("export const x = 1;\n", encoding="utf-8")
    (wasm_dir / "src" / "d1").mkdir()
    (wasm_dir / "src" / "d2").mkdir()
    os.symlink("../shared", wasm_dir / "src" / "d1" / "ref")
    os.symlink("../shared", wasm_dir / "src" / "d2" / "ref")

    out_dag = tmp_path / "dist-dag"
    res = package_release(
        rattle_dir=rattle_dir,
        wasm_dir=wasm_dir,
        rattle_commit=RATTLE_COMMIT,
        wasm_commit=WASM_COMMIT,
        out_dir=out_dag,
        zstd_level=1,
    )
    wasm_archive = out_dag / res.release.assets["wasm"].filename
    with open_archive_stream(wasm_archive) as tf:
        wasm_names = {m.name for m in tf}
    assert f"ygg-rattle-wasm-{WASM_COMMIT[:7]}/src/d1/ref/util.ts" in wasm_names
    assert f"ygg-rattle-wasm-{WASM_COMMIT[:7]}/src/d2/ref/util.ts" in wasm_names

    dir_a = wasm_dir / "src" / "cycle_a"
    dir_b = wasm_dir / "src" / "cycle_b"
    dir_a.mkdir()
    dir_b.mkdir()
    os.symlink("../cycle_b", dir_a / "to_b")
    os.symlink("../cycle_a", dir_b / "to_a")

    with pytest.raises(PackageError, match="Symlink cycle detected"):
        package_release(
            rattle_dir=rattle_dir,
            wasm_dir=wasm_dir,
            rattle_commit=RATTLE_COMMIT,
            wasm_commit=WASM_COMMIT,
            out_dir=tmp_path / "dist-cycle",
            zstd_level=1,
        )

    (dir_a / "to_b").unlink()
    (dir_b / "to_a").unlink()
    os.symlink("nonexistent", wasm_dir / "node_modules" / "broken_bin")
    os.symlink("..", wasm_dir / "src" / "up")
    with pytest.raises(PackageError, match=r"Symlink cycle detected.*src/up$"):
        package_release(
            rattle_dir=rattle_dir,
            wasm_dir=wasm_dir,
            rattle_commit=RATTLE_COMMIT,
            wasm_commit=WASM_COMMIT,
            out_dir=tmp_path / "dist-up-cycle",
            zstd_level=1,
        )


def test_package_detects_upward_cycle_through_symlinked_subdir(tmp_path: Path) -> None:
    rattle_dir, wasm_dir = create_synthetic_upstreams(tmp_path)
    vendor = wasm_dir / "vendor"
    sub = vendor / "sub"
    other = vendor / "other"
    sub.mkdir(parents=True)
    other.mkdir()
    (other / "ok.ts").write_text("export const ok = true;\n", encoding="utf-8")
    os.symlink("../vendor/sub", wasm_dir / "src" / "link")
    os.symlink("nonexistent", vendor / "broken")
    os.symlink("..", sub / "up")

    with pytest.raises(PackageError, match=r"Symlink cycle detected.*src/link/up$"):
        package_release(
            rattle_dir=rattle_dir,
            wasm_dir=wasm_dir,
            rattle_commit=RATTLE_COMMIT,
            wasm_commit=WASM_COMMIT,
            out_dir=tmp_path / "dist-vendor-cycle",
            zstd_level=1,
        )

    (sub / "up").unlink()
    (vendor / "broken").unlink()
    os.symlink("../other", sub / "peer")
    os.symlink("../vendor", wasm_dir / "src" / "vendor_ref")

    out_ok = tmp_path / "dist-vendor-dag"
    res = package_release(
        rattle_dir=rattle_dir,
        wasm_dir=wasm_dir,
        rattle_commit=RATTLE_COMMIT,
        wasm_commit=WASM_COMMIT,
        out_dir=out_ok,
        zstd_level=1,
    )
    wasm_archive = out_ok / res.release.assets["wasm"].filename
    with open_archive_stream(wasm_archive) as tf:
        wasm_names = {m.name for m in tf}
    assert f"ygg-rattle-wasm-{WASM_COMMIT[:7]}/src/link/peer/ok.ts" in wasm_names
    assert f"ygg-rattle-wasm-{WASM_COMMIT[:7]}/src/vendor_ref/other/ok.ts" in wasm_names


def test_package_skips_cyclic_excluded_file_symlink(tmp_path: Path) -> None:
    rattle_dir, wasm_dir = create_synthetic_upstreams(tmp_path)
    os.symlink(".DS_Store", wasm_dir / "src" / ".DS_Store")

    out_dir = tmp_path / "dist-ds-store-cycle"
    res = package_release(
        rattle_dir=rattle_dir,
        wasm_dir=wasm_dir,
        rattle_commit=RATTLE_COMMIT,
        wasm_commit=WASM_COMMIT,
        out_dir=out_dir,
        zstd_level=1,
    )
    wasm_archive = out_dir / res.release.assets["wasm"].filename
    with open_archive_stream(wasm_archive) as tf:
        wasm_names = {m.name for m in tf}
    assert not any(name.endswith(".DS_Store") for name in wasm_names)

    os.symlink("loop.ts", wasm_dir / "src" / "loop.ts")
    with pytest.raises(PackageError, match=r"Symlink cycle detected.*src/loop\.ts$"):
        package_release(
            rattle_dir=rattle_dir,
            wasm_dir=wasm_dir,
            rattle_commit=RATTLE_COMMIT,
            wasm_commit=WASM_COMMIT,
            out_dir=tmp_path / "dist-loop-file",
            zstd_level=1,
        )


def test_package_traverses_directory_deeper_than_recursion_limit(
    tmp_path: Path,
) -> None:
    rattle_dir, wasm_dir = create_synthetic_upstreams(tmp_path)
    depth = sys.getrecursionlimit() + 50
    deep_dir = wasm_dir / "src"
    for _ in range(depth):
        deep_dir = deep_dir / "a"
        deep_dir.mkdir()
    (deep_dir / "leaf.ts").write_text("export const deep = 1;\n", encoding="utf-8")

    out_dir = tmp_path / "dist-deep"
    res = package_release(
        rattle_dir=rattle_dir,
        wasm_dir=wasm_dir,
        rattle_commit=RATTLE_COMMIT,
        wasm_commit=WASM_COMMIT,
        out_dir=out_dir,
        zstd_level=1,
    )
    wasm_archive = out_dir / res.release.assets["wasm"].filename
    with open_archive_stream(wasm_archive) as tf:
        wasm_names = {m.name for m in tf}
    expected_leaf = (
        f"ygg-rattle-wasm-{WASM_COMMIT[:7]}/src/" + "/".join(["a"] * depth) + "/leaf.ts"
    )
    assert expected_leaf in wasm_names
