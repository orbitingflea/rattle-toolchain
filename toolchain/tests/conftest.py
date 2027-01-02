"""Shared synthetic fixtures for rattle-toolchain tests."""

from __future__ import annotations

import json
import os
import stat
import tarfile
from pathlib import Path

import pytest

from toolchain.manifest import STDLIB_CRATES, Manifest, load_manifest
from toolchain.package import PackageResult, package_release

RATTLE_COMMIT = "1111111111222222222233333333334444444444"
WASM_COMMIT = "aaaaaaaabbbbbbbbccccccccddddddddeeeeeeee"
CHECKED_HASH = "a" * 64


def _make_stub_rattle_bin(path: Path) -> None:
    script = """#!/usr/bin/env python3
import pathlib, sys
args = sys.argv[1:]
if not args or args[0] != "interface":
    sys.exit(2)
out = pathlib.Path(args[args.index("--output") + 1])
out.write_bytes(b"stub-rti-interface")
"""
    path.write_text(script, encoding="utf-8")
    os.chmod(path, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)


def create_synthetic_upstreams(root: Path) -> tuple[Path, Path]:
    """Create minimal upstream rattle and ygg-rattle-wasm directories."""
    rattle_dir = root / "upstream-rattle"
    pkg_dir = rattle_dir / "rattle"
    (pkg_dir / "build" / "checked").mkdir(parents=True)
    (rattle_dir / "LICENSE").write_text("Apache-2.0\n", encoding="utf-8")
    (pkg_dir / "NOTICE").write_text("Rattle NOTICE\n", encoding="utf-8")
    _make_stub_rattle_bin(pkg_dir / "build" / "rattle")

    for crate in STDLIB_CRATES:
        src_dir = pkg_dir / "library" / crate / "src"
        src_dir.mkdir(parents=True)
        (src_dir / "lib.rt").write_text(f"// {crate}\n", encoding="utf-8")

    real_file = pkg_dir / "library" / "core" / "src" / "extra.rt"
    real_file.write_text("pub fn helper() -> u64 { 1 }\n", encoding="utf-8")
    os.symlink("extra.rt", pkg_dir / "library" / "core" / "src" / "linked.rt")

    checked_tar = pkg_dir / "build" / "checked" / f"{CHECKED_HASH}.tar"
    with tarfile.open(checked_tar, "w") as tf:
        dummy = root / "proof.txt"
        dummy.write_text("proof\n", encoding="utf-8")
        tf.add(dummy, arcname="proof.txt")

    wasm_dir = root / "upstream-wasm"
    (wasm_dir / "src").mkdir(parents=True)
    (wasm_dir / "host").mkdir(parents=True)
    (wasm_dir / "runtime").mkdir(parents=True)
    (wasm_dir / ".git").mkdir(parents=True)
    (wasm_dir / "node_modules" / "pkg").mkdir(parents=True)
    (wasm_dir / "build").mkdir(parents=True)
    (wasm_dir / "LICENSE").write_text("MIT\n", encoding="utf-8")
    (wasm_dir / "package.json").write_text('{"name":"ygg-rattle-wasm"}\n', encoding="utf-8")
    (wasm_dir / "src" / "cli.ts").write_text("console.log('stub');\n", encoding="utf-8")
    (wasm_dir / "host" / "node.js").write_text("export function run() {}\n", encoding="utf-8")
    (wasm_dir / "runtime" / "ygg_runtime.rt").write_text("// runtime\n", encoding="utf-8")
    (wasm_dir / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (wasm_dir / "node_modules" / "pkg" / "index.js").write_text("module.exports={};\n", encoding="utf-8")
    (wasm_dir / "build" / "stale.wasm").write_bytes(b"\x00asm")
    os.symlink("cli.ts", wasm_dir / "src" / "cli_link.ts")

    return rattle_dir, wasm_dir


@pytest.fixture()
def packaged_release(tmp_path: Path) -> tuple[Path, Manifest, PackageResult]:
    """Build a synthetic release dir + matching manifest file."""
    rattle_dir, wasm_dir = create_synthetic_upstreams(tmp_path)
    out_dir = tmp_path / "dist"
    result = package_release(
        rattle_dir=rattle_dir,
        wasm_dir=wasm_dir,
        rattle_commit=RATTLE_COMMIT,
        wasm_commit=WASM_COMMIT,
        out_dir=out_dir,
        zstd_level=1,
    )
    manifest_path = tmp_path / "releases.json"
    manifest_data = {
        "schema_version": 1,
        "repository": "orbitingflea/rattle-toolchain",
        "default_release": result.release.tag,
        "releases": {result.release.tag: result.release.to_dict()},
    }
    manifest_path.write_text(json.dumps(manifest_data, indent=2), encoding="utf-8")
    return out_dir, load_manifest(manifest_path), result
