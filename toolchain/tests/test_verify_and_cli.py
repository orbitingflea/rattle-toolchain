"""Tests for release verification and CLI subcommands."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from toolchain.cli import main
from toolchain.manifest import Manifest, default_repo_root
from toolchain.package import PackageResult
from toolchain.tests.conftest import (
    RATTLE_COMMIT,
    WASM_COMMIT,
    create_synthetic_upstreams,
)
from toolchain.verify import verify_release


def test_verify_local_release_and_detect_tampering(
    tmp_path: Path, packaged_release: tuple[Path, Manifest, PackageResult]
) -> None:
    dist_dir, manifest, _ = packaged_release
    release = manifest.get_release()

    report = verify_release(
        manifest,
        release,
        components=("compiler", "checked", "wasm"),
        local_dir=dist_dir,
        check_notices=False,
        run_smoke=False,
        strict_determinism=True,
    )
    assert report.ok
    check_map = {c.name: c.status for c in report.checks}
    assert check_map["checksums:file"] == "ok"
    assert check_map["archive:compiler"] == "ok"
    assert check_map["archive:checked"] == "ok"
    assert check_map["archive:wasm"] == "ok"

    report_smoke = verify_release(
        manifest,
        release,
        components=("compiler",),
        local_dir=dist_dir,
        check_notices=False,
        run_smoke=True,
        strict_determinism=True,
    )
    assert report_smoke.ok
    assert any(c.name == "smoke:compiler" and c.status == "ok" for c in report_smoke.checks)

    sums_path = dist_dir / "SHA256SUMS.txt"
    sums_path.write_text("0" * 64 + "  wrong.tar.zst\n", encoding="utf-8")
    bad_report = verify_release(
        manifest,
        release,
        components=("wasm",),
        local_dir=dist_dir,
        check_notices=False,
        run_smoke=False,
    )
    assert not bad_report.ok
    assert any(c.name == "checksums:file" and c.status == "failed" for c in bad_report.checks)

    missing_wasm_smoke = verify_release(
        manifest,
        release,
        components=("wasm",),
        local_dir=dist_dir,
        check_notices=False,
        run_smoke=True,
        require_wasm_smoke=True,
    )
    assert not missing_wasm_smoke.ok
    assert any(
        c.name == "smoke:wasm" and c.status == "failed"
        for c in missing_wasm_smoke.checks
    )

    disabled_wasm_smoke = verify_release(
        manifest,
        release,
        components=("compiler", "wasm"),
        local_dir=dist_dir,
        check_notices=False,
        run_smoke=False,
        require_wasm_smoke=True,
    )
    assert not disabled_wasm_smoke.ok
    assert any(
        c.name == "smoke:wasm" and c.status == "failed"
        for c in disabled_wasm_smoke.checks
    )


def test_cli_subcommands_end_to_end(
    tmp_path: Path,
    packaged_release: tuple[Path, Manifest, PackageResult],
    capsys,
) -> None:
    dist_dir, _, _ = packaged_release
    manifest_path = tmp_path / "releases.json"
    cache_dir = tmp_path / "cli-cache"

    assert main(["list", "--manifest", str(manifest_path), "--json"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert listed["schema_version"] == 1

    assert (
        main(
            [
                "fetch",
                "--manifest",
                str(manifest_path),
                "--source-dir",
                str(dist_dir),
                "--cache-dir",
                str(cache_dir),
                "--components",
                "compiler,wasm",
                "--json",
            ]
        )
        == 0
    )
    fetched = json.loads(capsys.readouterr().out)
    assert set(fetched["components"]) == {"compiler", "wasm"}

    assert (
        main(
            [
                "env",
                "--manifest",
                str(manifest_path),
                "--source-dir",
                str(dist_dir),
                "--cache-dir",
                str(cache_dir),
                "--components",
                "compiler,wasm",
                "--format",
                "sh",
            ]
        )
        == 0
    )
    env_sh = capsys.readouterr().out
    assert "export RATTLE_HOME=" in env_sh
    assert "export YGG_RATTLE_WASM_CLI=" in env_sh

    assert (
        main(
            [
                "verify",
                "--manifest",
                str(manifest_path),
                "--dir",
                str(dist_dir),
                "--components",
                "compiler,checked,wasm",
                "--no-smoke",
                "--no-notices",
                "--strict-determinism",
                "--json",
            ]
        )
        == 0
    )
    verified = json.loads(capsys.readouterr().out)
    assert verified["ok"] is True

    rattle_dir, wasm_dir = create_synthetic_upstreams(tmp_path / "pkg-src")
    pkg_out = tmp_path / "pkg-out"
    assert (
        main(
            [
                "package",
                "--rattle-dir",
                str(rattle_dir),
                "--wasm-dir",
                str(wasm_dir),
                "--rattle-commit",
                RATTLE_COMMIT,
                "--wasm-commit",
                WASM_COMMIT,
                "--out-dir",
                str(pkg_out),
                "--zstd-level",
                "1",
                "--json",
            ]
        )
        == 0
    )
    pkg_payload = json.loads(capsys.readouterr().out)
    assert Path(pkg_payload["checksums_path"]).is_file()


def test_bin_entrypoint_executes_directly() -> None:
    bin_path = default_repo_root() / "bin" / "rattle-toolchain"
    proc = subprocess.run(
        [sys.executable, str(bin_path), "list", "--json"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["default_release"] == "rattle-3237c1496-wasm-4e50ba7"
