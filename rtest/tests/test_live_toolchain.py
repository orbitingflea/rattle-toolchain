"""Live end-to-end tests exercising `rattle-test` against real Rattle and ygg-rattle-wasm."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
_CLI = _REPO_ROOT / "bin" / "rattle-test"


def _live_env() -> dict[str, str]:
    rattle_home = os.environ.get("RATTLE_HOME")
    if not rattle_home:
        pytest.skip("RATTLE_HOME not set; skipping live toolchain tests")
    env = dict(os.environ)
    return env


def _write_multi_crate_fixture(base: Path) -> tuple[Path, Path, Path]:
    dep_a = base / "dep_a"
    dep_b = base / "dep_b"
    app = base / "app"
    for folder in (dep_a, dep_b, app):
        (folder / "src").mkdir(parents=True)

    (dep_a / "src" / "lib.rt").write_text(
        "#![dialect(Rust)]\n"
        "pub struct Point { pub x: u64, pub y: u64 }\n"
        "pub fn make_point(x: u64, y: u64) -> Point { Point { x, y } }\n",
        encoding="utf-8",
    )
    (dep_b / "src" / "lib.rt").write_text(
        "#![dialect(Rust)]\n"
        "pub fn sum_point(p: dep_a::Point) -> u64 { p.x + p.y }\n"
        "pub fn default_point() -> dep_a::Point { dep_a::make_point(19, 23) }\n",
        encoding="utf-8",
    )
    (app / "src" / "lib.rt").write_text(
        "#![dialect(Rust)]\n\n"
        "#[test]\n"
        "fn test_vec_and_deps() {\n"
        "    let mut v: Vec<u64> = Vec::new();\n"
        "    v.push(dep_b::sum_point(dep_b::default_point()));\n"
        "    assert_eq!(v.len(), 1);\n"
        "    assert_eq!(v[0], 42);\n"
        "}\n\n"
        "#[test]\n"
        "fn test_return_ok() -> u8 {\n"
        "    0\n"
        "}\n\n"
        "#[test]\n"
        "fn test_return_err() -> u8 {\n"
        "    1\n"
        "}\n\n"
        "#[test]\n"
        '#[should_panic(expected = "boom")]\n'
        "fn test_expected_panic() {\n"
        '    panic!("kaboom!");\n'
        "}\n\n"
        "#[test]\n"
        "#[ignore]\n"
        "fn test_ignored() {\n"
        "    assert_eq!(2 + 2, 4);\n"
        "}\n\n"
        "#[test]\n"
        "fn test_with_io()\n"
        "    always io { ⊤ }\n"
        "{\n"
        "    assert_eq!(dep_b::sum_point(dep_b::default_point()), 42);\n"
        "}\n",
        encoding="utf-8",
    )
    return dep_a, dep_b, app


def test_live_all_backends_and_ub_detection(tmp_path: Path) -> None:
    env = _live_env()
    dep_a, dep_b, app = _write_multi_crate_fixture(tmp_path)
    build_cache = Path(env.get("RATTLE_TEST_CACHE", str(tmp_path / "build-cache")))
    dep_flags = [
        "--dep",
        f"dep_b={dep_b},dep_a",
        "--dep",
        f"dep_a={dep_a}",
        "--build-cache-dir",
        str(build_cache),
    ]

    list_proc = subprocess.run(
        [sys.executable, str(_CLI), "list", str(app), *dep_flags, "--json"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert list_proc.returncode == 0, list_proc.stderr
    listed = json.loads(list_proc.stdout)
    assert listed["total"] == 6

    junit_path = tmp_path / "junit.xml"
    native_proc = subprocess.run(
        [
            sys.executable,
            str(_CLI),
            "run",
            str(app),
            *dep_flags,
            "--backend",
            "native",
            "--junit",
            str(junit_path),
            "--json",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert native_proc.returncode == 1
    native_data = json.loads(native_proc.stdout)
    assert native_data["summary"]["passed"] == 4
    assert native_data["summary"]["failed"] == 1
    assert native_data["summary"]["ignored"] == 1
    tree = ET.fromstring(junit_path.read_text(encoding="utf-8"))
    assert tree.find("testsuite") is not None

    o3_proc = subprocess.run(
        [
            sys.executable,
            str(_CLI),
            "run",
            str(app),
            *dep_flags,
            "--backend",
            "native-o3",
            "--filter",
            "test_vec_and_deps",
            "--filter",
            "test_expected_panic",
            "--filter",
            "test_with_io",
            "--json",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert o3_proc.returncode == 0, o3_proc.stderr + o3_proc.stdout
    o3_data = json.loads(o3_proc.stdout)
    assert o3_data["summary"]["passed"] == 3

    interp_proc = subprocess.run(
        [
            sys.executable,
            str(_CLI),
            "run",
            str(app),
            *dep_flags,
            "--backend",
            "interpret",
            "--seeds",
            "0,1",
            "--filter",
            "test_vec_and_deps",
            "--filter",
            "test_expected_panic",
            "--filter",
            "test_with_io",
            "--json",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert interp_proc.returncode == 0, interp_proc.stderr + interp_proc.stdout
    interp_data = json.loads(interp_proc.stdout)
    assert interp_data["summary"]["passed"] == 6

    ub_file = tmp_path / "ub_crate.rt"
    ub_file.write_text(
        "#[test]\n"
        "#[should_panic]\n"
        "fn test_ub_overflow() {\n"
        "    let x: u8 = 255;\n"
        "    let _y = x + 1;\n"
        "}\n",
        encoding="utf-8",
    )
    ub_proc = subprocess.run(
        [
            sys.executable,
            str(_CLI),
            "run",
            str(ub_file),
            "--backend",
            "interpret",
            "--build-cache-dir",
            str(build_cache),
            "--json",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert ub_proc.returncode == 1
    ub_data = json.loads(ub_proc.stdout)
    assert ub_data["results"][0]["status"] == "failed"
    assert "undefined behavior" in ub_data["results"][0]["reason"]

    if env.get("YGG_RATTLE_WASM_DIR"):
        wasm_proc = subprocess.run(
            [
                sys.executable,
                str(_CLI),
                "run",
                str(app),
                *dep_flags,
                "--backend",
                "wasm",
                "--filter",
                "test_vec_and_deps",
                "--filter",
                "test_expected_panic",
                "--filter",
                "test_with_io",
                "--json",
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert wasm_proc.returncode == 0, wasm_proc.stderr + wasm_proc.stdout
        wasm_data = json.loads(wasm_proc.stdout)
        assert wasm_data["summary"]["passed"] == 3
