from __future__ import annotations

from pathlib import Path

import pytest

from xrun.env import ToolchainError, require_wasm, resolve_toolchain
from xrun.graph import (
    CrateOptions,
    CrateSpec,
    infer_crate_name,
    option_flags,
    parse_dep_spec,
    resolve_crate_graph,
)


def test_resolve_toolchain_env_and_compiler_derivation(fake_toolchain) -> None:
    by_compiler = resolve_toolchain(
        env={
            "RATTLE_COMPILER": str(fake_toolchain.rattle_bin),
            "YGG_RATTLE_WASM_CLI": str(fake_toolchain.wasm_cli),
            "RATTLE_XRUN_CACHE": str(fake_toolchain.cache_dir),
        }
    )
    assert by_compiler.rattle_home == fake_toolchain.rattle_home
    assert by_compiler.wasm_dir == fake_toolchain.wasm_dir
    assert by_compiler.cache_dir == fake_toolchain.cache_dir

    explicit_wasm = fake_toolchain.wasm_dir
    override = resolve_toolchain(
        rattle_home=fake_toolchain.rattle_home,
        wasm_dir=explicit_wasm,
        env={
            "RATTLE_COMPILER": "/nonexistent/rattle",
            "YGG_RATTLE_WASM_CLI": "/nonexistent/cli.ts",
        },
    )
    assert override.rattle_bin == fake_toolchain.rattle_bin
    assert override.wasm_dir == explicit_wasm
    assert override.wasm_cli == (explicit_wasm / "src" / "cli.ts").resolve()


def test_resolve_toolchain_errors(tmp_path: Path, fake_toolchain) -> None:
    with pytest.raises(ToolchainError, match="not configured"):
        resolve_toolchain(env={})

    with pytest.raises(ToolchainError, match="binary not found"):
        resolve_toolchain(rattle_home=tmp_path / "missing", env={})

    (fake_toolchain.library_dir / "std" / "src" / "lib.rt").unlink()
    with pytest.raises(ToolchainError, match="missing: std"):
        resolve_toolchain(rattle_home=fake_toolchain.rattle_home, env={})


def test_require_wasm_checks(fake_toolchain) -> None:
    no_wasm = resolve_toolchain(
        rattle_home=fake_toolchain.rattle_home,
        cache_dir=fake_toolchain.cache_dir,
        env={},
    )
    with pytest.raises(ToolchainError, match="ygg-rattle-wasm is not configured"):
        require_wasm(no_wasm)

    wasm_dir, wasm_cli, node_bin = require_wasm(fake_toolchain)
    assert wasm_dir == fake_toolchain.wasm_dir
    assert wasm_cli == fake_toolchain.wasm_cli
    assert Path(node_bin).is_file()


def test_infer_crate_name(tmp_path: Path) -> None:
    pkg_main = tmp_path / "my-pkg" / "src" / "main.rt"
    pkg_main.parent.mkdir(parents=True)
    pkg_main.write_text("fn main() {}\n", encoding="utf-8")
    assert infer_crate_name(pkg_main) == "my_pkg"

    standalone = tmp_path / "hello-world.rt"
    standalone.write_text("fn main() {}\n", encoding="utf-8")
    assert infer_crate_name(standalone) == "hello_world"


def test_parse_dep_and_topological_graph(tmp_path: Path) -> None:
    util = tmp_path / "util.rt"
    math = tmp_path / "math.rt"
    app = tmp_path / "app.rt"
    for p in (util, math, app):
        p.write_text("\n", encoding="utf-8")

    dep_math = parse_dep_spec(f"math={math},util")
    dep_util = parse_dep_spec(f"util={util}")
    graph = resolve_crate_graph(app, None, [dep_math, dep_util])
    assert [c.name for c in graph] == ["util", "math", "app"]
    assert graph[-1].deps == ("util", "math")


def test_graph_rejects_cycles_and_stdlib_collisions(tmp_path: Path) -> None:
    a = tmp_path / "a.rt"
    b = tmp_path / "b.rt"
    entry = tmp_path / "entry.rt"
    for p in (a, b, entry):
        p.write_text("\n", encoding="utf-8")

    with pytest.raises(ValueError, match="standard library name"):
        parse_dep_spec(f"core={a}")

    with pytest.raises(ValueError, match="cycle"):
        resolve_crate_graph(
            entry,
            None,
            [
                CrateSpec(name="a", root=a, deps=("b",)),
                CrateSpec(name="b", root=b, deps=("a",)),
            ],
        )


def test_option_flags() -> None:
    opts = CrateOptions(
        features=("app/fast",),
        editions=("app/2024",),
        envs=("app/MODE=test",),
        no_debug_assertions=("app",),
        threads=4,
        max_type_depth=256,
    )
    flags = option_flags(opts, include_threads=True)
    assert flags == [
        "--feature",
        "app/fast",
        "--edition",
        "app/2024",
        "--env",
        "app/MODE=test",
        "--no-debug-assertions",
        "app",
        "--max-type-depth",
        "256",
        "--threads",
        "4",
    ]
