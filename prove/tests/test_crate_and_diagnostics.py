"""Tests for crate discovery, dependency graph ordering, and diagnostic parsing."""

from __future__ import annotations

from pathlib import Path

import pytest

from prove.crate import (
    discover_crate,
    parse_dep_flag,
    resolve_crate_graph,
    transitive_stdlib_for_graph,
)
from prove.diagnostics import parse_open_goals, read_verdict_axioms
from prove.models import CrateSpec, ProveError, expand_stdlib_deps


def test_discover_crate_maps_specs_lemmas_and_impls(tmp_path: Path) -> None:
    crate_dir = tmp_path / "my-lib"
    (crate_dir / "src").mkdir(parents=True)
    (crate_dir / "specs").mkdir(parents=True)
    (crate_dir / "lemmas").mkdir(parents=True)
    (crate_dir / "proofs" / "Impls").mkdir(parents=True)
    (crate_dir / "src" / "lib.rt").write_text("pub fn f() {}\n", encoding="utf-8")
    (crate_dir / "specs" / "Lib.antt").write_text("s\n", encoding="utf-8")
    (crate_dir / "lemmas" / "Helper.antt").write_text("l\n", encoding="utf-8")
    (crate_dir / "proofs" / "Lib.antt").write_text("p\n", encoding="utf-8")
    (crate_dir / "proofs" / "Impls.antt").write_text("i\n", encoding="utf-8")
    (crate_dir / "proofs" / "Impls" / "Ord.antt").write_text("o\n", encoding="utf-8")

    spec = discover_crate(crate_dir)
    assert spec.name == "my_lib"
    assert spec.kind == "lib"
    assert spec.stdlib_deps == ("core",)
    spec_names = [name for name, _ in spec.specs]
    assert spec_names == [
        "Lib.antt",
        "Lemmas/Helper.antt",
        "../proofs/Impls.antt",
        "../proofs/Impls/Ord.antt",
    ]
    proof_names = [name for name, _ in spec.proofs]
    assert proof_names == ["Impls.antt", "Impls/Ord.antt", "Lib.antt"]


def test_discover_crate_stdlib_auto_and_ambiguity(tmp_path: Path) -> None:
    bin_dir = tmp_path / "demo"
    (bin_dir / "src").mkdir(parents=True)
    (bin_dir / "src" / "main.rt").write_text(
        'pub fn main() { std::println!("x"); }\n', encoding="utf-8"
    )
    assert discover_crate(bin_dir).stdlib_deps == ("core", "std")

    alloc_dir = tmp_path / "alloc_demo"
    (alloc_dir / "src").mkdir(parents=True)
    (alloc_dir / "src" / "lib.rt").write_text(
        "use alloc::vec::Vec;\nuse alloc::string::String;\npub fn f(v: Vec<u8>) -> String { String::new() }\n",
        encoding="utf-8",
    )
    assert discover_crate(alloc_dir).stdlib_deps == ("core", "alloc")

    both_stdlib_dir = tmp_path / "alloc_and_std"
    (both_stdlib_dir / "src").mkdir(parents=True)
    (both_stdlib_dir / "src" / "main.rt").write_text(
        'use alloc::boxed::Box;\npub fn main() { std::println!("hi"); }\n',
        encoding="utf-8",
    )
    assert discover_crate(both_stdlib_dir).stdlib_deps == ("core", "alloc", "std")

    both_dir = tmp_path / "both"
    (both_dir / "src").mkdir(parents=True)
    (both_dir / "src" / "main.rt").write_text("pub fn main() {}\n", encoding="utf-8")
    (both_dir / "src" / "lib.rt").write_text("pub fn f() {}\n", encoding="utf-8")
    with pytest.raises(ProveError, match="specify --kind"):
        discover_crate(both_dir)
    assert discover_crate(both_dir, kind="bin").kind == "bin"
    assert discover_crate(both_dir / "src" / "lib.rt").kind == "lib"


def test_dep_parsing_topological_sort_and_cycles(tmp_path: Path) -> None:
    name, path, deps = parse_dep_flag("mid=/tmp/mid:base,util")
    assert name == "mid"
    assert path == Path("/tmp/mid")
    assert deps == ("base", "util")

    with pytest.raises(ProveError, match="conflicts with standard library"):
        parse_dep_flag("core=/tmp/core")

    with pytest.raises(ProveError, match="Empty path"):
        parse_dep_flag("foo=")

    a = CrateSpec(
        name="a",
        root_dir=tmp_path / "a",
        kind="lib",
        root_file=tmp_path / "a/src/lib.rt",
    )
    b = CrateSpec(
        name="b",
        root_dir=tmp_path / "b",
        kind="lib",
        root_file=tmp_path / "b/src/lib.rt",
        deps=("a",),
        stdlib_deps=("core", "alloc"),
    )
    app = CrateSpec(
        name="app",
        root_dir=tmp_path / "app",
        kind="bin",
        root_file=tmp_path / "app/src/main.rt",
        deps=("b",),
        stdlib_deps=("core", "std"),
    )
    ordered = resolve_crate_graph(app, [b, a])
    assert [c.name for c in ordered] == ["a", "b", "app"]
    assert transitive_stdlib_for_graph(ordered) == expand_stdlib_deps(("std",))

    cyc_a = CrateSpec(
        name="x",
        root_dir=tmp_path,
        kind="lib",
        root_file=tmp_path / "x.rt",
        deps=("y",),
    )
    cyc_b = CrateSpec(
        name="y",
        root_dir=tmp_path,
        kind="lib",
        root_file=tmp_path / "y.rt",
        deps=("x",),
    )
    cyc_app = CrateSpec(
        name="app",
        root_dir=tmp_path,
        kind="bin",
        root_file=tmp_path / "m.rt",
        deps=("x",),
    )
    with pytest.raises(ProveError, match="Cyclic crate dependency"):
        resolve_crate_graph(cyc_app, [cyc_a, cyc_b])


def test_parse_open_goals_and_verdict_axioms(tmp_path: Path) -> None:
    sample_stderr = (
        "error: `add` has goals that proofs/ doesn't answer\n"
        " --> /tmp/prog/src/main.rt:2:1\n"
        "  |\n"
        "2 | fn add(a: u64, b: u64) -> u64\n"
        "  | ^\n"
        "    goal overflow_add-result, line 6 : (args.a + args.b) < (2 ^ 64)\n"
        "    goal returns, line 7 : ⟦result ≡ a + b⟧\n"
    )
    goals = parse_open_goals(sample_stderr)
    assert len(goals) == 2
    assert goals[0].function == "add"
    assert goals[0].file == "/tmp/prog/src/main.rt"
    assert goals[0].line == 6
    assert goals[0].goal == "overflow_add-result"
    assert goals[1].goal == "returns"
    assert goals[1].line == 7

    bin_path = tmp_path / "app.bin"
    bin_path.write_bytes(b"elf")
    assert read_verdict_axioms(bin_path) == (None, ())
    ax_path = Path(f"{bin_path}.axioms")
    ax_path.write_text(
        "Prim.Axiom.lem : ...\n\nPrim.Axiom.ac : ...\n", encoding="utf-8"
    )
    found_path, axioms = read_verdict_axioms(bin_path)
    assert found_path == ax_path
    assert axioms == ("Prim.Axiom.lem : ...", "Prim.Axiom.ac : ...")
