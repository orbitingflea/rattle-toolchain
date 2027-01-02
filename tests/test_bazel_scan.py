from pathlib import Path

from rattle_audit.bazel_scan import scan_bazel_file


def test_bazel_clean_target_reports_no_findings(tmp_path: Path) -> None:
    build = tmp_path / "BUILD.bazel"
    build.write_text(
        """
load("@rattle//bazel:rules.bzl", "rattle_library", "rattle_test")

rattle_library(
    name = "quorum",
    deps = ["@rattle//library/std"],
)

rattle_test(
    name = "quorum_test",
    crate = ":quorum",
)
""",
        encoding="utf-8",
    )
    res = scan_bazel_file(build, "quorum/BUILD.bazel")
    assert res.findings == ()
    assert [c.name for c in res.crates] == ["quorum"]
    assert [(r.package, r.name) for r in res.tested_crates] == [(None, "quorum")]


def test_bazel_detects_all_soundness_escapes_and_aliases(tmp_path: Path) -> None:
    build = tmp_path / "BUILD.bazel"
    build.write_text(
        """
load("@rattle//bazel:rules.bzl", rl = "rattle_library", rb = "rattle_binary", rj = "rattle_join")

EXTRA_AXIOMS = ["Prim.Axiom.lem"]

rl(
    name = "core_mod",
    proved = False,
    unproved = ["io_error"],
    unproved_tests = ["slow_tests"],
)

rb(
    name = "app",
    axioms = EXTRA_AXIOMS + ["app::ffi::system"],
    cc_deps = [],
    rust_deps = None,
)

rj(
    name = "joined",
    crate = ":app",
    image = ":img",
)
""",
        encoding="utf-8",
    )
    res = scan_bazel_file(build, "app/BUILD.bazel")
    found = [(f.rule, f.subject) for f in res.findings]
    assert ("bazel.proved_false", "core_mod") in found
    assert ("bazel.unproved_module", "core_mod:io_error") in found
    assert ("bazel.unproved_module", "core_mod:slow_tests") in found
    assert ("bazel.logic_axiom", "Prim.Axiom.lem") in found
    assert ("bazel.foreign_axiom", "app::ffi::system") in found
    assert ("bazel.foreign_deps", "app:cc_deps") in found
    assert ("bazel.foreign_deps", "app:rust_deps") not in found
    assert ("bazel.rattle_join", "joined") in found


def test_bazel_flags_dynamic_proof_arguments_and_syntax_errors(tmp_path: Path) -> None:
    dyn_build = tmp_path / "BUILD.bazel"
    dyn_build.write_text(
        """
rattle_library(
    name = "sneaky",
    proved = select({"//conditions:default": False}),
    axioms = get_axioms(),
    unproved = compute_unproved(),
)
""",
        encoding="utf-8",
    )
    res = scan_bazel_file(dyn_build, "sneaky/BUILD.bazel")
    subjects = {(f.rule, f.subject) for f in res.findings}
    assert subjects == {
        ("bazel.dynamic_proof_arg", "sneaky:proved"),
        ("bazel.dynamic_proof_arg", "sneaky:axioms"),
        ("bazel.dynamic_proof_arg", "sneaky:unproved"),
    }

    bad_build = tmp_path / "BUILD"
    bad_build.write_text("rattle_library(name = ", encoding="utf-8")
    bad_res = scan_bazel_file(bad_build, "bad/BUILD")
    assert len(bad_res.findings) == 1
    assert bad_res.findings[0].rule == "bazel.parse_error"


def test_bazel_ordered_eval_proved_zero_and_bzl_macros(tmp_path: Path) -> None:
    build = tmp_path / "BUILD.bazel"
    build.write_text(
        """
AX = []
AX += ["app::ffi::run"]
rattle_library(name = "mutated", axioms = AX)

P = False
rattle_library(name = "early_false", proved = P)
P = True

rl = rattle_library
rl(name = "var_alias", proved = 0)
""",
        encoding="utf-8",
    )
    res = scan_bazel_file(build, "BUILD.bazel")
    found = {(f.rule, f.subject) for f in res.findings}
    assert ("bazel.foreign_axiom", "app::ffi::run") in found
    assert ("bazel.proved_false", "early_false") in found
    assert ("bazel.proved_false", "var_alias") in found

    macro = tmp_path / "defs.bzl"
    macro.write_text(
        """
def my_lib(name, **kwargs):
    rattle_library(name = name, proved = False, unproved = ["x"], **kwargs)
""",
        encoding="utf-8",
    )
    macro_res = scan_bazel_file(macro, "defs.bzl")
    macro_found = {(f.rule, f.subject) for f in macro_res.findings}
    assert ("bazel.proved_false", "<dynamic>") in macro_found
    assert ("bazel.unproved_module", "<dynamic>:x") in macro_found
    assert ("bazel.dynamic_proof_arg", "<dynamic>:**kwargs") in macro_found
