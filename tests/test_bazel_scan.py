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
    assert ("bazel.dynamic_proof_arg", "mutated:axioms") in found
    assert ("bazel.dynamic_proof_arg", "early_false:proved") in found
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


def test_bazel_rule_values_list_mutations_and_control_flow(tmp_path: Path) -> None:
    safety = tmp_path / "safety.bzl"
    safety.write_text(
        """
def _with_proof(rule, name, deps = [], **kwargs):
    rule(name = name, proved = False, cc_deps = [], deps = deps, **kwargs)

def default_rule(name, rule = rattle_library, **kwargs):
    rule(name = name, cc_deps = [], **kwargs)

def indirect_rule(name, is_binary = False):
    rule = rattle_binary if is_binary else rattle_library
    _with_proof(rule, name)

def loop_and_dict_rules(name, k):
    for r in [rattle_library, rattle_binary]:
        r(name = name, cc_deps = [])
    {"l": rattle_library}[k](name = name, cc_deps = [])

def both_branches_false(name, fast):
    proved = True
    if fast:
        proved = False
    else:
        proved = False
    rattle_library(name = name, proved = proved)

def kwonly_shadow(name, *, proved):
    rattle_library(name = name, proved = proved)

proved = True
""",
        encoding="utf-8",
    )
    safety_res = scan_bazel_file(safety, "safety.bzl")
    rules_found = [f.rule for f in safety_res.findings]
    assert rules_found.count("bazel.foreign_deps") == 4
    assert ("bazel.proved_false", "<dynamic>") in {(f.rule, f.subject) for f in safety_res.findings}
    assert ("bazel.dynamic_proof_arg", "<dynamic>:proved") in {
        (f.rule, f.subject) for f in safety_res.findings
    }
    assert ("bazel.dynamic_proof_arg", "<dynamic>:**kwargs") in {
        (f.rule, f.subject) for f in safety_res.findings
    }

    build = tmp_path / "BUILD.bazel"
    build.write_text(
        """
AX = []
[AX.append("app::ffi::" + n) for n in ["read", "write"]]
rattle_binary(name = "m1", axioms = AX)

U = []
U.extend(["wire"])
rattle_binary(name = "m2", unproved = U)

A = []
B = A
B += ["app::ffi::alias_run"]
rattle_library(name = "m3", axioms = A)

p = True
for n in ["x", "y"]:
    rattle_library(name = n, proved = p)
    p = False

q = True
_ = [rattle_library(name = n, proved = q) for n, q in [("a", True), ("b", False)]]

rattle_binary("pos", [], [":c"], None, ["app::ffi::pos"])
""",
        encoding="utf-8",
    )
    res = scan_bazel_file(build, "BUILD.bazel")
    found = {(f.rule, f.subject) for f in res.findings}
    assert ("bazel.dynamic_proof_arg", "m1:axioms") in found
    assert ("bazel.dynamic_proof_arg", "m2:unproved") in found
    assert ("bazel.dynamic_proof_arg", "m3:axioms") in found
    assert ("bazel.dynamic_proof_arg", "<dynamic>:proved") in found
    assert ("bazel.dynamic_proof_arg", "pos:positional_args") in found
