import json
from pathlib import Path

from rattle_audit.audit import audit_paths
from rattle_audit.cli import main


def test_verdict_axioms_and_parse_error(tmp_path: Path, capsys) -> None:
    verdict = tmp_path / "prog.verdict.axioms"
    verdict.write_text(
        "Foreign axioms:\n"
        "axiom app::ffi::run, of the symbol `run`\n"
        "    fn run() -> i32\n"
        "Logic axioms:\n"
        "axiom Prim.Axiom.lem, in antt itself\n"
        '    axiom "Prim.Axiom.lem" {ℓ} : "Prim.Axiom.Lem" {ℓ}\n'
        "axiom α-zero, in Demo.Proof\n",
        encoding="utf-8",
    )
    exit_code = main(["--json", str(verdict)])
    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 1
    assert {(f["rule"], f["subject"]) for f in payload["findings"]} == {
        ("verdict.foreign_axiom", "app::ffi::run"),
        ("verdict.logic_axiom", "Prim.Axiom.lem"),
        ("verdict.logic_axiom", "α-zero"),
    }

    bad = tmp_path / "bad.verdict.axioms"
    bad.write_text("unexpected format line\n", encoding="utf-8")
    assert main([str(bad)]) == 1
    assert "verdict.parse_error" in capsys.readouterr().out

    mixed_bad = tmp_path / "mixed.verdict.axioms"
    mixed_bad.write_text(
        "axiom app::ffi::run, of the symbol `run`\nunrecognized extra line\n",
        encoding="utf-8",
    )
    assert main(["--allow", "verdict.foreign_axiom:app::ffi::run", str(mixed_bad)]) == 1
    assert "verdict.parse_error" in capsys.readouterr().out


def test_bazel_escapes_dynamic_args_and_missing_test(tmp_path: Path, capsys) -> None:
    (tmp_path / "MODULE.bazel").write_text('module(name = "demo")\n', encoding="utf-8")
    pkg = tmp_path / "app"
    (pkg / "src").mkdir(parents=True)
    (pkg / "src" / "lib.rt").write_text("#[test]\nfn smoke() {}\n", encoding="utf-8")
    (pkg / "BUILD.bazel").write_text(
        """
load("@rattle//bazel:rules.bzl", rl = "rattle_library", rb = "rattle_binary")

rl(name = "a", proved = False, unproved = ["m1"], unproved_tests = ["m1"])
rl(name = "b", proved = 0, axioms = ["Prim.Axiom.lem", "app::ffi::sys"])
rb(name = "c", cc_deps = [], axioms = dynamic_axioms())
rattle_join(name = "j", crate = ":c")
""",
        encoding="utf-8",
    )
    tests_pkg = tmp_path / "tests"
    tests_pkg.mkdir()
    (tests_pkg / "BUILD.bazel").write_text(
        'rattle_test(name = "a_test", crate = "//app:a")\n',
        encoding="utf-8",
    )

    report = audit_paths((tmp_path,))
    found = {(f.rule, f.subject) for f in report.findings}
    assert ("bazel.proved_false", "a") in found
    assert ("bazel.unproved_module", "a:m1") in found
    assert ("bazel.unproved_tests", "a:m1") in found
    assert ("bazel.proved_false", "b") in found
    assert ("bazel.logic_axiom", "Prim.Axiom.lem") in found
    assert ("bazel.foreign_axiom", "app::ffi::sys") in found
    assert ("bazel.foreign_deps", "c:cc_deps") in found
    assert ("bazel.dynamic_proof_arg", "c:axioms") in found
    assert ("bazel.rattle_join", "j") in found
    assert ("bazel.missing_test_target", "a") not in found
    assert ("bazel.missing_test_target", "b") not in found

    nested = tmp_path / "parent"
    (nested / "src" / "sub" / "src").mkdir(parents=True)
    (nested / "BUILD.bazel").write_text('rattle_library(name = "parent")\n', encoding="utf-8")
    (nested / "src" / "sub" / "BUILD.bazel").write_text(
        'rattle_library(name = "sub")\nrattle_test(name = "sub_test", crate = ":sub")\n',
        encoding="utf-8",
    )
    (nested / "src" / "sub" / "src" / "lib.rt").write_text("#[test]\nfn t() {}\n", encoding="utf-8")
    assert audit_paths((nested,)).findings == ()

    clean = tmp_path / "clean"
    (clean / "src").mkdir(parents=True)
    (clean / "src" / "lib.rt").write_text("#[test]\nfn t() {}\n", encoding="utf-8")
    (clean / "BUILD.bazel").write_text('rattle_library(name = "clean")\n', encoding="utf-8")
    assert main([str(clean)]) == 0
    assert "bazel.missing_test_target" in capsys.readouterr().out
    assert main(["--strict", str(clean)]) == 1
    capsys.readouterr()


def test_rt_and_antt_scanning_ignores_comments_and_escaped_chars(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "lib.rt").write_text(
        """
// extern "C" { fn in_line_comment(); }
/* /* nested */ extern "C" { fn in_block_comment(); } */
pub fn esc(c: char) -> bool { c == '\\\\' || c == '\\'' || c == '"' }
pub fn msg() -> &'static str { "/* not a comment extern \\"C\\" { fn in_str(); }" }
extern "Rattle" { fn verified_rt(); }
unsafe extern "C" { safe fn real_ffi(); }
""",
        encoding="utf-8",
    )
    (ws / "Proof.antt").write_text(
        """
-- axiom commented {- must not start a block comment
{- {- nested -} axiom block_commented -}
lemma //-mul = ok
from Prim.Axiom use Lem
from Prim.Axiom use lem
axiom pub my_cheat' : Prop
axiom foo-bar : Prop
axiom α-zero : Prop
h = {! todo !}
""",
        encoding="utf-8",
    )
    ext = tmp_path / "ext"
    ext.mkdir()
    (ext / "Linked.antt").write_text("axiom linked-ax : Prop\n", encoding="utf-8")
    (ext / "shared.bzl.build").write_text(
        'rattle_library(name = "linked_crate", proved = False)\n', encoding="utf-8"
    )
    (ws / "specs").symlink_to(ext, target_is_directory=True)
    (ws / "BUILD.bazel").symlink_to(ext / "shared.bzl.build")
    (ws / "loop").symlink_to(ws, target_is_directory=True)

    report = audit_paths((ws,))
    found = {(f.rule, f.subject) for f in report.findings}
    assert found == {
        ("rattle.foreign_extern", "C"),
        ("antt.prim_axiom", "Prim.Axiom"),
        ("antt.axiom", "my_cheat'"),
        ("antt.axiom", "foo-bar"),
        ("antt.axiom", "α-zero"),
        ("antt.axiom", "linked-ax"),
        ("antt.hole", "{!...!}"),
        ("bazel.proved_false", "linked_crate"),
    }


def test_allowlist_stale_allows_and_error_exits(tmp_path: Path, capsys) -> None:
    (tmp_path / "BUILD.bazel").write_text(
        'rattle_binary(name = "reader", axioms = ["reader::system"], cc_deps = [])\n',
        encoding="utf-8",
    )
    exit_ok = main(
        [
            "--allow",
            "bazel.foreign_axiom:reader::system@BUILD.bazel",
            "--allow",
            "bazel.foreign_deps:reader:cc_deps",
            "--json",
            str(tmp_path),
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    assert exit_ok == 0
    assert payload["summary"]["suppressed"] == 2

    exit_stale = main(["--allow", "antt.axiom:unused", str(tmp_path)])
    assert exit_stale == 1
    assert "config.stale_allow" in capsys.readouterr().out

    (tmp_path / "README.md").write_text("# hi\n", encoding="utf-8")
    assert main([str(tmp_path / "README.md")]) == 2
    assert "Unsupported file type" in capsys.readouterr().err
    assert main([str(tmp_path / "missing")]) == 2
    assert "does not exist" in capsys.readouterr().err
