import json
from pathlib import Path

from rattle_audit.audit import audit_paths
from rattle_audit.cli import main


def test_verdict_axioms_and_parse_error(tmp_path: Path, capsys) -> None:
    verdict = tmp_path / "app.bin.axioms"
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
    bad.write_text("SECRET_TOKEN_LINE\n", encoding="utf-8")
    assert main([str(bad)]) == 1
    out = capsys.readouterr().out
    assert "verdict.parse_error" in out
    assert "SECRET_TOKEN_LINE" not in out

    mixed_bad = tmp_path / "mixed.verdict.axioms"
    mixed_bad.write_text(
        "axiom app::ffi::run, of the symbol `run`\nunrecognized extra line\n",
        encoding="utf-8",
    )
    assert main(["--allow", "verdict.foreign_axiom:app::ffi::run", str(mixed_bad)]) == 1
    assert "verdict.parse_error" in capsys.readouterr().out


def test_bazel_escapes_and_dynamic_args(tmp_path: Path) -> None:
    pkg = tmp_path / "app"
    pkg.mkdir()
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

    report = audit_paths((tmp_path,))
    found = {(f.rule, f.subject) for f in report.findings}
    assert found == {
        ("bazel.proved_false", "a"),
        ("bazel.unproved_module", "a:m1"),
        ("bazel.unproved_tests", "a:m1"),
        ("bazel.proved_false", "b"),
        ("bazel.logic_axiom", "Prim.Axiom.lem"),
        ("bazel.foreign_axiom", "app::ffi::sys"),
        ("bazel.foreign_deps", "c:cc_deps"),
        ("bazel.dynamic_proof_arg", "c:axioms"),
        ("bazel.rattle_join", "j"),
    }


def test_rt_and_antt_scanning_and_symlinks(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "lib.rt").write_text(
        """
// extern "C" { fn in_line_comment(); }
/* /* nested */ extern "C" { fn in_block_comment(); } */
pub fn esc(c: char) -> bool { c == '\\\\' || c == '\\'' || c == '"' }
pub fn msg() -> &'static str { "/* not a comment extern \\"C\\" { fn in_str(); }" }
extern "Rattle" { fn verified_rt(); }
unsafe extern /* abi */ "C" /* bindings */ { safe fn real_ffi(); }
""",
        encoding="utf-8",
    )
    (ws / "Proof.antt").write_text(
        """
-- axiom commented {- must not start a block comment
{- {- nested -} axiom block_commented -}
lemma //-mul = ok
from Prim.Axiom use Lem
pub from Prim.Axiom use lem
ref = Prim.Axiom.lem' + Prim.Axiom.lemα
axiom pub my_cheat' : Prop
axiom foo-bar : Prop
axiom α-zero : Prop
h = {! todo !}
""",
        encoding="utf-8",
    )
    templates = ws / "templates"
    templates.mkdir()
    (templates / "shared.bzl.build").write_text(
        'rattle_library(name = "linked_crate", proved = False)\n', encoding="utf-8"
    )
    (ws / "BUILD.bazel").symlink_to(templates / "shared.bzl.build")
    (ws / "real_dir").mkdir()
    (ws / "real_dir" / "Sub.antt").write_text("axiom sub_ax : Prop\n", encoding="utf-8")
    (ws / "a_file_link.antt").symlink_to(ws / "real_dir" / "Sub.antt")
    (ws / "alias").symlink_to(ws / "real_dir", target_is_directory=True)
    (ws / "loop").symlink_to(ws, target_is_directory=True)
    (ws / "bazel-helper.rt").write_text(
        'extern "C" { fn bazel_file(); }\n', encoding="utf-8"
    )
    (ws / "bazel-bin").mkdir()
    (ws / "bazel-bin" / "skip.rt").write_text(
        'extern "C" { fn ignored(); }\n', encoding="utf-8"
    )

    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("TOP_SECRET\n", encoding="utf-8")
    (ws / "escape.verdict.axioms").symlink_to(outside / "secret.txt")
    (ws / "ext_dir").symlink_to(outside, target_is_directory=True)

    report = audit_paths((ws,))
    found = {(f.rule, f.subject) for f in report.findings}
    assert found == {
        ("rattle.foreign_extern", "C"),
        ("antt.prim_axiom", "Prim.Axiom"),
        ("antt.prim_axiom", "Prim.Axiom.lem'"),
        ("antt.prim_axiom", "Prim.Axiom.lemα"),
        ("antt.axiom", "my_cheat'"),
        ("antt.axiom", "foo-bar"),
        ("antt.axiom", "α-zero"),
        ("antt.axiom", "sub_ax"),
        ("antt.hole", "{!...!}"),
        ("bazel.proved_false", "linked_crate"),
    }
    sub_findings = [f for f in report.findings if f.subject == "sub_ax"]
    assert [(f.path, f.subject) for f in sub_findings] == [
        ("real_dir/Sub.antt", "sub_ax")
    ]
    rt_paths = [f.path for f in report.findings if f.rule == "rattle.foreign_extern"]
    assert rt_paths == ["bazel-helper.rt", "lib.rt"]

    direct = audit_paths((ws / "BUILD.bazel",))
    assert {(f.rule, f.subject) for f in direct.findings} == {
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

    rt_file = tmp_path / "lib.rt"
    rt_file.write_text('extern "C" { fn skipped(); }\n', encoding="utf-8")
    assert main(["--exclude", "*.rt", str(rt_file)]) == 0
    assert "scanned 0 files" in capsys.readouterr().out

    src_dir = tmp_path / "src"
    src_dir.mkdir()
    (src_dir / "app.verdict.axioms").write_text(
        "axiom app::ffi::inner, of the symbol `inner`\n", encoding="utf-8"
    )
    outer_verdict = tmp_path / "app.verdict.axioms"
    outer_verdict.write_text(
        "axiom app::ffi::outer, of the symbol `outer`\n", encoding="utf-8"
    )
    multi = audit_paths((src_dir, outer_verdict))
    assert {(f.path, f.subject) for f in multi.findings} == {
        ("src/app.verdict.axioms", "app::ffi::inner"),
        ("app.verdict.axioms", "app::ffi::outer"),
    }

    dir_a = tmp_path / "a"
    dir_b = tmp_path / "b"
    dir_a.mkdir()
    dir_b.mkdir()
    (dir_a / "lib.rt").write_text('extern "C" { fn a(); }\n', encoding="utf-8")
    (dir_b / "lib.rt").write_text('extern "C" { fn b(); }\n', encoding="utf-8")
    assert [
        f.path for f in audit_paths((dir_a, dir_b), exclude=("a/lib.rt",)).findings
    ] == ["b/lib.rt"]
    assert [
        f.path for f in audit_paths((dir_a, dir_b), exclude=("lib.rt",)).findings
    ] == [
        "a/lib.rt",
        "b/lib.rt",
    ]

    (tmp_path / "README.md").write_text("# hi\n", encoding="utf-8")
    assert main([str(tmp_path / "README.md")]) == 2
    assert "Unsupported file type" in capsys.readouterr().err
    assert main([str(tmp_path / "missing")]) == 2
    assert "does not exist" in capsys.readouterr().err


def test_antt_multiline_imports_quoted_delimiters_and_qualified_refs(
    tmp_path: Path,
) -> None:
    safe = tmp_path / "Safe.antt"
    safe.write_text(
        """
from Prim.Axiom use {
  Lem,
  Ac,
}
from Prim.Axiom use Lem,
  PropResizing as PR
use Prim.Axiom.Lem as L
def ok = (Prim.Axiom.Lem, {Prim.Axiom.Ac}, Prim.Axiom.PropResizing)
def esc = "trailing \\\\" {- real block comment
axiom commented_out : Prop
h = {! commented_out !}
-}
""",
        encoding="utf-8",
    )
    assert audit_paths((safe,)).findings == ()

    multiline_plain = tmp_path / "MultiPlain.antt"
    multiline_plain.write_text("from Prim.Axiom use Lem,\n  lem\n", encoding="utf-8")
    assert [(f.rule, f.subject) for f in audit_paths((multiline_plain,)).findings] == [
        ("antt.prim_axiom", "Prim.Axiom")
    ]

    multiline_braced = tmp_path / "MultiBraced.antt"
    multiline_braced.write_text(
        "from Prim.Axiom use { Lem,\n  lem }\n", encoding="utf-8"
    )
    assert [(f.rule, f.subject) for f in audit_paths((multiline_braced,)).findings] == [
        ("antt.prim_axiom", "Prim.Axiom")
    ]

    multiline_split = tmp_path / "MultiSplit.antt"
    multiline_split.write_text(
        "from Prim.Axiom\n  use lem\nfrom Prim.Axiom use Lem\n  , ac\n",
        encoding="utf-8",
    )
    assert [(f.rule, f.subject) for f in audit_paths((multiline_split,)).findings] == [
        ("antt.prim_axiom", "Prim.Axiom"),
        ("antt.prim_axiom", "Prim.Axiom"),
    ]

    unclosed = tmp_path / "Unclosed.antt"
    unclosed.write_text("from Prim.Axiom use { Lem,\n", encoding="utf-8")
    assert [(f.rule, f.subject) for f in audit_paths((unclosed,)).findings] == [
        ("antt.prim_axiom", "Prim.Axiom")
    ]

    quoted = tmp_path / "Quoted.antt"
    quoted.write_text(
        'def tag = "{-"\n'
        'def esc = "a\\"{-"\n'
        'def line = "--" ; h1 = {! hole1 !}\n'
        "axiom cheat : Prop\n"
        "h2 = {! todo !}\n",
        encoding="utf-8",
    )
    assert {(f.rule, f.subject) for f in audit_paths((quoted,)).findings} == {
        ("antt.hole", "{!...!}"),
        ("antt.axiom", "cheat"),
    }
    assert sum(1 for f in audit_paths((quoted,)).findings if f.rule == "antt.hole") == 2

    qualified = tmp_path / "Qualified.antt"
    qualified.write_text(
        "x = Prim.Axiom.prop_resizing\ny = Prim.Axiom.Lem'\n",
        encoding="utf-8",
    )
    assert [(f.rule, f.subject) for f in audit_paths((qualified,)).findings] == [
        ("antt.prim_axiom", "Prim.Axiom.prop_resizing"),
        ("antt.prim_axiom", "Prim.Axiom.Lem'"),
    ]
