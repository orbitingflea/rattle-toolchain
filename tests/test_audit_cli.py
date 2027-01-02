import json
from pathlib import Path

from rattle_audit.audit import audit_paths, load_config, parse_allow_spec
from rattle_audit.cli import main
from rattle_audit.model import AuditConfig


def _write_clean_crate(
    root: Path, name: str, *, with_test_fn: bool = False, with_test_target: bool = False
) -> None:
    pkg = root / name
    (pkg / "src").mkdir(parents=True)
    test_block = "\n#[test]\nfn smoke() {}\n" if with_test_fn else ""
    (pkg / "src" / "lib.rt").write_text(
        '#![targets("x86_64-linux")]\n'
        "pub fn ok(x: u64) -> u64 ensures { result == x } { x }"
        f"{test_block}",
        encoding="utf-8",
    )
    test_target = (
        f'\nrattle_test(\n    name = "{name}_test",\n    crate = ":{name}",\n)\n'
        if with_test_target
        else ""
    )
    (pkg / "BUILD.bazel").write_text(
        f'load("@rattle//bazel:rules.bzl", "rattle_library", "rattle_test")\n\n'
        f'rattle_library(name = "{name}")\n{test_target}',
        encoding="utf-8",
    )


def test_missing_test_target_warning_and_strict_mode(tmp_path: Path, capsys) -> None:
    _write_clean_crate(tmp_path, "alpha_missing", with_test_fn=True, with_test_target=False)
    _write_clean_crate(tmp_path, "beta_covered", with_test_fn=True, with_test_target=True)

    exit_default = main([str(tmp_path)])
    out_default = capsys.readouterr().out
    assert exit_default == 0
    assert "bazel.missing_test_target" in out_default
    assert "alpha_missing" in out_default
    assert "beta_covered" not in out_default

    exit_strict = main(["--strict", str(tmp_path)])
    capsys.readouterr()
    assert exit_strict == 1


def test_allowlist_and_stale_allow_detection(tmp_path: Path, capsys) -> None:
    pkg = tmp_path / "reader"
    (pkg / "src").mkdir(parents=True)
    (pkg / "src" / "command.rt").write_text(
        'unsafe extern "C" {\n    safe fn system(cmd: &[u8; 16]) -> i32;\n}\n',
        encoding="utf-8",
    )
    (pkg / "BUILD.bazel").write_text(
        'rattle_binary(name = "reader", axioms = ["reader::command::system"], cc_deps = [])\n',
        encoding="utf-8",
    )
    (tmp_path / ".rattle-audit.toml").write_text(
        """
[[allow]]
rule = "bazel.foreign_axiom"
subject = "reader::command::system"
reason = "Single documented shell FFI boundary."

[[allow]]
rule = "bazel.foreign_deps"
subject = "reader:cc_deps"

[[allow]]
rule = "rattle.foreign_extern"
subject = "system"
path = "reader/src/command.rt"
""",
        encoding="utf-8",
    )

    exit_ok = main(["--json", str(tmp_path)])
    payload = json.loads(capsys.readouterr().out)
    assert exit_ok == 0
    assert payload["summary"]["errors"] == 0
    assert payload["summary"]["suppressed"] == 3
    assert len(payload["trust_boundary"]) == 3

    exit_stale = main(["--allow", "antt.axiom:unused_rule", "--json", str(tmp_path)])
    stale_payload = json.loads(capsys.readouterr().out)
    assert exit_stale == 1
    assert stale_payload["summary"]["stale_allows"] == 1
    assert stale_payload["findings"][0]["rule"] == "config.stale_allow"


def test_multi_root_display_paths_do_not_collide(tmp_path: Path) -> None:
    ws_a = tmp_path / "ws_a"
    ws_b = tmp_path / "ws_b"
    for ws in (ws_a, ws_b):
        (ws / "pkg").mkdir(parents=True)
        (ws / "pkg" / "BUILD.bazel").write_text(
            'rattle_library(name = "prog", proved = False)\n',
            encoding="utf-8",
        )

    report = audit_paths((ws_a, ws_b), AuditConfig())
    paths = [f.path for f in report.findings]
    assert paths == ["ws_a/pkg/BUILD.bazel", "ws_b/pkg/BUILD.bazel"]


def test_parse_allow_spec_and_error_handling(tmp_path: Path, capsys) -> None:
    r1 = parse_allow_spec("bazel.foreign_axiom:reader::command::system@reader/BUILD.bazel")
    assert r1.rule == "bazel.foreign_axiom"
    assert r1.subject == "reader::command::system"
    assert r1.path == "reader/BUILD.bazel"

    r2 = parse_allow_spec("antt.hole")
    assert r2.rule == "antt.hole"
    assert r2.subject == "*"
    assert r2.path == "*"

    missing_exit = main([str(tmp_path / "does-not-exist")])
    err = capsys.readouterr().err
    assert missing_exit == 2
    assert "does not exist" in err


def test_verdict_axioms_cli_option(tmp_path: Path, capsys) -> None:
    _write_clean_crate(tmp_path, "clean")
    verdict = tmp_path / "external.verdict.axioms"
    verdict.write_text(
        "axiom app::ffi::run, of the symbol `run`\n",
        encoding="utf-8",
    )
    exit_code = main(["--verdict-axioms", str(verdict), str(tmp_path / "clean")])
    out = capsys.readouterr().out
    assert exit_code == 1
    assert "verdict.foreign_axiom" in out
    assert "app::ffi::run" in out


def test_load_config_validation(tmp_path: Path) -> None:
    bad = tmp_path / "bad.toml"
    bad.write_text('strict = "yes"\n', encoding="utf-8")
    try:
        load_config(bad)
    except ValueError as exc:
        assert "strict" in str(exc)
    else:
        raise AssertionError("Expected ValueError for non-boolean strict option")

    typo = tmp_path / "typo.toml"
    typo.write_text('[[allow]]\nrule = "antt.axiom"\nsubjct = "cheat"\n', encoding="utf-8")
    try:
        load_config(typo)
    except ValueError as exc:
        assert "subjct" in str(exc)
    else:
        raise AssertionError("Expected ValueError for unknown [[allow]] key")


def test_scans_rs_modules_bzl_macros_and_rejects_unsupported_explicit_file(
    tmp_path: Path, capsys
) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "lib.rt").write_text("pub mod sys;\n", encoding="utf-8")
    (tmp_path / "src" / "sys.rs").write_text(
        'unsafe extern "C" {\n    pub safe fn system(x: i32) -> i32;\n}\n'
        "pub fn plain_helper(x: u64) -> u64 { x }\n",
        encoding="utf-8",
    )
    (tmp_path / "defs.bzl").write_text(
        "def wrap(name):\n    rattle_library(name = name, proved = False)\n",
        encoding="utf-8",
    )
    (tmp_path / "README.md").write_text("# readme\n", encoding="utf-8")

    exit_ws = main(["--check-contracts", "--json", str(tmp_path)])
    payload = json.loads(capsys.readouterr().out)
    assert exit_ws == 1
    rules = {(f["rule"], f["path"]) for f in payload["findings"]}
    assert ("rattle.foreign_extern", "src/sys.rs") in rules
    assert ("bazel.proved_false", "defs.bzl") in rules
    assert ("rattle.uncontracted_pub_fn", "src/sys.rs") not in rules

    exit_bad = main([str(tmp_path / "README.md")])
    err = capsys.readouterr().err
    assert exit_bad == 2
    assert "Unsupported file type" in err


def test_ordinary_rust_crates_and_non_rattle_rs_files_are_not_scanned(
    tmp_path: Path, capsys
) -> None:
    host = tmp_path / "host"
    (host / "src").mkdir(parents=True)
    (host / "BUILD.bazel").write_text(
        'rust_library(name = "host", srcs = ["src/lib.rs"])\n',
        encoding="utf-8",
    )
    (host / "src" / "lib.rs").write_text(
        'unsafe extern "C" {\n    fn getpid() -> i32;\n}\npub fn exposed(x: i32) -> i32 { x }\n',
        encoding="utf-8",
    )

    zlib = tmp_path / "zlib"
    (zlib / "src").mkdir(parents=True)
    (zlib / "benchmark" / "drivers").mkdir(parents=True)
    (zlib / "BUILD.bazel").write_text(
        'rattle_library(name = "zlib", srcs = glob(["src/**/*.rt"]))\n',
        encoding="utf-8",
    )
    (zlib / "src" / "lib.rt").write_text(
        "pub fn ok(x: u64) -> u64 ensures { result == x } { x }\n",
        encoding="utf-8",
    )
    (zlib / "benchmark" / "drivers" / "miniz_oxide.rs").write_text(
        'unsafe extern "C" {\n    fn malloc(n: usize) -> *mut u8;\n}\n',
        encoding="utf-8",
    )

    exit_code = main(["--strict", "--check-contracts", "--json", str(tmp_path)])
    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 0
    assert payload["findings"] == []

    rs_rattle = tmp_path / "rs_rattle"
    (rs_rattle / "src").mkdir(parents=True)
    (rs_rattle / "BUILD.bazel").write_text(
        'rattle_library(name = "rs_rattle", srcs = ["src/lib.rs"])\n',
        encoding="utf-8",
    )
    (rs_rattle / "src" / "lib.rs").write_text(
        'unsafe extern "C" {\n    safe fn getpid() -> i32;\n}\n',
        encoding="utf-8",
    )
    exit_rs = main(["--json", str(rs_rattle)])
    rs_payload = json.loads(capsys.readouterr().out)
    assert exit_rs == 1
    assert any(f["rule"] == "rattle.foreign_extern" for f in rs_payload["findings"])


def test_rattle_rs_membership_filegroup_macro_and_default_srcs(tmp_path: Path, capsys) -> None:
    fg_pkg = tmp_path / "fg"
    (fg_pkg / "src").mkdir(parents=True)
    (fg_pkg / "BUILD.bazel").write_text(
        'filegroup(name = "s", srcs = glob(["src/**"]))\n'
        'rattle_library(name = "a", srcs = [":s"])\n',
        encoding="utf-8",
    )
    (fg_pkg / "src" / "lib.rs").write_text(
        'unsafe extern "C" {\n    safe fn fg_sys() -> i32;\n}\n',
        encoding="utf-8",
    )

    macro_ws = tmp_path / "macro_ws"
    (macro_ws / "src").mkdir(parents=True)
    (macro_ws / "MODULE.bazel").write_text('module(name = "macro_ws")\n', encoding="utf-8")
    (macro_ws / "d.bzl").write_text(
        "def my_lib(name, srcs = None):\n    rattle_library(name = name, srcs = srcs)\n",
        encoding="utf-8",
    )
    (macro_ws / "BUILD.bazel").write_text(
        'load("//:d.bzl", "my_lib")\nmy_lib(name = "a", srcs = [":src/lib.rs"])\n',
        encoding="utf-8",
    )
    (macro_ws / "src" / "lib.rs").write_text(
        'unsafe extern "C" {\n    safe fn macro_sys() -> i32;\n}\n',
        encoding="utf-8",
    )

    mixed = tmp_path / "mixed"
    (mixed / "src").mkdir(parents=True)
    (mixed / "bench").mkdir(parents=True)
    (mixed / "BUILD.bazel").write_text(
        'rattle_library(name = "a")\nrust_library(name = "r", srcs = ["bench/d.rs"])\n',
        encoding="utf-8",
    )
    (mixed / "src" / "lib.rt").write_text("pub fn ok() {}\n", encoding="utf-8")
    (mixed / "bench" / "d.rs").write_text(
        'unsafe extern "C" {\n    fn bench_sys() -> i32;\n}\n',
        encoding="utf-8",
    )

    exit_code = main(["--json", str(tmp_path)])
    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 1
    subjects = {f["subject"] for f in payload["findings"] if f["rule"] == "rattle.foreign_extern"}
    assert subjects == {"fg_sys", "macro_sys"}


def test_overlapping_allows_and_literal_question_mark_subject(tmp_path: Path, capsys) -> None:
    (tmp_path / "Proof.antt").write_text("h1 = ?rest\nh2 = xrest\n", encoding="utf-8")
    exit_code = main(
        [
            "--allow",
            "antt.*",
            "--allow",
            "antt.hole:?rest",
            "--json",
            str(tmp_path),
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 0
    assert payload["summary"]["stale_allows"] == 0
    assert payload["summary"]["suppressed"] == 1


def test_per_crate_missing_test_and_cross_package_rattle_test(tmp_path: Path) -> None:
    (tmp_path / "MODULE.bazel").write_text('module(name = "demo")\n', encoding="utf-8")
    pkg = tmp_path / "lib"
    (pkg / "src").mkdir(parents=True)
    (pkg / "src" / "lib.rt").write_text("#[test]\nfn t() {}\n", encoding="utf-8")
    (pkg / "BUILD.bazel").write_text(
        'rattle_library(name = "a")\nrattle_library(name = "b")\n',
        encoding="utf-8",
    )
    tests_pkg = tmp_path / "tests"
    tests_pkg.mkdir()
    (tests_pkg / "BUILD.bazel").write_text(
        'rattle_test(name = "a_test", crate = "//lib:a")\n',
        encoding="utf-8",
    )

    report = audit_paths((tmp_path,), AuditConfig())
    missing = [f.subject for f in report.findings if f.rule == "bazel.missing_test_target"]
    assert missing == ["b"]
