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
