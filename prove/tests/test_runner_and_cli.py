"""End-to-end runner, CLI, and optional live-toolchain tests for `rattle-prove`."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from prove.cli import main
from prove.tests.conftest import SyntheticProveFixture, read_invocations
from toolchain.manifest import default_repo_root


def _base_env_flags(fx: SyntheticProveFixture) -> list[str]:
    return [
        "--rattle-home",
        str(fx.rattle_home),
        "--checked-dir",
        str(fx.checked_dir),
        "--rattle-src",
        str(fx.rattle_src),
        "--cache-dir",
        str(fx.cache_dir),
    ]


def test_cli_warm_trial_check_build_and_inspect(
    synthetic_env: SyntheticProveFixture, capsys: pytest.CaptureFixture[str]
) -> None:
    fx = synthetic_env
    base = _base_env_flags(fx)

    assert (
        main(["inspect-checked", "--checked-dir", str(fx.checked_dir), "--json"]) == 0
    )
    inspected = json.loads(capsys.readouterr().out)
    assert inspected["ok"] is True
    assert inspected["tar_count"] == 30

    assert main(["warm", *base, "--stdlib", "std", "--include-verdict", "--json"]) == 0
    warmed = json.loads(capsys.readouterr().out)
    assert warmed["ok"] is True
    assert warmed["checked_linux_logic"] is not None
    assert set(warmed["stdlib_interfaces"]) == {
        "core",
        "os",
        "access",
        "heap",
        "global",
        "alloc",
        "std",
    }

    assert (
        main(
            [
                "trial",
                *base,
                str(fx.app_dir),
                "--dep",
                f"mathlib={fx.mathlib_dir}",
                "--only",
                "main",
                "--no-callees",
                "--json",
            ]
        )
        == 0
    )
    trial_res = json.loads(capsys.readouterr().out)
    assert trial_res["ok"] is True
    assert [s["step"] for s in trial_res["steps"]] == [
        "interface",
        "contracts",
        "theorem",
        "typing",
        "trial",
    ]

    assert (
        main(
            [
                "check",
                *base,
                str(fx.mathlib_dir),
                "--json",
            ]
        )
        == 0
    )
    check_res = json.loads(capsys.readouterr().out)
    assert check_res["ok"] is True
    assert [s["step"] for s in check_res["steps"]] == [
        "interface",
        "contracts",
        "theorem",
        "typing",
    ]

    out_bin = fx.root / "out" / "app.bin"
    assert (
        main(
            [
                "build",
                *base,
                str(fx.app_dir),
                "--dep",
                f"mathlib={fx.mathlib_dir}",
                "-o",
                str(out_bin),
                "--o3",
                "--axiom",
                "Prim.Axiom.lem",
                "--run",
                "--run-arg",
                "hello",
                "--json",
            ]
        )
        == 0
    )
    build_res = json.loads(capsys.readouterr().out)
    assert build_res["ok"] is True
    assert Path(build_res["binary_path"]) == out_bin
    assert build_res["axioms"] == ["axiom Prim.Axiom.lem"]
    assert build_res["run"]["returncode"] == 0
    assert build_res["run"]["stdout"] == "verified-ok:hello\n"

    calls = read_invocations(fx.invocations_log)
    verdict_call = [c for c in calls if c["step"] == "verdict"][-1]
    verdict_args = verdict_call["args"]
    assert isinstance(verdict_args, list)
    assert "-O3" in verdict_args
    assert "--axiom" in verdict_args
    assert any(str(a).endswith("mathlib.typing") for a in verdict_args)
    assert any(str(a).endswith("std.theorem") for a in verdict_args)


def test_trial_reports_open_goals_and_respects_only(
    synthetic_env: SyntheticProveFixture, capsys: pytest.CaptureFixture[str]
) -> None:
    fx = synthetic_env
    base = _base_env_flags(fx)
    bad_dir = fx.root / "crates" / "bad"
    (bad_dir / "src").mkdir(parents=True)
    (bad_dir / "src" / "main.rt").write_text(
        "// FAIL_GOAL\npub fn main() {}\n", encoding="utf-8"
    )

    assert main(["trial", *base, str(bad_dir), "--json"]) == 1
    failed = json.loads(capsys.readouterr().out)
    assert failed["ok"] is False
    assert len(failed["open_goals"]) == 2
    assert failed["open_goals"][0]["function"] == "bad_fn"
    assert failed["open_goals"][0]["goal"] == "overflow_add-result"

    assert (
        main(["trial", *base, str(bad_dir), "--only", "safe_fn", "--fresh", "--json"])
        == 0
    )
    passed = json.loads(capsys.readouterr().out)
    assert passed["ok"] is True


def test_build_mir_and_reject_library_target(
    synthetic_env: SyntheticProveFixture, capsys: pytest.CaptureFixture[str]
) -> None:
    fx = synthetic_env
    base = _base_env_flags(fx)

    mir_out = fx.root / "out" / "app.mir"
    assert (
        main(["build", *base, str(fx.app_dir), "-o", str(mir_out), "--mir", "--json"])
        == 0
    )
    mir_res = json.loads(capsys.readouterr().out)
    assert mir_res["ok"] is True
    assert mir_out.read_text(encoding="utf-8").strip() == "VERIFIED_MIR"

    assert (
        main(["build", *base, str(fx.mathlib_dir), "-o", str(fx.root / "out/x")]) == 1
    )
    assert "requires a binary crate" in capsys.readouterr().err


def test_build_clears_stale_axioms_handles_run_timeout_and_passes_interface_flags(
    synthetic_env: SyntheticProveFixture,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fx = synthetic_env
    base = _base_env_flags(fx)

    assert (
        main(
            [
                "check",
                *base,
                str(fx.mathlib_dir),
                "--feature",
                "fast",
                "--edition",
                "2024",
                "--no-debug-assertions",
                "--crate-env",
                "MODE=prod",
                "--max-type-depth",
                "256",
                "--json",
            ]
        )
        == 0
    )
    capsys.readouterr()
    iface_call = [
        c for c in read_invocations(fx.invocations_log) if c["step"] == "interface"
    ][-1]
    iface_args = iface_call["args"]
    assert isinstance(iface_args, list)
    assert "--feature" in iface_args and "mathlib/fast" in iface_args
    assert "--edition" in iface_args and "mathlib/2024" in iface_args
    assert "--no-debug-assertions" in iface_args
    assert "--env" in iface_args and "mathlib/MODE=prod" in iface_args
    assert "--max-type-depth" in iface_args and "256" in iface_args

    out_bin = fx.root / "out" / "reuse.bin"
    assert (
        main(
            [
                "build",
                *base,
                str(fx.app_dir),
                "-o",
                str(out_bin),
                "--axiom",
                "Prim.Axiom.lem",
                "--json",
            ]
        )
        == 0
    )
    first = json.loads(capsys.readouterr().out)
    assert first["axioms"] == ["axiom Prim.Axiom.lem"]

    assert main(["build", *base, str(fx.app_dir), "-o", str(out_bin), "--json"]) == 0
    second = json.loads(capsys.readouterr().out)
    assert second["axioms"] == []
    assert "axioms_file" not in second

    assert (
        main(
            [
                "build",
                *base,
                str(fx.app_dir),
                "-o",
                str(out_bin),
                "--run",
                "--run-arg",
                "sleep",
                "--timeout",
                "0.2",
                "--json",
            ]
        )
        == 1
    )
    timed_out = json.loads(capsys.readouterr().out)
    assert timed_out["ok"] is False
    assert timed_out["run"]["returncode"] == 124
    assert "timed out" in timed_out["run"]["stderr"]

    monkeypatch.setenv("RATTLE_TOOLCHAIN_RELEASE", "nonexistent-release-tag")
    assert main(["check", *base, str(fx.mathlib_dir)]) == 1
    assert "nonexistent-release-tag" in capsys.readouterr().err


def test_warm_stdlib_cache_reused_by_core_and_alloc_runs(
    synthetic_env: SyntheticProveFixture, capsys: pytest.CaptureFixture[str]
) -> None:
    fx = synthetic_env
    base = _base_env_flags(fx)

    assert main(["warm", *base, "--stdlib", "std", "--json"]) == 0
    capsys.readouterr()

    def _stdlib_interface_crates() -> list[str]:
        crates: list[str] = []
        for call in read_invocations(fx.invocations_log):
            if call["step"] != "interface":
                continue
            args = call["args"]
            assert isinstance(args, list)
            crate = args[args.index("--crate-name") + 1]
            if crate in {"core", "os", "access", "heap", "global", "alloc", "std"}:
                crates.append(crate)
        return crates

    assert _stdlib_interface_crates() == [
        "core",
        "os",
        "access",
        "heap",
        "global",
        "alloc",
        "std",
    ]

    assert main(["check", *base, str(fx.mathlib_dir), "--json"]) == 0
    capsys.readouterr()
    assert len(_stdlib_interface_crates()) == 7

    alloc_dir = fx.root / "crates" / "alloc_lib"
    (alloc_dir / "src").mkdir(parents=True)
    (alloc_dir / "proofs").mkdir(parents=True)
    (alloc_dir / "src" / "lib.rt").write_text(
        "use alloc::vec::Vec;\npub fn make() -> Vec<u8> { Vec::new() }\n",
        encoding="utf-8",
    )
    (alloc_dir / "proofs" / "Lib.antt").write_text(
        "mod proofs where\n", encoding="utf-8"
    )

    assert main(["check", *base, str(alloc_dir), "--json"]) == 0
    capsys.readouterr()
    assert len(_stdlib_interface_crates()) == 7

    ifaces_dirs = list((fx.cache_dir / "prove").glob("*/stdlib-ifaces/*"))
    assert len(ifaces_dirs) == 1

    fresh_cache = fx.root / "fresh-cache"
    fresh_base = [
        "--rattle-home",
        str(fx.rattle_home),
        "--checked-dir",
        str(fx.checked_dir),
        "--rattle-src",
        str(fx.rattle_src),
        "--cache-dir",
        str(fresh_cache),
    ]
    before_fresh = len(_stdlib_interface_crates())
    assert main(["check", *fresh_base, str(fx.mathlib_dir), "--json"]) == 0
    capsys.readouterr()
    assert _stdlib_interface_crates()[before_fresh:] == ["core"]

    assert main(["warm", *fresh_base, "--stdlib", "std", "--json"]) == 0
    capsys.readouterr()
    assert _stdlib_interface_crates()[before_fresh:] == [
        "core",
        "os",
        "access",
        "heap",
        "global",
        "alloc",
        "std",
    ]


def test_bin_entrypoint_executes_directly(synthetic_env: SyntheticProveFixture) -> None:
    bin_path = default_repo_root() / "bin" / "rattle-prove"
    proc = subprocess.run(
        [
            sys.executable,
            str(bin_path),
            "inspect-checked",
            "--checked-dir",
            str(synthetic_env.checked_dir),
            "--json",
        ],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["ok"] is True


@pytest.mark.skipif(
    os.environ.get("RATTLE_PROVE_LIVE") != "1",
    reason="Set RATTLE_PROVE_LIVE=1 to run against the real Rattle compiler and checked proofs",
)
def test_live_multi_crate_proof_and_verified_binary(tmp_path: Path) -> None:
    mathlib = tmp_path / "mathlib"
    (mathlib / "src").mkdir(parents=True)
    (mathlib / "specs").mkdir(parents=True)
    (mathlib / "proofs").mkdir(parents=True)
    (mathlib / "specs" / "Lib.antt").write_text(
        "from Prim.Native.Nat use ℕ\n"
        "from native.Bool use ltb\n"
        "from std.Bool use cond\n\n"
        "abbrev pub larger : ℕ → ℕ → ℕ\n"
        "larger x y = cond (ltb x y) y x\n",
        encoding="utf-8",
    )
    (mathlib / "src" / "lib.rt").write_text(
        "#![total]\n"
        "pub fn max_u8(x: u8, y: u8) -> u8\n"
        "    ensures { result ≡ specs.larger x y }\n"
        "{\n"
        "    if x < y { y } else { x }\n"
        "}\n",
        encoding="utf-8",
    )
    (mathlib / "proofs" / "Lib.antt").write_text(
        "from RattleGenerated.Prelude use ThisTarget\n"
        "mod proofs ⦃this_target : ThisTarget⦄ where\n"
        "pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic\n",
        encoding="utf-8",
    )

    app = tmp_path / "app"
    (app / "src").mkdir(parents=True)
    (app / "proofs").mkdir(parents=True)
    (app / "src" / "main.rt").write_text(
        "#[unconfined]\n"
        "pub fn main() {\n"
        "    let m = mathlib::max_u8(19, 42);\n"
        '    std::println!("verified-max={}", m);\n'
        "}\n",
        encoding="utf-8",
    )
    (app / "proofs" / "Lib.antt").write_text(
        "from RattleGenerated.Prelude use ThisTarget\n"
        "mod proofs ⦃this_target : ThisTarget⦄ where\n"
        "pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic\n",
        encoding="utf-8",
    )

    bin_path = default_repo_root() / "bin" / "rattle-prove"
    out_bin = tmp_path / "app.bin"
    proc = subprocess.run(
        [
            sys.executable,
            str(bin_path),
            "build",
            str(app),
            "--dep",
            f"mathlib={mathlib}",
            "-o",
            str(out_bin),
            "--run",
            "--json",
        ],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    payload = json.loads(proc.stdout)
    assert payload["ok"] is True
    assert payload["run"]["returncode"] == 0
    assert payload["run"]["stdout"] == "verified-max=42\n"
