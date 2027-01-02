"""Tests for stdlib cache key traversal, safe cleaning, and concurrent locking."""

from __future__ import annotations

import os
import stat
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from rtest.cache import (
    clean_build_cache,
    compute_stdlib_cache_key,
    ensure_stdlib_artifacts,
)
from rtest.cli import main
from rtest.models import RTestError
from rtest.toolchain_env import STDLIB_NAMES, ToolchainEnv

from .test_builder_and_runner import _make_fake_toolchain

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
_CLI = _REPO_ROOT / "bin" / "rattle-test"


def _make_env(rattle_home: Path, build_cache: Path) -> ToolchainEnv:
    return ToolchainEnv(
        rattle_home=rattle_home,
        rattle_bin=rattle_home / "build" / "rattle",
        wasm_dir=None,
        node_bin=None,
        build_cache_dir=build_cache,
    )


def test_cache_key_follows_symlinked_stdlib_subdirs_and_handles_cycles(
    tmp_path: Path,
) -> None:
    home = _make_fake_toolchain(tmp_path)
    rattle_bin = home / "build" / "rattle"

    external_mod = tmp_path / "external_mod"
    external_mod.mkdir()
    extra_rt = external_mod / "extra.rt"
    extra_rt.write_text("pub fn v1() -> u64 { 1 }\n", encoding="utf-8")

    core_src = home / "library" / "core" / "src"
    (core_src / "linked_mod").symlink_to(external_mod, target_is_directory=True)
    (core_src / "linked_mod_dup").symlink_to(external_mod, target_is_directory=True)
    (core_src / "self_cycle").symlink_to(core_src, target_is_directory=True)
    (core_src / "broken_link").symlink_to(tmp_path / "does_not_exist")

    key1 = compute_stdlib_cache_key(home, rattle_bin)
    extra_rt.write_text("pub fn v2() -> u64 { 2 }\n", encoding="utf-8")
    key2 = compute_stdlib_cache_key(home, rattle_bin)

    assert key2 != key1


def test_cache_key_changes_when_retargeting_symlink_between_visited_dirs(
    tmp_path: Path,
) -> None:
    home = _make_fake_toolchain(tmp_path)
    rattle_bin = home / "build" / "rattle"
    core_src = home / "library" / "core" / "src"

    mod_a = core_src / "mod_a"
    mod_b = core_src / "mod_b"
    mod_a.mkdir()
    mod_b.mkdir()
    (mod_a / "a.rt").write_text("pub fn a() -> u64 { 1 }\n", encoding="utf-8")
    (mod_b / "b.rt").write_text("pub fn b() -> u64 { 2 }\n", encoding="utf-8")
    (mod_a / "loop_b").symlink_to(mod_b, target_is_directory=True)
    (mod_b / "loop_a").symlink_to(mod_a, target_is_directory=True)

    active = core_src / "z_active"
    active.symlink_to(mod_a, target_is_directory=True)
    key_a = compute_stdlib_cache_key(home, rattle_bin)

    active.unlink()
    active.symlink_to(mod_b, target_is_directory=True)
    key_b = compute_stdlib_cache_key(home, rattle_bin)

    assert key_b != key_a


def test_clean_build_cache_refuses_symlink_and_non_dir_stdlib(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    outside = tmp_path / "outside"
    (outside / "nested").mkdir(parents=True)
    victim_file = outside / "important.txt"
    victim_nested = outside / "nested" / "keep.txt"
    victim_file.write_text("precious\n", encoding="utf-8")
    victim_nested.write_text("keep\n", encoding="utf-8")

    build_cache = tmp_path / "build-cache"
    build_cache.mkdir()
    (build_cache / "stdlib").symlink_to(outside, target_is_directory=True)

    with pytest.raises(RTestError, match="symbolic link"):
        clean_build_cache(build_cache)

    assert victim_file.read_text(encoding="utf-8") == "precious\n"
    assert victim_nested.read_text(encoding="utf-8") == "keep\n"

    rc = main(["cache", "clean", "--build-cache-dir", str(build_cache)])
    assert rc == 1
    assert "symbolic link" in capsys.readouterr().err
    assert victim_file.is_file()
    assert victim_nested.is_file()

    file_cache = tmp_path / "file-cache"
    file_cache.mkdir()
    (file_cache / "stdlib").write_text("not a dir\n", encoding="utf-8")
    with pytest.raises(RTestError, match="non-directory"):
        clean_build_cache(file_cache)
    assert (file_cache / "stdlib").read_text(encoding="utf-8") == "not a dir\n"


def test_ensure_stdlib_artifacts_refuses_symlink_stdlib_dir(tmp_path: Path) -> None:
    home = _make_fake_toolchain(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    build_cache = tmp_path / "build-cache"
    build_cache.mkdir()
    (build_cache / "stdlib").symlink_to(outside, target_is_directory=True)
    env = _make_env(home, build_cache)

    with (
        pytest.raises(RTestError, match="symbolic link"),
        ensure_stdlib_artifacts(env, tier="interface"),
    ):
        pass

    assert list(outside.iterdir()) == []


def test_clean_build_cache_removes_only_marked_cache_entries(tmp_path: Path) -> None:
    home = _make_fake_toolchain(tmp_path)
    build_cache = tmp_path / "build-cache"
    env = _make_env(home, build_cache)

    with ensure_stdlib_artifacts(env, tier="interface") as stdlib:
        cached_root = stdlib.cache_root
        assert cached_root.is_dir()

    stdlib_dir = build_cache / "stdlib"
    unrelated_file = stdlib_dir / "notes.txt"
    unrelated_file.write_text("user note\n", encoding="utf-8")

    unrelated_dir = stdlib_dir / "custom_dir"
    unrelated_dir.mkdir()
    (unrelated_dir / "data.txt").write_text("user data\n", encoding="utf-8")

    unmarked_hex_dir = stdlib_dir / ("a" * 32)
    unmarked_hex_dir.mkdir()
    (unmarked_hex_dir / "keep.txt").write_text("not a cache entry\n", encoding="utf-8")

    invalid_utf8_dir = stdlib_dir / ("c" * 32)
    invalid_utf8_dir.mkdir()
    (invalid_utf8_dir / ".rtest-stdlib-cache").write_bytes(b"\xff\xfe\x00")

    outside = tmp_path / "outside-target"
    outside.mkdir()
    (outside / "safe.txt").write_text("safe\n", encoding="utf-8")
    symlink_hex_entry = stdlib_dir / ("b" * 32)
    symlink_hex_entry.symlink_to(outside, target_is_directory=True)

    assert clean_build_cache(build_cache) is True
    assert not cached_root.exists()
    assert unrelated_file.is_file()
    assert (unrelated_dir / "data.txt").is_file()
    assert (unmarked_hex_dir / "keep.txt").is_file()
    assert (invalid_utf8_dir / ".rtest-stdlib-cache").is_file()
    assert symlink_hex_entry.is_symlink()
    assert (outside / "safe.txt").is_file()

    assert clean_build_cache(build_cache) is False


def test_ensure_stdlib_artifacts_refuses_non_empty_unmarked_entry(
    tmp_path: Path,
) -> None:
    home = _make_fake_toolchain(tmp_path)
    build_cache = tmp_path / "build-cache"
    env = _make_env(home, build_cache)
    key = compute_stdlib_cache_key(home, env.rattle_bin)
    existing = build_cache / "stdlib" / key
    existing.mkdir(parents=True)
    precious = existing / "unrelated.txt"
    precious.write_text("do not adopt\n", encoding="utf-8")

    with (
        pytest.raises(RTestError, match="without valid marker"),
        ensure_stdlib_artifacts(env, tier="interface"),
    ):
        pass

    assert not (existing / ".rtest-stdlib-cache").exists()
    assert clean_build_cache(build_cache) is False
    assert precious.is_file()


def test_ensure_stdlib_artifacts_recovers_after_crash_before_marker_rename(
    tmp_path: Path,
) -> None:
    home = _make_fake_toolchain(tmp_path)
    build_cache = tmp_path / "build-cache"
    env = _make_env(home, build_cache)

    crash_script = """\
import os, pathlib, sys
import rtest.cache as cache
from rtest.toolchain_env import ToolchainEnv

real_replace = cache.os.replace


def crash_on_marker(src, dst):
    if pathlib.Path(dst).name == ".rtest-stdlib-cache":
        os._exit(99)
    return real_replace(src, dst)


cache.os.replace = crash_on_marker
home = pathlib.Path(sys.argv[1])
env = ToolchainEnv(
    rattle_home=home,
    rattle_bin=home / "build" / "rattle",
    wasm_dir=None,
    node_bin=None,
    build_cache_dir=pathlib.Path(sys.argv[2]),
)
with cache.ensure_stdlib_artifacts(env, tier="interface"):
    pass
"""
    crash_proc = subprocess.run(
        [sys.executable, "-c", crash_script, str(home), str(build_cache)],
        cwd=str(_REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert crash_proc.returncode == 99, crash_proc.stderr + crash_proc.stdout

    with ensure_stdlib_artifacts(env, tier="interface") as stdlib:
        assert stdlib.interfaces["std"].is_file()
    assert clean_build_cache(build_cache) is True


def test_clean_build_cache_nonexistent_or_foreign_stdlib_does_not_create_locks(
    tmp_path: Path,
) -> None:
    missing = tmp_path / "does-not-exist"
    assert clean_build_cache(missing) is False
    assert not missing.exists()

    foreign = tmp_path / "foreign"
    (foreign / "stdlib").mkdir(parents=True)
    (foreign / "stdlib" / "keep.txt").write_text("keep\n", encoding="utf-8")
    assert clean_build_cache(foreign) is False
    assert not (foreign / "locks").exists()
    assert (foreign / "stdlib" / "keep.txt").is_file()


def test_clean_build_cache_waits_for_active_artifact_use(tmp_path: Path) -> None:
    home = _make_fake_toolchain(tmp_path)
    build_cache = tmp_path / "build-cache"
    env = _make_env(home, build_cache)

    clean_started = threading.Event()
    clean_finished = threading.Event()

    def _run_clean() -> bool:
        clean_started.set()
        try:
            return clean_build_cache(build_cache)
        finally:
            clean_finished.set()

    with ThreadPoolExecutor(max_workers=1) as pool:
        with ensure_stdlib_artifacts(env, tier="native") as stdlib:
            cached_root = stdlib.cache_root
            clean_future = pool.submit(_run_clean)
            assert clean_started.wait(timeout=2.0)

            assert not clean_finished.wait(timeout=0.2)
            for crate in STDLIB_NAMES:
                assert stdlib.interfaces[crate].is_file()
                assert stdlib.codegen_interfaces[crate].is_file()
                assert stdlib.exports[crate].is_file()
                assert stdlib.objects[crate].is_file()

        assert clean_finished.wait(timeout=5.0)
        assert clean_future.result(timeout=5.0) is True
    assert not cached_root.exists()


def test_concurrent_readers_share_stdlib_cache_lock(tmp_path: Path) -> None:
    home = _make_fake_toolchain(tmp_path)
    build_cache = tmp_path / "build-cache"
    env = _make_env(home, build_cache)

    start_together = threading.Barrier(2, timeout=5.0)
    hold_together = threading.Barrier(2, timeout=5.0)

    def _reader() -> None:
        start_together.wait()
        with ensure_stdlib_artifacts(env, tier="interface") as stdlib:
            assert stdlib.interfaces["std"].is_file()
            hold_together.wait()

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(_reader)
        f2 = pool.submit(_reader)
        f1.result(timeout=10.0)
        f2.result(timeout=10.0)


def test_cli_interpret_run_holds_cache_lock_against_concurrent_clean(
    tmp_path: Path,
) -> None:
    home = _make_fake_toolchain(tmp_path)
    build_cache = tmp_path / "build-cache"
    crate_dir = tmp_path / "demo"
    (crate_dir / "src").mkdir(parents=True)
    (crate_dir / "src" / "lib.rt").write_text("// demo\n", encoding="utf-8")

    ready_flag = tmp_path / "interpret.ready"
    release_flag = tmp_path / "interpret.release"

    real_fake = home / "build" / "rattle"
    orig_script = real_fake.read_text(encoding="utf-8")
    real_fake.write_text(
        orig_script.replace(
            'elif step == "interpret":',
            f"""elif step == "interpret":
    import time as _time
    _ready = pathlib.Path({str(ready_flag)!r})
    _release = pathlib.Path({str(release_flag)!r})
    if not _ready.exists():
        _ready.write_text("ready", encoding="utf-8")
    _deadline = _time.monotonic() + 30.0
    while not _release.exists() and _time.monotonic() < _deadline:
        _time.sleep(0.02)
    for _tok in args[1:]:
        if _tok.endswith(".mir") and not pathlib.Path(_tok).is_file():
            sys.stderr.write(f"missing mir input: {{_tok}}\\n")
            sys.exit(99)""",
        ),
        encoding="utf-8",
    )
    os.chmod(real_fake, stat.S_IRWXU)

    run_proc = subprocess.Popen(
        [
            sys.executable,
            str(_CLI),
            "run",
            str(crate_dir),
            "--rattle-home",
            str(home),
            "--build-cache-dir",
            str(build_cache),
            "--backend",
            "interpret",
            "--filter",
            "pass_plain",
            "--json",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    clean_proc: subprocess.Popen[str] | None = None
    try:
        deadline = time.monotonic() + 10.0
        while not ready_flag.exists() and time.monotonic() < deadline:
            assert run_proc.poll() is None, (
                run_proc.stderr.read() if run_proc.stderr else ""
            )
            time.sleep(0.02)
        assert ready_flag.exists(), "interpret step did not start in time"

        clean_ready = tmp_path / "clean.ready"
        clean_proc = subprocess.Popen(
            [
                sys.executable,
                "-c",
                (
                    "import pathlib, sys; "
                    "from rtest.cli import main; "
                    "pathlib.Path(sys.argv[1]).write_text('go', encoding='utf-8'); "
                    "sys.exit(main(sys.argv[2:]))"
                ),
                str(clean_ready),
                "cache",
                "clean",
                "--build-cache-dir",
                str(build_cache),
            ],
            cwd=str(_REPO_ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        clean_deadline = time.monotonic() + 10.0
        while not clean_ready.exists() and time.monotonic() < clean_deadline:
            assert clean_proc.poll() is None, (
                clean_proc.stderr.read() if clean_proc.stderr else ""
            )
            time.sleep(0.01)
        assert clean_ready.exists(), "cache clean process did not reach entry point"
        time.sleep(0.25)
        assert run_proc.poll() is None, (
            "interpret run exited before lock contention check"
        )
        assert clean_proc.poll() is None, (
            "cache clean proceeded while interpret run was active"
        )

        release_flag.write_text("go", encoding="utf-8")
        run_stdout, run_stderr = run_proc.communicate(timeout=10.0)
        clean_stdout, clean_stderr = clean_proc.communicate(timeout=10.0)
    finally:
        release_flag.write_text("go", encoding="utf-8")
        for proc in (run_proc, clean_proc):
            if proc is not None and proc.poll() is None:
                proc.kill()
                proc.wait()

    assert run_proc.returncode == 0, run_stderr + run_stdout
    assert clean_proc.returncode == 0, clean_stderr + clean_stdout
    assert not (build_cache / "stdlib").exists()
