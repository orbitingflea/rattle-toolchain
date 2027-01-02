"""Tests for checked proof store validation, extraction, and logic resolution."""

from __future__ import annotations

import hashlib
import io
import os
import tarfile
from pathlib import Path

import pytest

from prove.checked import CheckedStore, inspect_checked_dir
from prove.logic import materialize_call_table, resolve_logic_inputs
from prove.models import STDLIB_ORDER, ProveError
from prove.tests.conftest import SyntheticProveFixture, _write_checked_tar


def test_inspect_checked_dir_valid_and_complete(
    synthetic_env: SyntheticProveFixture,
) -> None:
    report = inspect_checked_dir(synthetic_env.checked_dir)
    assert report.ok
    assert report.tar_count == 30
    assert report.has_checked_logic
    assert report.has_checked_linux_logic
    assert report.missing_required == ()
    assert report.errors == ()
    for crate in STDLIB_ORDER:
        assert set(report.stdlib_coverage[crate]) == {
            "contracts",
            "theorem",
            "typing",
            "tests.theorem",
        }


def test_inspect_checked_dir_detects_key_mismatch_and_symlink(
    synthetic_env: SyntheticProveFixture,
) -> None:
    bad_dir = synthetic_env.root / "bad-checked"
    bad_dir.mkdir()
    _write_checked_tar(
        bad_dir,
        "broken",
        {"library/core/core.contracts": b"c"},
        tamper_key="0" * 64,
    )
    report = inspect_checked_dir(bad_dir)
    assert not report.ok
    assert any("does not match filename" in err for err in report.errors)
    assert "bazel/checked_logic" in report.missing_required

    sym_dir = synthetic_env.root / "sym-checked"
    sym_dir.mkdir()
    key = "a" * 64
    tar_path = sym_dir / f"{key}.tar"
    with tarfile.open(tar_path, mode="w") as tf:
        sym = tarfile.TarInfo(name="library/core/evil")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/etc/passwd"
        tf.addfile(sym)
    sym_report = inspect_checked_dir(sym_dir)
    assert not sym_report.ok
    assert any("forbidden link" in err for err in sym_report.errors)


def test_checked_store_selective_extraction_and_tamper_rejection(
    synthetic_env: SyntheticProveFixture,
) -> None:
    store = CheckedStore(synthetic_env.checked_dir, synthetic_env.cache_dir)
    logic_dir = store.checked_logic_dir(linux=False)
    assert (logic_dir / "libraries").is_file()
    core_contracts = store.stdlib_contracts("core")
    assert core_contracts.is_file()
    assert store.stdlib_records("core").is_file()
    assert store.stdlib_theorem("core").is_file()

    assert store.checked_logic_dir(linux=False) == logic_dir

    bad_dir = synthetic_env.root / "tampered-store"
    bad_dir.mkdir()
    _write_checked_tar(
        bad_dir,
        "tampered-core",
        {"library/core/core.contracts": b"c"},
        tamper_key="f" * 64,
    )
    bad_store = CheckedStore(bad_dir, synthetic_env.cache_dir / "bad")
    with pytest.raises(ProveError, match="damaged archive key"):
        bad_store.stdlib_contracts("core")


def test_checked_store_rejects_path_traversal(tmp_path: Path) -> None:
    evil_dir = tmp_path / "evil-checked"
    evil_dir.mkdir()
    key = hashlib.sha256(b"evil").hexdigest()
    tar_path = evil_dir / f"{key}.tar"
    with tarfile.open(tar_path, mode="w") as tf:
        payload = b"escape"
        info = tarfile.TarInfo(name="../escape.txt")
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    report = inspect_checked_dir(evil_dir)
    assert not report.ok
    assert any("escaping tar member" in err for err in report.errors)


def test_materialize_call_table_and_resolve_logic(
    synthetic_env: SyntheticProveFixture,
) -> None:
    call_table = materialize_call_table(
        synthetic_env.rattle_src,
        synthetic_env.cache_dir / "ct",
    )
    bits_text = (call_table / "Base" / "Bits.antt").read_text(encoding="utf-8")
    assert "RattleCallTable.Base.Prelude" in bits_text
    assert "RattleCallTable.Abi.Sysno" in bits_text
    assert "SPDX-License-Identifier" not in bits_text
    assert "pub mod Base\n" in (call_table / "Lib.antt").read_text(encoding="utf-8")
    assert "pub mod Bits\n" in (call_table / "Base" / "Lib.antt").read_text(
        encoding="utf-8"
    )

    store = CheckedStore(synthetic_env.checked_dir, synthetic_env.cache_dir)
    resolved = resolve_logic_inputs(
        checked_dir=store.checked_logic_dir(linux=False),
        rattle_src_root=synthetic_env.rattle_src,
        cache_root=synthetic_env.cache_dir,
        label="checked-logic",
    )
    assert [name for name, _ in resolved.libraries] == [
        "std",
        "RattleCallTable",
        "RattleSpecs",
    ]
    assert "\x00" not in resolved.hashes_file.read_text(encoding="utf-8")
    cli_args = resolved.cli_args()
    assert "--checked-logic" in cli_args
    assert "--logic-hashes" in cli_args
    assert any(arg.startswith("RattleCallTable=") for arg in cli_args)

    resolved_linux = resolve_logic_inputs(
        checked_dir=store.checked_logic_dir(linux=True),
        rattle_src_root=synthetic_env.rattle_src,
        cache_root=synthetic_env.cache_dir,
        label="checked-linux-logic",
    )
    assert [name for name, _ in resolved_linux.libraries] == [
        "std",
        "RattleCallTable",
        "RattleSpecs",
        "RattleLinuxHost",
    ]


def test_materialize_call_table_rejects_sha_mismatch(
    synthetic_env: SyntheticProveFixture,
) -> None:
    bits = (
        synthetic_env.rattle_src
        / "x86-model"
        / "x86"
        / "antt"
        / "X86"
        / "Base"
        / "Bits.antt"
    )
    bits.write_text("-- tampered\n", encoding="utf-8")
    with pytest.raises(ProveError, match="SHA-256 mismatch"):
        materialize_call_table(
            synthetic_env.rattle_src, synthetic_env.cache_dir / "ct-bad"
        )


def test_checked_store_isolates_same_named_directories_and_rejects_empty_dirs(
    tmp_path: Path,
) -> None:
    dir_a = tmp_path / "checked-a"
    dir_b = tmp_path / "checked-b"
    dir_a.mkdir()
    dir_b.mkdir()
    _write_checked_tar(dir_a, "same-key", {"library/core/core.contracts": b"aaaa"})
    _write_checked_tar(dir_b, "same-key", {"library/core/core.contracts": b"bbbb"})

    shared_cache = tmp_path / "shared-cache"
    store_a = CheckedStore(dir_a, shared_cache)
    store_b = CheckedStore(dir_b, shared_cache)
    assert store_a.store_dir != store_b.store_dir
    assert store_a.stdlib_contracts("core").read_bytes() == b"aaaa"
    assert store_b.stdlib_contracts("core").read_bytes() == b"bbbb"

    fake_dir = tmp_path / "fake-dirs"
    fake_dir.mkdir()
    _write_checked_tar(
        fake_dir,
        "empty-logic",
        {},
        dirs=("bazel", "bazel/checked_logic"),
    )
    _write_checked_tar(
        fake_dir,
        "dir-contracts",
        {},
        dirs=("library", "library/core", "library/core/core.contracts"),
    )
    report = inspect_checked_dir(fake_dir)
    assert not report.ok
    assert not report.has_checked_logic
    assert "bazel/checked_logic" in report.missing_required
    assert "library/core/core.contracts" in report.missing_required


def test_materialize_call_table_rejects_doubled_separator(
    synthetic_env: SyntheticProveFixture,
) -> None:
    lock_file = (
        synthetic_env.rattle_src / "rattle" / "logic" / "linux" / "table" / "model.lock"
    )
    lock_file.write_text(
        f"{'0' * 64}  x86/antt/X86//escape.antt\n",
        encoding="utf-8",
    )
    with pytest.raises(ProveError, match="Malformed model.lock line"):
        materialize_call_table(
            synthetic_env.rattle_src, synthetic_env.cache_dir / "ct-sep"
        )


def test_prove_stdlib_fingerprint_follows_symlinked_subdirs_and_hardened_lock(
    synthetic_env: SyntheticProveFixture, tmp_path: Path
) -> None:
    from prove.env import _stdlib_fingerprint

    ext_mod = tmp_path / "prove_ext_mod"
    ext_mod.mkdir()
    ext_rt = ext_mod / "extra.rt"
    ext_rt.write_text("fn v1() {}\n", encoding="utf-8")
    core_src = synthetic_env.rattle_home / "library" / "core" / "src"
    (core_src / "linked_mod").symlink_to(ext_mod, target_is_directory=True)
    (core_src / "self_cycle").symlink_to(core_src, target_is_directory=True)

    rattle_bin = synthetic_env.rattle_home / "build" / "rattle"
    fp1 = _stdlib_fingerprint(rattle_bin, synthetic_env.rattle_home)
    ext_rt.write_text("fn v2() {}\n", encoding="utf-8")
    fp2 = _stdlib_fingerprint(rattle_bin, synthetic_env.rattle_home)
    assert fp2 != fp1

    fifo_cache = tmp_path / "fifo-cache"
    store = CheckedStore(synthetic_env.checked_dir, fifo_cache)
    locks_dir = store.store_dir / "locks"
    locks_dir.mkdir(parents=True)
    os.mkfifo(locks_dir / "index.lock")
    with pytest.raises(ProveError, match="not a regular file"):
        store.stdlib_contracts("core")
