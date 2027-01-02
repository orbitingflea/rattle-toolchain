"""Shared synthetic fixtures for `rattle-prove` tests."""

from __future__ import annotations

import hashlib
import io
import json
import os
import tarfile
from dataclasses import dataclass
from pathlib import Path

import pytest

from prove.models import STDLIB_ORDER


@dataclass(frozen=True)
class SyntheticProveFixture:
    """Paths to a complete synthetic compiler, checked store, logic tree, and sample crates."""

    root: Path
    rattle_home: Path
    checked_dir: Path
    rattle_src: Path
    cache_dir: Path
    mathlib_dir: Path
    app_dir: Path
    invocations_log: Path


_STUB_RATTLE_SCRIPT = r"""#!/usr/bin/env python3
import json
import os
import pathlib
import stat
import sys

args = sys.argv[1:]
if not args:
    sys.exit(2)

step = args[0]
log_path = os.environ.get("RATTLE_STUB_LOG")
if log_path:
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"step": step, "args": args}) + "\n")

def flag_value(flag: str):
    if flag in args:
        return args[args.index(flag) + 1]
    return None

def flag_values(flag: str):
    vals = []
    for idx, tok in enumerate(args):
        if tok == flag and idx + 1 < len(args):
            vals.append(args[idx + 1])
    return vals

output = pathlib.Path(flag_value("--output")) if flag_value("--output") else None

if step == "interface":
    cg = pathlib.Path(flag_value("--codegen-output"))
    assert output is not None
    if not str(cg).endswith(".rtc"):
        print(f"error: {cg} doesn't end in `.rtc`", file=sys.stderr)
        sys.exit(1)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(b"rti:" + flag_value("--crate-name").encode())
    cg.write_bytes(b"rtc:" + flag_value("--crate-name").encode())
    sys.exit(0)

if step == "contracts":
    assert output is not None
    output.parent.mkdir(parents=True, exist_ok=True)
    for suffix in ("", ".layouts", ".below", ".records"):
        pathlib.Path(f"{output}{suffix}").write_bytes(b"contracts:" + suffix.encode())
    sys.exit(0)

if step == "theorem":
    assert output is not None
    src_file = pathlib.Path(args[-1])
    src_text = src_file.read_text(encoding="utf-8")
    cache_dir = pathlib.Path(f"{output}.cache")
    cache_dir.mkdir(parents=True, exist_ok=True)
    (cache_dir / "state").write_text("cached\n", encoding="utf-8")
    if "FAIL_GOAL" in src_text and flag_value("--only") != "safe_fn":
        print(
            "error: `bad_fn` has goals that proofs/ doesn't answer\n"
            f" --> {src_file}:4:1\n"
            "  |\n"
            "4 | fn bad_fn() {}\n"
            "  | ^\n"
            "    goal overflow_add-result, line 6 : (args.a + args.b) < (2 ^ 64)\n"
            "    goal returns, line 7 : ⟦result ≡ a + b⟧\n",
            file=sys.stderr,
        )
        sys.exit(1)
    if "--trial" not in args:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(b"theorem:" + flag_value("--crate-name").encode())
    sys.exit(0)

if step == "typing":
    assert output is not None
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(b"typing:" + flag_value("--crate-name").encode())
    sys.exit(0)

if step == "verdict":
    assert output is not None
    output.parent.mkdir(parents=True, exist_ok=True)
    axioms = flag_values("--axiom")
    if axioms:
        pathlib.Path(f"{output}.axioms").write_text(
            "\n".join(f"axiom {ax}" for ax in axioms) + "\n",
            encoding="utf-8",
        )
    if "--mir" in args:
        output.write_text("VERIFIED_MIR\n", encoding="utf-8")
    else:
        output.write_text(
            "#!/bin/sh\nif [ \"$1\" = \"sleep\" ]; then sleep 2; fi\necho \"verified-ok:$*\"\n",
            encoding="utf-8",
        )
        os.chmod(output, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP)
    sys.exit(0)

print(f"error: unsupported stub step {step}", file=sys.stderr)
sys.exit(2)
"""


def _write_checked_tar(
    dest_dir: Path,
    key_seed: str,
    files: dict[str, bytes],
    *,
    dirs: tuple[str, ...] = (),
    tamper_key: str | None = None,
) -> Path:
    key = hashlib.sha256(key_seed.encode("utf-8")).hexdigest()
    tar_path = dest_dir / f"{key}.tar"
    with tarfile.open(tar_path, mode="w") as tf:
        for dirname in dirs:
            info = tarfile.TarInfo(name=dirname)
            info.type = tarfile.DIRTYPE
            info.mode = 0o755
            tf.addfile(info)
        for arcname, payload in files.items():
            info = tarfile.TarInfo(name=arcname)
            info.size = len(payload)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(payload))
        key_bytes = f"{tamper_key if tamper_key is not None else key}\n".encode()
        key_info = tarfile.TarInfo(name="key")
        key_info.size = len(key_bytes)
        key_info.mode = 0o644
        tf.addfile(key_info, io.BytesIO(key_bytes))
    return tar_path


def build_synthetic_fixture(root: Path) -> SyntheticProveFixture:
    """Create a complete synthetic compiler, checked archive set, logic tree, and crates."""
    rattle_home = root / "rattle-home"
    rattle_bin = rattle_home / "build" / "rattle"
    rattle_bin.parent.mkdir(parents=True)
    rattle_bin.write_text(_STUB_RATTLE_SCRIPT, encoding="utf-8")
    os.chmod(rattle_bin, 0o755)

    for crate in STDLIB_ORDER:
        src = rattle_home / "library" / crate / "src"
        src.mkdir(parents=True)
        (src / "lib.rt").write_text(f"// {crate}\n", encoding="utf-8")

    rattle_src = root / "rattle-src"
    (rattle_src / "rattle" / "bazel").mkdir(parents=True)
    (rattle_src / "rattle" / "antt").mkdir(parents=True)
    (rattle_src / "rattle" / "logic" / "linux" / "table").mkdir(parents=True)
    (rattle_src / "rattle" / "logic" / "linux" / "host" / "src").mkdir(parents=True)
    (rattle_src / "rattle" / "logic" / "specs" / "src").mkdir(parents=True)
    (rattle_src / "antt" / "lib" / "std" / "src").mkdir(parents=True)

    (rattle_src / "antt" / "lib" / "std" / "src" / "Bool.antt").write_text(
        "pub data Bool\n", encoding="utf-8"
    )
    (rattle_src / "rattle" / "logic" / "specs" / "src" / "Lib.antt").write_text(
        "pub mod Lib\n", encoding="utf-8"
    )
    (
        rattle_src / "rattle" / "logic" / "linux" / "host" / "src" / "Lib.antt"
    ).write_text("pub mod Host\n", encoding="utf-8")

    x86_bits_body = "from X86.Base.Prelude use Bits\nfrom X86User.Abi.Sysno use Read\n"
    x86_bits_file = (
        rattle_src / "x86-model" / "x86" / "antt" / "X86" / "Base" / "Bits.antt"
    )
    x86_bits_file.parent.mkdir(parents=True)
    x86_bits_file.write_text(
        "-- Copyright 2026 Example\n-- SPDX-License-Identifier: Apache-2.0\n"
        + x86_bits_body,
        encoding="utf-8",
    )
    x86_bits_sha = hashlib.sha256(x86_bits_body.encode("utf-8")).hexdigest()
    (rattle_src / "rattle" / "logic" / "linux" / "table" / "model.lock").write_text(
        f"{x86_bits_sha}  x86/antt/X86/Base/Bits.antt\n",
        encoding="utf-8",
    )

    (rattle_src / "rattle" / "antt" / "BUILD.bazel").write_text(
        'antt_library(name = "std", folder = "lib/std")\n',
        encoding="utf-8",
    )
    (rattle_src / "rattle" / "bazel" / "BUILD.bazel").write_text(
        "logic(\n"
        '    name = "logic",\n'
        "    libraries = {\n"
        '        "//antt:std": "std",\n'
        '        "//logic/linux/table": "RattleCallTable",\n'
        '        "//logic/specs": "RattleSpecs",\n'
        "    },\n"
        ")\n"
        "logic(\n"
        '    name = "linux_logic",\n'
        '    base = ":logic",\n'
        '    libraries = {"//logic/linux/host": "RattleLinuxHost"},\n'
        ")\n",
        encoding="utf-8",
    )

    checked_dir = root / "checked"
    checked_dir.mkdir(parents=True)
    logic_manifest = (
        "std " + "1" * 64 + " Bool.antt\n"
        "RattleCallTable " + "2" * 64 + " Base/Bits.antt Lib.antt\n"
        "RattleSpecs " + "3" * 64 + " Lib.antt\n\x00"
    ).encode("utf-8")
    linux_manifest = logic_manifest.rstrip(b"\x00") + (
        "RattleLinuxHost " + "4" * 64 + " Lib.antt\n\x00"
    ).encode("utf-8")

    _write_checked_tar(
        checked_dir,
        "checked_logic",
        {"bazel/checked_logic/libraries": logic_manifest},
        dirs=("bazel", "bazel/checked_logic"),
    )
    _write_checked_tar(
        checked_dir,
        "checked_linux_logic",
        {"bazel/checked_linux_logic/libraries": linux_manifest},
        dirs=("bazel", "bazel/checked_linux_logic"),
    )
    for crate in STDLIB_ORDER:
        _write_checked_tar(
            checked_dir,
            f"{crate}-contracts",
            {
                f"library/{crate}/{crate}.contracts": b"c",
                f"library/{crate}/{crate}.contracts.layouts": b"l",
                f"library/{crate}/{crate}.contracts.below": b"b",
                f"library/{crate}/{crate}.contracts.records": b"r",
            },
        )
        _write_checked_tar(
            checked_dir,
            f"{crate}-theorem",
            {f"library/{crate}/{crate}.theorem": b"t"},
        )
        _write_checked_tar(
            checked_dir,
            f"{crate}-typing",
            {f"library/{crate}/{crate}.typing": b"y"},
        )
        _write_checked_tar(
            checked_dir,
            f"{crate}-tests",
            {f"library/{crate}/{crate}.tests.theorem": b"ts"},
        )

    mathlib_dir = root / "crates" / "mathlib"
    (mathlib_dir / "src").mkdir(parents=True)
    (mathlib_dir / "specs").mkdir(parents=True)
    (mathlib_dir / "lemmas").mkdir(parents=True)
    (mathlib_dir / "proofs").mkdir(parents=True)
    (mathlib_dir / "src" / "lib.rt").write_text(
        "pub fn add(a: u64, b: u64) -> u64 { a + b }\n", encoding="utf-8"
    )
    (mathlib_dir / "specs" / "Lib.antt").write_text(
        "abbrev pub spec : ℕ\n", encoding="utf-8"
    )
    (mathlib_dir / "lemmas" / "Extra.antt").write_text(
        "pub lemma : ℕ\n", encoding="utf-8"
    )
    (mathlib_dir / "proofs" / "Lib.antt").write_text(
        "mod proofs where\n", encoding="utf-8"
    )
    (mathlib_dir / "proofs" / "Impls.antt").write_text(
        "mod Impls where\n", encoding="utf-8"
    )

    app_dir = root / "crates" / "app"
    (app_dir / "src").mkdir(parents=True)
    (app_dir / "proofs").mkdir(parents=True)
    (app_dir / "src" / "main.rt").write_text(
        'pub fn main() { std::println!("hi"); }\n', encoding="utf-8"
    )
    (app_dir / "proofs" / "Lib.antt").write_text("mod proofs where\n", encoding="utf-8")

    invocations_log = root / "stub-invocations.jsonl"
    return SyntheticProveFixture(
        root=root,
        rattle_home=rattle_home,
        checked_dir=checked_dir,
        rattle_src=rattle_src,
        cache_dir=root / "cache",
        mathlib_dir=mathlib_dir,
        app_dir=app_dir,
        invocations_log=invocations_log,
    )


def read_invocations(log_path: Path) -> list[dict[str, object]]:
    """Read recorded stub `rattle` invocations from JSONL."""
    if not log_path.is_file():
        return []
    return [
        json.loads(line)
        for line in log_path.read_text(encoding="utf-8").splitlines()
        if line
    ]


@pytest.fixture()
def synthetic_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> SyntheticProveFixture:
    """Provide a complete synthetic proving fixture with recorded `rattle` calls."""
    fixture = build_synthetic_fixture(tmp_path)
    monkeypatch.setenv("RATTLE_STUB_LOG", str(fixture.invocations_log))
    return fixture
