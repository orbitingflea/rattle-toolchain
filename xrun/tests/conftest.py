"""Shared fixtures for xrun unit and integration tests."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from xrun.env import ToolchainPaths, resolve_toolchain
from xrun.graph import STDLIB_CRATES

FAKE_RATTLE_SCRIPT = r"""#!/usr/bin/env python3
import json
import os
import stat
import sys
from pathlib import Path


def parse_args(argv):
    step = argv[0]
    opts = {}
    positionals = []
    i = 1
    while i < len(argv):
        tok = argv[i]
        if tok in (
            "--output",
            "--codegen-output",
            "--export-output",
            "--crate-name",
            "--library-crates",
            "--seed",
            "--max-type-depth",
            "--threads",
        ):
            opts[tok] = argv[i + 1]
            i += 2
        elif tok in ("--interface", "--codegen-interface", "--feature", "--edition", "--env", "--no-debug-assertions"):
            opts.setdefault(tok, []).append(argv[i + 1])
            i += 2
        elif tok.startswith("-"):
            opts.setdefault("flags", []).append(tok)
            i += 1
        else:
            positionals.append(tok)
            i += 1
    return step, opts, positionals


def parse_directives(text):
    directives = {}
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("//@"):
            key, _, val = stripped[3:].partition("=")
            directives[key.strip()] = val.strip()
    return directives


def main():
    step, opts, positionals = parse_args(sys.argv[1:])
    out = Path(opts["--output"])
    out.parent.mkdir(parents=True, exist_ok=True)
    log_path = os.environ.get("FAKE_RATTLE_LOG")
    if log_path:
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(f"{step}:{opts.get('--crate-name', '')}\n")

    if step == "interface":
        src = Path(positionals[-1]).read_text(encoding="utf-8")
        if "//@compile-error" in src:
            sys.stderr.write("error: synthetic compile failure\n")
            return 1
        out.write_text(f"rti:{opts['--crate-name']}\n", encoding="utf-8")
        cg = Path(opts["--codegen-output"])
        if not str(cg).endswith(".rtc"):
            sys.stderr.write(f"error: {cg} doesn't end in `.rtc`\n")
            return 1
        cg.write_text(f"rtc:{opts['--crate-name']}\n", encoding="utf-8")
        return 0

    if step == "bodies":
        src = Path(positionals[-1]).read_text(encoding="utf-8")
        if "//@compile-error" in src:
            sys.stderr.write("error: synthetic compile failure\n")
            return 1
        meta = {
            "crate": opts["--crate-name"],
            "directives": parse_directives(src),
            "ifaces": opts.get("--interface", []),
            "max_type_depth": opts.get("--max-type-depth", "128"),
        }
        out.write_text(json.dumps(meta), encoding="utf-8")
        exp = Path(opts["--export-output"])
        if not str(exp).endswith(".rtg"):
            sys.stderr.write(f"error: {exp} doesn't end in `.rtg`\n")
            return 1
        exp.write_text(f"rtg:{opts['--crate-name']}\n", encoding="utf-8")
        return 0

    if step == "object":
        body = json.loads(Path(positionals[0]).read_text(encoding="utf-8"))
        depth = opts.get("--max-type-depth", "128")
        if body.get("max_type_depth", "128") != depth:
            sys.stderr.write(
                f"error: {positionals[0]} was built with `--max-type-depth {body.get('max_type_depth', '128')}`, "
                f"and this step was given `--max-type-depth {depth}`\n"
            )
            return 1
        body["o3"] = "-O3" in opts.get("flags", [])
        body["exports_count"] = len(positionals) - 1
        out.write_text(json.dumps(body), encoding="utf-8")
        return 0

    if step == "link":
        depth = opts.get("--max-type-depth", "128")
        for obj_path in positionals:
            obj_data = json.loads(Path(obj_path).read_text(encoding="utf-8"))
            if obj_data.get("max_type_depth", "128") != depth:
                sys.stderr.write(
                    f"error: {obj_path} was built with `--max-type-depth {obj_data.get('max_type_depth', '128')}`, "
                    f"and this step was given `--max-type-depth {depth}`\n"
                )
                return 1
        entry_obj = json.loads(Path(positionals[-1]).read_text(encoding="utf-8"))
        directives = entry_obj.get("directives", {})
        is_o3 = entry_obj.get("o3", False)
        stdout_val = directives.get("native-o3-stdout" if is_o3 else "native-stdout", directives.get("stdout", ""))
        stderr_val = directives.get("native-stderr", directives.get("stderr", ""))
        stdout_hex = directives.get("stdout-hex", "")
        stderr_hex = directives.get("stderr-hex", "")
        rc_val = int(directives.get("native-exit", directives.get("exit", "0")))
        echo_args = directives.get("echo-args") == "1"
        script = (
            "#!/usr/bin/env python3\n"
            "import os, sys\n"
            f"if {echo_args!r}:\n"
            "    sys.stdout.write('|'.join([os.path.basename(sys.argv[0]), *sys.argv[1:]]) + '\\n')\n"
            f"if {stdout_hex!r}:\n"
            f"    sys.stdout.buffer.write(bytes.fromhex({stdout_hex!r}))\n"
            f"if {stdout_val!r}:\n"
            f"    sys.stdout.write({stdout_val!r} + '\\n')\n"
            f"if {stderr_hex!r}:\n"
            f"    sys.stderr.buffer.write(bytes.fromhex({stderr_hex!r}))\n"
            f"if {stderr_val!r}:\n"
            f"    sys.stderr.write({stderr_val!r} + '\\n')\n"
            f"sys.exit({rc_val})\n"
        )
        out.write_text(script, encoding="utf-8")
        out.chmod(out.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        return 0

    if step == "mir":
        src = Path(positionals[-1]).read_text(encoding="utf-8")
        if "//@compile-error" in src:
            sys.stderr.write("error: synthetic compile failure\n")
            return 1
        out.write_text(json.dumps({"crate": opts["--crate-name"], "directives": parse_directives(src)}), encoding="utf-8")
        return 0

    if step == "interpret":
        entry = json.loads(Path(positionals[-1]).read_text(encoding="utf-8"))
        directives = entry.get("directives", {})
        seed = opts.get("--seed", "0")
        stdout_val = directives.get(f"interp-seed-{seed}-stdout", directives.get("interp-stdout", directives.get("stdout", "")))
        stderr_val = directives.get("interp-stderr", directives.get("stderr", ""))
        if stdout_val:
            sys.stdout.write(stdout_val + "\n")
        if stderr_val:
            sys.stderr.write(stderr_val + "\n")
        outcome = directives.get(f"interp-seed-{seed}-outcome", directives.get("interp-outcome", "returned 0"))
        out.write_text(outcome.replace("\\n", "\n") + "\n", encoding="utf-8")
        return 0

    if step == "test-list":
        src = Path(positionals[-1]).read_text(encoding="utf-8")
        directives = parse_directives(src)
        raw = directives.get("tests", "")
        out.write_text(raw.replace("\\n", "\n") + ("\n" if raw else ""), encoding="utf-8")
        return 0

    sys.stderr.write(f"error: unsupported fake step {step}\n")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
"""

FAKE_WASM_CLI_TS = r"""
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

const args = process.argv.slice(2);
const cmd = args[0];
if (cmd !== "build") {
  console.error(`unsupported fake wasm command: ${cmd}`);
  process.exit(2);
}

const rest = [];
for (let i = 1; i < args.length; i++) {
  if (args[i] === "--with") {
    i++;
  } else if (args[i].startsWith("--")) {
    continue;
  } else {
    rest.push(args[i]);
  }
}

const [source, output] = rest;
const text = readFileSync(source, "utf8");
const directives = {};
for (const line of text.split(/\r?\n/)) {
  const trimmed = line.trim();
  if (trimmed.startsWith("//@")) {
    const idx = trimmed.indexOf("=");
    if (idx !== -1) {
      directives[trimmed.slice(3, idx).trim()] = trimmed.slice(idx + 1).trim();
    }
  }
}

if (directives["wasm-compile-error"] || text.includes("//@compile-error")) {
  console.error("synthetic wasm compile error");
  process.exit(1);
}

if (directives["wasm-missing"]) {
  console.error(`${directives["wasm-missing"]}, which isn't supported yet, so calling it stops the program`);
}

mkdirSync(dirname(output), { recursive: true });
writeFileSync(output, JSON.stringify(directives), "utf8");
console.log(`${output} (42 bytes, 1 functions)`);
"""

FAKE_WASM_HOST_JS = r"""
export async function run(bytes, { args = ["program"] } = {}) {
  const directives = JSON.parse(Buffer.from(bytes).toString("utf8"));
  if (directives["echo-args"] === "1") {
    process.stdout.write(args.join("|") + "\n");
  }
  const stdoutVal = directives["wasm-stdout"] ?? directives["stdout"] ?? "";
  const stderrVal = directives["wasm-stderr"] ?? directives["stderr"] ?? "";
  if (stdoutVal) process.stdout.write(stdoutVal + "\n");
  if (stderrVal) process.stderr.write(stderrVal + "\n");
  return Number(directives["wasm-exit"] ?? directives["exit"] ?? "0");
}
"""


@pytest.fixture()
def fake_toolchain(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ToolchainPaths:
    for var in (
        "RATTLE_HOME",
        "RATTLE_COMPILER",
        "YGG_RATTLE_WASM_DIR",
        "YGG_RATTLE_WASM_CLI",
        "RATTLE_XRUN_CACHE",
    ):
        monkeypatch.delenv(var, raising=False)
    rattle_home = tmp_path / "rattle"
    rattle_bin = rattle_home / "build" / "rattle"
    rattle_bin.parent.mkdir(parents=True, exist_ok=True)
    rattle_bin.write_text(FAKE_RATTLE_SCRIPT, encoding="utf-8")
    rattle_bin.chmod(
        rattle_bin.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH
    )

    for crate in STDLIB_CRATES:
        lib_file = rattle_home / "library" / crate / "src" / "lib.rt"
        lib_file.parent.mkdir(parents=True, exist_ok=True)
        lib_file.write_text(f"// stdlib {crate}\n", encoding="utf-8")

    wasm_dir = tmp_path / "ygg-rattle-wasm"
    (wasm_dir / "src").mkdir(parents=True, exist_ok=True)
    (wasm_dir / "host").mkdir(parents=True, exist_ok=True)
    (wasm_dir / "src" / "cli.ts").write_text(FAKE_WASM_CLI_TS, encoding="utf-8")
    (wasm_dir / "host" / "node.js").write_text(FAKE_WASM_HOST_JS, encoding="utf-8")

    cache_dir = tmp_path / "cache"
    return resolve_toolchain(
        rattle_home=rattle_home,
        wasm_dir=wasm_dir,
        cache_dir=cache_dir,
        env={},
    )


def real_toolchain_paths(tmp_path: Path) -> ToolchainPaths | None:
    rattle_home = os.environ.get("RATTLE_HOME")
    wasm_dir = os.environ.get("YGG_RATTLE_WASM_DIR")
    if not rattle_home or not wasm_dir:
        return None
    if not (Path(rattle_home) / "build" / "rattle").is_file():
        return None
    if not (Path(wasm_dir) / "src" / "cli.ts").is_file():
        return None
    return resolve_toolchain(
        rattle_home=Path(rattle_home),
        wasm_dir=Path(wasm_dir),
        cache_dir=tmp_path / "real-cache",
        env={},
    )
