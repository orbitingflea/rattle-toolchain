from __future__ import annotations

import os
import stat
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from xrun.cli import main
from xrun.env import ToolchainError, resolve_toolchain
from xrun.graph import CrateOptions, resolve_crate_graph
from xrun.locks import file_lock
from xrun.native import build_native, run_interpret, run_native
from xrun.stdlib import CACHE_MARKER_NAME, clean_cache, ensure_stdlib
from xrun.wasm import build_wasm, run_wasm, validate_wasm_request


def _make_overlap_detecting_wasm_cli(
    wasm_cli: Path, *, active_file: Path, log_file: Path, hold_seconds: float
) -> None:
    wasm_cli.write_text(
        f"""
import {{ mkdirSync, openSync, closeSync, unlinkSync, appendFileSync, writeFileSync }} from "node:fs";
import {{ dirname }} from "node:path";

const args = process.argv.slice(2);
const rest = [];
for (let i = 1; i < args.length; i++) {{
  if (args[i] === "--with") i++;
  else if (!args[i].startsWith("--")) rest.push(args[i]);
}}
const [_source, output] = rest;
const active = {str(active_file)!r};
const logPath = {str(log_file)!r};
const id = `${{process.pid}}-${{Math.random().toString(16).slice(2, 8)}}`;

let fd;
try {{
  fd = openSync(active, "wx");
}} catch (err) {{
  appendFileSync(logPath, `overlap:${{id}}\\n`);
  console.error(`concurrent wasm build detected: ${{err.message}}`);
  process.exit(9);
}}
appendFileSync(logPath, `enter:${{id}}\\n`);
const end = Date.now() + {int(hold_seconds * 1000)};
while (Date.now() < end) {{}}
appendFileSync(logPath, `exit:${{id}}\\n`);
closeSync(fd);
unlinkSync(active);

mkdirSync(dirname(output), {{ recursive: true }});
writeFileSync(output, JSON.stringify({{ stdout: "ok" }}), "utf8");
""",
        encoding="utf-8",
    )


def test_wasm_lock_serializes_across_distinct_cache_dirs(
    fake_toolchain, tmp_path: Path
) -> None:
    active_file = tmp_path / "wasm.active"
    log_file = tmp_path / "wasm.log"
    _make_overlap_detecting_wasm_cli(
        fake_toolchain.wasm_cli,
        active_file=active_file,
        log_file=log_file,
        hold_seconds=0.35,
    )

    prog = tmp_path / "app.rt"
    prog.write_text("fn main() {}\n", encoding="utf-8")

    wasm_symlink = tmp_path / "wasm-link"
    wasm_symlink.symlink_to(fake_toolchain.wasm_dir)

    cache_a = tmp_path / "cache-a"
    cache_b = tmp_path / "cache-b"
    tmp_a = tmp_path / "tmp-a"
    tmp_b = tmp_path / "tmp-b"
    tmp_a.mkdir()
    tmp_b.mkdir()

    out_a = tmp_path / "a.wasm"
    out_b = tmp_path / "b.wasm"
    repo_root = Path(__file__).resolve().parents[2]
    cli_bin = repo_root / "bin" / "rattle-xrun"

    env_a = dict(os.environ, TMPDIR=str(tmp_a))
    env_b = dict(os.environ, TMPDIR=str(tmp_b))

    proc_a = subprocess.Popen(
        [
            sys.executable,
            str(cli_bin),
            "--rattle-home",
            str(fake_toolchain.rattle_home),
            "--wasm-dir",
            str(fake_toolchain.wasm_dir),
            "--cache-dir",
            str(cache_a),
            "build",
            "--wasm",
            str(prog),
            "-o",
            str(out_a),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env_a,
    )
    proc_b = subprocess.Popen(
        [
            sys.executable,
            str(cli_bin),
            "--rattle-home",
            str(fake_toolchain.rattle_home),
            "--wasm-dir",
            str(wasm_symlink),
            "--cache-dir",
            str(cache_b),
            "build",
            "--wasm",
            str(prog),
            "-o",
            str(out_b),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env_b,
    )
    out_a_text, err_a_text = proc_a.communicate(timeout=20)
    out_b_text, err_b_text = proc_b.communicate(timeout=20)

    assert proc_a.returncode == 0, f"proc_a failed: {out_a_text}\n{err_a_text}"
    assert proc_b.returncode == 0, f"proc_b failed: {out_b_text}\n{err_b_text}"
    events = log_file.read_text(encoding="utf-8").splitlines()
    assert not any(line.startswith("overlap:") for line in events), events
    assert len(events) == 4
    assert events[0].startswith("enter:")
    assert events[1] == "exit:" + events[0].split(":", 1)[1]
    assert events[2].startswith("enter:")
    assert events[3] == "exit:" + events[2].split(":", 1)[1]


def test_wasm_lock_respects_compile_timeout(fake_toolchain, tmp_path: Path) -> None:
    ready_file = tmp_path / "wasm.ready"
    release_file = tmp_path / "wasm.release"
    fake_toolchain.wasm_cli.write_text(
        f"""
import {{ existsSync, mkdirSync, writeFileSync }} from "node:fs";
import {{ dirname }} from "node:path";

const args = process.argv.slice(2);
const rest = [];
for (let i = 1; i < args.length; i++) {{
  if (args[i] === "--with") i++;
  else if (!args[i].startsWith("--")) rest.push(args[i]);
}}
const [_source, output] = rest;
const ready = {str(ready_file)!r};
const release = {str(release_file)!r};
if (!existsSync(ready)) {{
  writeFileSync(ready, "1", "utf8");
  const deadline = Date.now() + 5000;
  while (!existsSync(release) && Date.now() < deadline) {{}}
}}
mkdirSync(dirname(output), {{ recursive: true }});
writeFileSync(output, JSON.stringify({{ stdout: "ok" }}), "utf8");
""",
        encoding="utf-8",
    )

    prog = tmp_path / "slow.rt"
    prog.write_text("fn main() {}\n", encoding="utf-8")
    graph = resolve_crate_graph(prog)
    repo_root = Path(__file__).resolve().parents[2]
    cli_bin = repo_root / "bin" / "rattle-xrun"

    holder = subprocess.Popen(
        [
            sys.executable,
            str(cli_bin),
            "--rattle-home",
            str(fake_toolchain.rattle_home),
            "--wasm-dir",
            str(fake_toolchain.wasm_dir),
            "--cache-dir",
            str(tmp_path / "other-cache"),
            "build",
            "--wasm",
            str(prog),
            "-o",
            str(tmp_path / "held.wasm"),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        wait_deadline = time.monotonic() + 10.0
        while not ready_file.is_file() and time.monotonic() < wait_deadline:
            time.sleep(0.02)
        assert ready_file.is_file(), "holder build did not start"

        t0 = time.monotonic()
        res = run_wasm(fake_toolchain, graph, compile_timeout=0.25)
        elapsed = time.monotonic() - t0
        assert res.kind == "timeout"
        assert elapsed < 2.0

        t1 = time.monotonic()
        with pytest.raises(subprocess.TimeoutExpired):
            build_wasm(fake_toolchain, graph, tmp_path / "out.wasm", timeout=0.25)
        assert (time.monotonic() - t1) < 2.0
    finally:
        release_file.write_text("go\n", encoding="utf-8")
        holder.communicate(timeout=15)


def test_stdlib_lock_respects_compile_timeout(fake_toolchain, tmp_path: Path) -> None:
    ready_file = tmp_path / "stdlib.ready"
    release_file = tmp_path / "stdlib.release"
    original_rattle = fake_toolchain.rattle_bin.read_text(encoding="utf-8")
    hook = (
        f"import time as _t\n"
        f"if sys.argv[1] == 'interface' and not Path({str(ready_file)!r}).exists():\n"
        f"    Path({str(ready_file)!r}).write_text('1', encoding='utf-8')\n"
        f"    _dl = _t.monotonic() + 5.0\n"
        f"    while not Path({str(release_file)!r}).exists() and _t.monotonic() < _dl:\n"
        f"        _t.sleep(0.02)\n"
    )
    patched = original_rattle.replace(
        "def main():\n",
        "def main():\n" + "\n".join(f"    {line}" for line in hook.splitlines()) + "\n",
        1,
    )
    fake_toolchain.rattle_bin.write_text(patched, encoding="utf-8")
    fake_toolchain.rattle_bin.chmod(
        fake_toolchain.rattle_bin.stat().st_mode | stat.S_IXUSR
    )

    prog = tmp_path / "hello.rt"
    prog.write_text("//@stdout=hi\n", encoding="utf-8")
    graph = resolve_crate_graph(prog)
    repo_root = Path(__file__).resolve().parents[2]
    cli_bin = repo_root / "bin" / "rattle-xrun"

    holder = subprocess.Popen(
        [
            sys.executable,
            str(cli_bin),
            "--rattle-home",
            str(fake_toolchain.rattle_home),
            "--cache-dir",
            str(fake_toolchain.cache_dir),
            "cache",
            "warm",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        wait_deadline = time.monotonic() + 10.0
        while not ready_file.is_file() and time.monotonic() < wait_deadline:
            time.sleep(0.02)
        assert ready_file.is_file(), "holder stdlib warm did not start"

        t0 = time.monotonic()
        res_native = run_native(fake_toolchain, graph, compile_timeout=0.25)
        assert res_native.kind == "timeout"
        assert (time.monotonic() - t0) < 2.0

        t1 = time.monotonic()
        res_interp = run_interpret(fake_toolchain, graph, compile_timeout=0.25)
        assert res_interp.kind == "timeout"
        assert (time.monotonic() - t1) < 2.0

        t2 = time.monotonic()
        with pytest.raises(subprocess.TimeoutExpired):
            ensure_stdlib(fake_toolchain, timeout=0.25)
        assert (time.monotonic() - t2) < 2.0
    finally:
        release_file.write_text("go\n", encoding="utf-8")
        holder.communicate(timeout=15)


def test_clean_cache_waits_for_active_native_link_and_interpret(
    fake_toolchain, tmp_path: Path
) -> None:
    ensure_stdlib(fake_toolchain, need_objects=True, need_mir=True, profile="dev")

    link_ready = tmp_path / "link.ready"
    link_release = tmp_path / "link.release"
    interp_ready = tmp_path / "interp.ready"
    interp_release = tmp_path / "interp.release"

    original_rattle = fake_toolchain.rattle_bin.read_text(encoding="utf-8")
    link_hook = (
        f"if step == 'link':\n"
        f"    Path({str(link_ready)!r}).write_text('1', encoding='utf-8')\n"
        f"    import time as _t\n"
        f"    _dl = _t.monotonic() + 5.0\n"
        f"    while not Path({str(link_release)!r}).exists() and _t.monotonic() < _dl:\n"
        f"        _t.sleep(0.02)\n"
    )
    interp_hook = (
        f"if step == 'interpret':\n"
        f"    Path({str(interp_ready)!r}).write_text('1', encoding='utf-8')\n"
        f"    import time as _t\n"
        f"    _dl = _t.monotonic() + 5.0\n"
        f"    while not Path({str(interp_release)!r}).exists() and _t.monotonic() < _dl:\n"
        f"        _t.sleep(0.02)\n"
        f"    for _p in positionals:\n"
        f"        if not Path(_p).is_file():\n"
        f"            sys.stderr.write(f'missing mir input: {{_p}}\\n')\n"
        f"            return 1\n"
    )
    patched = original_rattle.replace(
        '    if step == "link":\n',
        '    if step == "link":\n'
        + "\n".join(f"        {line}" for line in link_hook.splitlines())
        + "\n",
        1,
    ).replace(
        '    if step == "interpret":\n',
        '    if step == "interpret":\n'
        + "\n".join(f"        {line}" for line in interp_hook.splitlines())
        + "\n",
        1,
    )
    fake_toolchain.rattle_bin.write_text(patched, encoding="utf-8")
    fake_toolchain.rattle_bin.chmod(
        fake_toolchain.rattle_bin.stat().st_mode | stat.S_IXUSR
    )

    prog = tmp_path / "prog.rt"
    prog.write_text("//@stdout=ok\n", encoding="utf-8")
    graph = resolve_crate_graph(prog)

    with ThreadPoolExecutor(max_workers=2) as pool:
        build_fut = pool.submit(
            build_native, fake_toolchain, graph, tmp_path / "prog_bin"
        )

        wait_deadline = time.monotonic() + 10.0
        while not link_ready.is_file() and time.monotonic() < wait_deadline:
            time.sleep(0.02)
        assert link_ready.is_file()

        clean_fut = pool.submit(clean_cache, fake_toolchain)
        time.sleep(0.25)
        assert not clean_fut.done(), "clean_cache deleted cache during active link"
        assert (fake_toolchain.cache_dir / "stdlib").is_dir()

        link_release.write_text("go\n", encoding="utf-8")
        build_fut.result(timeout=10)
        clean_fut.result(timeout=10)
    assert not (fake_toolchain.cache_dir / "stdlib").exists()

    ensure_stdlib(fake_toolchain, need_mir=True)

    with ThreadPoolExecutor(max_workers=2) as pool:
        interp_fut = pool.submit(run_interpret, fake_toolchain, graph)

        wait_deadline = time.monotonic() + 10.0
        while not interp_ready.is_file() and time.monotonic() < wait_deadline:
            time.sleep(0.02)
        assert interp_ready.is_file()

        clean_fut2 = pool.submit(clean_cache, fake_toolchain)
        time.sleep(0.25)
        assert not clean_fut2.done(), (
            "clean_cache deleted cache during active interpret"
        )
        assert (fake_toolchain.cache_dir / "stdlib").is_dir()

        interp_release.write_text("go\n", encoding="utf-8")
        interp_res = interp_fut.result(timeout=10)
        clean_fut2.result(timeout=10)
    assert interp_res.kind == "ok"
    assert not (fake_toolchain.cache_dir / "stdlib").exists()


def test_clean_cache_does_not_pollute_foreign_or_missing_dir(tmp_path: Path) -> None:
    missing = tmp_path / "missing-cache"
    clean_cache(missing)
    assert not missing.exists()

    foreign = tmp_path / "foreign-cache"
    (foreign / "stdlib").mkdir(parents=True)
    (foreign / "stdlib" / "precious.txt").write_text("keep\n", encoding="utf-8")
    with pytest.raises(ToolchainError, match="missing .rattle-xrun-cache marker"):
        clean_cache(foreign)
    assert not (foreign / "locks").exists()
    assert (foreign / "stdlib" / "precious.txt").is_file()


def test_wasm_rejects_compiler_threads_option(
    fake_toolchain, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    prog = tmp_path / "threaded.rt"
    prog.write_text("//@stdout=ok\n", encoding="utf-8")
    graph = resolve_crate_graph(prog)

    with pytest.raises(ToolchainError, match="--threads"):
        validate_wasm_request(fake_toolchain, graph, CrateOptions(threads=4))

    res = run_wasm(fake_toolchain, graph, options=CrateOptions(threads=4))
    assert res.kind == "compile_error"
    assert "--threads" in res.detail

    rc = main(
        [
            "--rattle-home",
            str(fake_toolchain.rattle_home),
            "--wasm-dir",
            str(fake_toolchain.wasm_dir),
            "--cache-dir",
            str(fake_toolchain.cache_dir),
            "diff",
            "--threads",
            "4",
            str(prog),
        ]
    )
    assert rc == 2
    assert "--threads" in capsys.readouterr().err


def test_wasm_queries_node_version_once_per_diff_and_run(
    fake_toolchain, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    prog = tmp_path / "once.rt"
    prog.write_text("//@stdout=hello\n", encoding="utf-8")
    graph = resolve_crate_graph(prog)

    real_run = subprocess.run
    version_calls = 0

    def counting_run(cmd, *args, **kwargs):
        nonlocal version_calls
        if isinstance(cmd, (list, tuple)) and len(cmd) == 2 and cmd[1] == "--version":
            version_calls += 1
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr(subprocess, "run", counting_run)

    rc = main(
        [
            "--rattle-home",
            str(fake_toolchain.rattle_home),
            "--wasm-dir",
            str(fake_toolchain.wasm_dir),
            "--cache-dir",
            str(fake_toolchain.cache_dir),
            "diff",
            str(prog),
        ]
    )
    assert rc == 0
    assert version_calls == 1

    version_calls = 0
    res = run_wasm(fake_toolchain, graph)
    assert res.kind == "ok"
    assert version_calls == 1

    version_calls = 0
    build_wasm(fake_toolchain, graph, tmp_path / "once.wasm")
    assert version_calls == 1


def test_resolve_toolchain_cache_dir_independent_wasm_lock_with_overridden_cli(
    fake_toolchain, tmp_path: Path
) -> None:
    alt_wasm_root = tmp_path / "alt-wasm"
    alt_cli = alt_wasm_root / "src" / "cli.ts"
    alt_cli.parent.mkdir(parents=True)
    alt_cli.write_text(
        fake_toolchain.wasm_cli.read_text(encoding="utf-8"), encoding="utf-8"
    )

    alt_paths = resolve_toolchain(
        rattle_home=fake_toolchain.rattle_home,
        wasm_dir=fake_toolchain.wasm_dir,
        wasm_cli=alt_cli,
        cache_dir=tmp_path / "alt-cache",
        env={},
    )
    prog = tmp_path / "single.rt"
    prog.write_text("//@stdout=ok\n", encoding="utf-8")
    graph = resolve_crate_graph(prog)
    res = run_wasm(alt_paths, graph)
    assert res.kind == "ok"
    assert not (alt_paths.cache_dir / "locks").exists()
    assert (alt_wasm_root / "build" / ".rattle-xrun.lock").is_file()
    assert not (fake_toolchain.wasm_dir / "build" / ".rattle-xrun.lock").exists()


def test_file_lock_works_on_readonly_lock_file_and_corrupt_marker(
    fake_toolchain, tmp_path: Path
) -> None:
    lock_path = tmp_path / "shared" / ".rattle-xrun.lock"
    lock_path.parent.mkdir(parents=True)
    lock_path.write_bytes(b"")
    lock_path.chmod(0o444)

    with (
        file_lock(lock_path, shared=False, timeout=1.0),
        pytest.raises(subprocess.TimeoutExpired),
        file_lock(lock_path, shared=False, timeout=0.05),
    ):
        pass

    corrupt_dir = fake_toolchain.cache_dir / "stdlib"
    corrupt_dir.mkdir(parents=True)
    (corrupt_dir / CACHE_MARKER_NAME).write_bytes(b"\xff\xfeinvalid")
    prog = tmp_path / "corrupt.rt"
    prog.write_text("//@stdout=ok\n", encoding="utf-8")
    graph = resolve_crate_graph(prog)

    res_native = run_native(fake_toolchain, graph)
    assert res_native.kind == "compile_error"
    assert CACHE_MARKER_NAME in res_native.detail

    with pytest.raises(ToolchainError, match=CACHE_MARKER_NAME):
        clean_cache(fake_toolchain)

    fifo_path = tmp_path / "pipe.lock"
    os.mkfifo(fifo_path)
    with (
        pytest.raises(ToolchainError, match="not a regular file"),
        file_lock(fifo_path, timeout=0.1),
    ):
        pass


def test_readonly_wasm_dir_and_marker_permissions_and_symlink_cache(
    fake_toolchain, tmp_path: Path
) -> None:
    ensure_stdlib(fake_toolchain)
    marker = fake_toolchain.cache_dir / "stdlib" / CACHE_MARKER_NAME
    probe = tmp_path / "umask-probe"
    probe.write_bytes(b"")
    assert stat.S_IMODE(marker.stat().st_mode) == stat.S_IMODE(probe.stat().st_mode)

    target_dir = tmp_path / "real-stdlib"
    target_dir.mkdir()
    (target_dir / CACHE_MARKER_NAME).write_bytes(marker.read_bytes())
    symlink_cache = tmp_path / "sym-cache"
    (symlink_cache / "locks").mkdir(parents=True)
    (symlink_cache / "locks" / "stdlib.lock").write_bytes(b"")
    (symlink_cache / "stdlib").symlink_to(target_dir)
    sym_paths = resolve_toolchain(
        rattle_home=fake_toolchain.rattle_home,
        cache_dir=symlink_cache,
        env={},
    )
    with pytest.raises(ToolchainError, match="symbolic link"):
        ensure_stdlib(sym_paths)

    if os.geteuid() != 0:
        ro_wasm = tmp_path / "ro-wasm"
        (ro_wasm / "src").mkdir(parents=True)
        (ro_wasm / "host").mkdir(parents=True)
        (ro_wasm / "src" / "cli.ts").write_text(
            fake_toolchain.wasm_cli.read_text(encoding="utf-8"), encoding="utf-8"
        )
        (ro_wasm / "host" / "node.js").write_text(
            (fake_toolchain.wasm_dir / "host" / "node.js").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        ro_wasm.chmod(0o555)
        try:
            ro_paths = resolve_toolchain(
                rattle_home=fake_toolchain.rattle_home,
                wasm_dir=ro_wasm,
                cache_dir=tmp_path / "ro-cache",
                env={},
            )
            prog = tmp_path / "ro.rt"
            prog.write_text("//@stdout=ok\n", encoding="utf-8")
            graph = resolve_crate_graph(prog)
            res = run_wasm(ro_paths, graph)
            assert res.kind == "compile_error"
            assert "Cannot open lock file" in res.detail
        finally:
            ro_wasm.chmod(0o755)


def test_wasm_compile_timeout_deducts_lock_wait_time(
    fake_toolchain, tmp_path: Path
) -> None:
    ready_file = tmp_path / "budget.ready"
    second_started = tmp_path / "budget.second"
    fake_toolchain.wasm_cli.write_text(
        f"""
import {{ existsSync, mkdirSync, writeFileSync }} from "node:fs";
import {{ dirname }} from "node:path";

const args = process.argv.slice(2);
const rest = [];
for (let i = 1; i < args.length; i++) {{
  if (args[i] === "--with") i++;
  else if (!args[i].startsWith("--")) rest.push(args[i]);
}}
const [_source, output] = rest;
const ready = {str(ready_file)!r};
const second = {str(second_started)!r};
if (!existsSync(ready)) {{
  writeFileSync(ready, "1", "utf8");
  const end = Date.now() + 600;
  while (Date.now() < end) {{}}
}} else {{
  writeFileSync(second, "1", "utf8");
  const end = Date.now() + 2000;
  while (Date.now() < end) {{}}
}}
mkdirSync(dirname(output), {{ recursive: true }});
writeFileSync(output, JSON.stringify({{ stdout: "ok" }}), "utf8");
""",
        encoding="utf-8",
    )

    prog = tmp_path / "budget.rt"
    prog.write_text("fn main() {}\n", encoding="utf-8")
    graph = resolve_crate_graph(prog)
    repo_root = Path(__file__).resolve().parents[2]
    cli_bin = repo_root / "bin" / "rattle-xrun"

    holder = subprocess.Popen(
        [
            sys.executable,
            str(cli_bin),
            "--rattle-home",
            str(fake_toolchain.rattle_home),
            "--wasm-dir",
            str(fake_toolchain.wasm_dir),
            "--cache-dir",
            str(tmp_path / "holder-cache"),
            "build",
            "--wasm",
            str(prog),
            "-o",
            str(tmp_path / "first.wasm"),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        wait_deadline = time.monotonic() + 10.0
        while not ready_file.is_file() and time.monotonic() < wait_deadline:
            time.sleep(0.01)
        assert ready_file.is_file()

        t0 = time.monotonic()
        with pytest.raises(subprocess.TimeoutExpired):
            build_wasm(fake_toolchain, graph, tmp_path / "second.wasm", timeout=0.9)
        elapsed = time.monotonic() - t0
        assert second_started.is_file(), "second build did not start after lock release"
        assert elapsed < 1.25
    finally:
        holder.communicate(timeout=15)


def test_clean_cache_waits_for_cold_build_and_readers_run_concurrently(
    fake_toolchain, tmp_path: Path
) -> None:
    iface_ready = tmp_path / "cold.ready"
    iface_release = tmp_path / "cold.release"
    link_ready = tmp_path / "reader.ready"
    link_release = tmp_path / "reader.release"
    original_rattle = fake_toolchain.rattle_bin.read_text(encoding="utf-8")
    iface_hook = (
        f"if step == 'interface' and opts.get('--crate-name') == 'std' and not Path({str(iface_ready)!r}).exists():\n"
        f"    Path({str(iface_ready)!r}).write_text('1', encoding='utf-8')\n"
        f"    import time as _t\n"
        f"    _dl = _t.monotonic() + 5.0\n"
        f"    while not Path({str(iface_release)!r}).exists() and _t.monotonic() < _dl:\n"
        f"        _t.sleep(0.02)\n"
    )
    link_hook = (
        f"if step == 'link' and not Path({str(link_ready)!r}).exists():\n"
        f"    Path({str(link_ready)!r}).write_text('1', encoding='utf-8')\n"
        f"    import time as _t\n"
        f"    _dl = _t.monotonic() + 5.0\n"
        f"    while not Path({str(link_release)!r}).exists() and _t.monotonic() < _dl:\n"
        f"        _t.sleep(0.02)\n"
    )
    patched = original_rattle.replace(
        '    if step == "interface":\n',
        '    if step == "interface":\n'
        + "\n".join(f"        {line}" for line in iface_hook.splitlines())
        + "\n",
        1,
    ).replace(
        '    if step == "link":\n',
        '    if step == "link":\n'
        + "\n".join(f"        {line}" for line in link_hook.splitlines())
        + "\n",
        1,
    )
    fake_toolchain.rattle_bin.write_text(patched, encoding="utf-8")
    fake_toolchain.rattle_bin.chmod(
        fake_toolchain.rattle_bin.stat().st_mode | stat.S_IXUSR
    )

    with ThreadPoolExecutor(max_workers=2) as pool:
        warm_fut = pool.submit(
            ensure_stdlib, fake_toolchain, need_objects=True, profile="dev"
        )

        wait_deadline = time.monotonic() + 10.0
        while not iface_ready.is_file() and time.monotonic() < wait_deadline:
            time.sleep(0.02)
        assert iface_ready.is_file()

        clean_fut = pool.submit(clean_cache, fake_toolchain)
        time.sleep(0.25)
        assert not clean_fut.done(), "clean_cache ran during active cold stdlib build"

        iface_release.write_text("go\n", encoding="utf-8")
        warm_fut.result(timeout=10)
        clean_fut.result(timeout=10)
    assert not (fake_toolchain.cache_dir / "stdlib").exists()

    ensure_stdlib(fake_toolchain, need_objects=True, profile="dev")
    prog = tmp_path / "conc.rt"
    prog.write_text("//@stdout=ok\n", encoding="utf-8")
    graph = resolve_crate_graph(prog)

    with ThreadPoolExecutor(max_workers=1) as pool:
        first_fut = pool.submit(build_native, fake_toolchain, graph, tmp_path / "bin1")

        wait_deadline = time.monotonic() + 10.0
        while not link_ready.is_file() and time.monotonic() < wait_deadline:
            time.sleep(0.02)
        assert link_ready.is_file()

        t0 = time.monotonic()
        build_native(fake_toolchain, graph, tmp_path / "bin2")
        assert (time.monotonic() - t0) < 3.0

        link_release.write_text("go\n", encoding="utf-8")
        first_fut.result(timeout=10)
