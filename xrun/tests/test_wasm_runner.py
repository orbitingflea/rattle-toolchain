from __future__ import annotations

from pathlib import Path

from xrun.graph import resolve_crate_graph
from xrun.wasm import run_wasm


def _install_structured_host(host_dir: Path, threads_js: str) -> None:
    (host_dir / "host.js").write_text(
        r"""
export class Exit extends Error {
  constructor(status) {
    super(`exited ${status}`);
    this.status = status;
  }
}
export class Abort extends Error {
  constructor(kind, text = "") {
    super(text || `abort ${kind}`);
    this.kind = kind;
  }
}
export function notesOf(module) {
  return module.notes;
}
export function giveInputs() {}
export function createHost() {
  return { rattle: {}, attach() {} };
}
""",
        encoding="utf-8",
    )
    (host_dir / "kernel.js").write_text(
        r"""
export const WAITS = Symbol("waits");
export function createKernel() {
  return {
    has: () => false,
    call: () => 0n,
    next: Infinity,
    tick() {},
    attach() {},
    close() {},
  };
}
""",
        encoding="utf-8",
    )
    (host_dir / "node-network.js").write_text(
        "export function nodeNetwork() { return { settle() {} }; }\n",
        encoding="utf-8",
    )
    (host_dir / "threads.js").write_text(threads_js, encoding="utf-8")
    (host_dir / "node-thread.js").write_text("// stub\n", encoding="utf-8")
    (host_dir / "node.js").write_text(
        r"""
export function writeAll() {}
globalThis.WebAssembly = {
  RuntimeError: globalThis.WebAssembly.RuntimeError,
  Module: class {
    constructor(bytes) {
      this.directives = JSON.parse(Buffer.from(bytes).toString("utf8"));
      const mode = this.directives["wasm-mode"] || "";
      this.notes = mode.startsWith("threaded-") ? { threads: {} } : {};
    }
  },
  Instance: class {
    constructor() {
      this.exports = { memory: {}, main: () => 0 };
    }
  },
};
""",
        encoding="utf-8",
    )


def test_wasm_runner_flushes_large_streams_before_host_error_exit(
    fake_toolchain, tmp_path: Path
) -> None:
    size = 2 * 1024 * 1024
    host_dir = fake_toolchain.wasm_dir / "host"
    (host_dir / "node.js").write_text(
        f"""
export async function run() {{
  process.stdout.write("O".repeat({size}));
  process.stderr.write("E".repeat({size}));
  setInterval(() => {{}}, 10000);
  throw new Error("boom after large output");
}}
""",
        encoding="utf-8",
    )
    prog = tmp_path / "big_out.rt"
    prog.write_text("//@stdout=ignored\n", encoding="utf-8")

    res = run_wasm(fake_toolchain, resolve_crate_graph(prog), run_timeout=3.0)
    assert res.kind == "error"
    assert res.exit_code == 1
    assert "boom after large output" in res.detail
    assert len(res.stdout) == size
    assert len(res.stderr) == size


def test_wasm_runner_exits_on_invalid_status_with_lingering_timer(
    fake_toolchain, tmp_path: Path
) -> None:
    host_dir = fake_toolchain.wasm_dir / "host"
    (host_dir / "node.js").write_text(
        r"""
export async function run() {
  setInterval(() => {}, 10000);
  return Number.NaN;
}
""",
        encoding="utf-8",
    )
    prog = tmp_path / "nan_timer.rt"
    prog.write_text("//@stdout=ignored\n", encoding="utf-8")

    res = run_wasm(fake_toolchain, resolve_crate_graph(prog), run_timeout=1.5)
    assert res.kind == "error"
    assert res.exit_code == 1
    assert "invalid wasm exit status" in res.detail


def test_wasm_runner_exits_on_worker_failure_with_lingering_worker(
    fake_toolchain, tmp_path: Path
) -> None:
    host_dir = fake_toolchain.wasm_dir / "host"
    _install_structured_host(
        host_dir,
        r"""
import { Worker } from "node:worker_threads";

export const endOf = (error) => ({ error });

export function createPool(module, { onEnd }) {
  return {
    async runMain() {
      new Worker("setInterval(() => {}, 10000);", { eval: true });
      onEnd({ error: "worker failed with lingering thread" });
    },
  };
}
""",
    )

    lingering_prog = tmp_path / "lingering_worker.rt"
    lingering_prog.write_text(
        "//@wasm-mode=threaded-lingering-worker-fail\n", encoding="utf-8"
    )
    lingering_res = run_wasm(
        fake_toolchain, resolve_crate_graph(lingering_prog), run_timeout=1.5
    )
    assert lingering_res.kind == "error"
    assert lingering_res.exit_code == 1
    assert "worker failed with lingering thread" in lingering_res.detail


def test_wasm_runner_serializes_worker_error_objects(
    fake_toolchain, tmp_path: Path
) -> None:
    host_dir = fake_toolchain.wasm_dir / "host"
    _install_structured_host(
        host_dir,
        r"""
export const endOf = (error) => ({ error });

export function createPool(module, { onEnd }) {
  return {
    async runMain() {
      const mode = module.directives["wasm-mode"];
      if (mode === "threaded-error-object") {
        onEnd({ error: new Error("worker boom object") });
      } else if (mode === "threaded-runtime-error-object") {
        onEnd({ error: new WebAssembly.RuntimeError("divide by zero") });
      } else if (mode === "threaded-stack-error-object") {
        onEnd({ error: new RangeError("Maximum call stack size exceeded") });
      } else {
        onEnd({ status: 0 });
      }
    },
  };
}
""",
    )

    err_obj_prog = tmp_path / "error_object.rt"
    err_obj_prog.write_text("//@wasm-mode=threaded-error-object\n", encoding="utf-8")
    err_obj_res = run_wasm(fake_toolchain, resolve_crate_graph(err_obj_prog))
    assert err_obj_res.kind == "error"
    assert err_obj_res.exit_code == 1
    assert "worker boom object" in err_obj_res.detail
    assert "malformed wasm outcome payload" not in err_obj_res.detail

    rt_obj_prog = tmp_path / "runtime_error_object.rt"
    rt_obj_prog.write_text(
        "//@wasm-mode=threaded-runtime-error-object\n", encoding="utf-8"
    )
    rt_obj_res = run_wasm(fake_toolchain, resolve_crate_graph(rt_obj_prog))
    assert rt_obj_res.kind == "trap"
    assert rt_obj_res.exit_code == 133
    assert "divide by zero" in rt_obj_res.detail

    stack_obj_prog = tmp_path / "stack_error_object.rt"
    stack_obj_prog.write_text(
        "//@wasm-mode=threaded-stack-error-object\n", encoding="utf-8"
    )
    stack_obj_res = run_wasm(fake_toolchain, resolve_crate_graph(stack_obj_prog))
    assert stack_obj_res.kind == "trap"
    assert stack_obj_res.exit_code == 133
    assert "Maximum call stack size exceeded" in stack_obj_res.detail
