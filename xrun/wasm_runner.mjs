import fs, { existsSync, readFileSync, writeFileSync } from "node:fs";
import { availableParallelism } from "node:os";
import { dirname, join } from "node:path";
import { isatty } from "node:tty";
import { pathToFileURL } from "node:url";
import { isNativeError } from "node:util/types";
import { Worker } from "node:worker_threads";

const [hostNodePath, wasmPath, argvJson, outcomePath] = process.argv.slice(2);
const bytes = readFileSync(wasmPath);
const args = JSON.parse(argvJson);
const hostDir = dirname(hostNodePath);
const hostNodeUrl = pathToFileURL(hostNodePath);

const STRUCTURED_HOST_FILES = [
  "host.js",
  "kernel.js",
  "node-network.js",
  "threads.js",
  "node-thread.js",
];

const sleeper = new Int32Array(new SharedArrayBuffer(4));
const sleep = (ms) => void Atomics.wait(sleeper, 0, 0, ms);
const patiently = (act) => {
  for (;;) {
    try {
      return act();
    } catch (error) {
      if (error.code !== "EAGAIN") throw error;
      sleep(1);
    }
  }
};

function formatErrorDetail(error) {
  if (typeof error === "string") return error;
  if (error instanceof Error || isNativeError(error)) {
    return error.stack || String(error);
  }
  return String(error);
}

function flushStream(stream) {
  return new Promise((resolve) => {
    if (
      !stream ||
      stream.destroyed ||
      stream.writableEnded ||
      stream.writableErrored
    ) {
      resolve();
      return;
    }
    const done = () => {
      stream.off("error", done);
      stream.off("close", done);
      resolve();
    };
    stream.once("error", done);
    stream.once("close", done);
    stream.write("", done);
  });
}

function formatOutcome(end) {
  if (!end || typeof end !== "object") {
    return {
      kind: "error",
      exit_code: 1,
      detail: "wasm execution failed",
    };
  }
  if ("status" in end) {
    if (typeof end.status !== "number" || !Number.isInteger(end.status)) {
      return {
        kind: "error",
        exit_code: 1,
        detail: `invalid wasm exit status: ${String(end.status)}`,
      };
    }
    const code = end.status & 0xff;
    return {
      kind: code === 0 ? "ok" : "exit",
      exit_code: code,
      detail: `exit ${code}`,
    };
  }
  if ("kind" in end) {
    const suffix = end.text ? `: ${end.text}` : "";
    if (end.kind === 0) {
      return {
        kind: "abort",
        exit_code: 132,
        detail: `aborted (132)${suffix}`,
      };
    }
    return {
      kind: "trap",
      exit_code: 133,
      detail: `overflowed/trapped (133)${suffix}`,
    };
  }
  const detail =
    end.error === undefined || end.error === null
      ? ""
      : formatErrorDetail(end.error);
  if (detail) {
    const firstLine = detail.split(/\r?\n/, 1)[0];
    if (/^RuntimeError(?::|$)/.test(firstLine)) {
      const text = firstLine.replace(/^RuntimeError(?::\s*)?/, "");
      return {
        kind: "trap",
        exit_code: 133,
        detail: text
          ? `overflowed/trapped (133): ${text}`
          : "overflowed/trapped (133)",
      };
    }
    if (/^RangeError:\s*Maximum call stack size exceeded\b/.test(firstLine)) {
      const text = firstLine.replace(/^RangeError:\s*/, "");
      return {
        kind: "trap",
        exit_code: 133,
        detail: `overflowed/trapped (133): ${text}`,
      };
    }
  }
  return {
    kind: "error",
    exit_code: 1,
    detail: detail || "wasm execution failed",
  };
}

async function loadStructuredHost(nodeMod) {
  if (
    typeof nodeMod.writeAll !== "function" ||
    !STRUCTURED_HOST_FILES.every((name) => existsSync(join(hostDir, name)))
  ) {
    return null;
  }
  let hostMod, kernelMod, netMod, threadsMod;
  try {
    [hostMod, kernelMod, netMod, threadsMod] = await Promise.all([
      import(pathToFileURL(join(hostDir, "host.js")).href),
      import(pathToFileURL(join(hostDir, "kernel.js")).href),
      import(pathToFileURL(join(hostDir, "node-network.js")).href),
      import(pathToFileURL(join(hostDir, "threads.js")).href),
    ]);
  } catch (error) {
    if (typeof nodeMod.run === "function") return null;
    throw error;
  }
  const requiredFns = [
    hostMod.Abort,
    hostMod.createHost,
    hostMod.Exit,
    hostMod.giveInputs,
    hostMod.notesOf,
    kernelMod.createKernel,
    netMod.nodeNetwork,
    threadsMod.createPool,
    threadsMod.endOf,
  ];
  if (
    requiredFns.some((fn) => typeof fn !== "function") ||
    kernelMod.WAITS === undefined
  ) {
    return null;
  }
  return {
    writeAll: nodeMod.writeAll,
    hostMod,
    kernelMod,
    netMod,
    threadsMod,
  };
}

async function runStructured({
  writeAll,
  hostMod,
  kernelMod,
  netMod,
  threadsMod,
}) {
  const { Abort, createHost, Exit, giveInputs, notesOf } = hostMod;
  const { createKernel, WAITS } = kernelMod;
  const { nodeNetwork } = netMod;
  const { createPool, endOf } = threadsMod;

  const module = new WebAssembly.Module(bytes);
  const isThreaded = !!notesOf(module).threads;
  const realFiles = Object.assign(Object.create(fs), {
    userId: () => process.getuid?.() ?? 0,
    folderPath:
      process.platform === "linux" ? (fd) => `/proc/self/fd/${fd}` : undefined,
  });
  const outside = {
    write: (fd, chunk) => writeAll(fs.writeSync, fd, chunk),
    isTerminal: (fd) => isatty(fd),
    stat: (fd) => fs.fstatSync(fd, { bigint: true }),
    input(push, end) {
      process.stdin.on("data", push).on("end", end).on("error", end);
    },
    readNow: isThreaded ? null : (to) => patiently(() => fs.readSync(0, to)),
  };
  const own = nodeNetwork();
  const kernel = createKernel({
    files: realFiles,
    network: own,
    outside,
    cwd: process.cwd(),
  });

  try {
    if (!isThreaded) {
      const ask = (name, given) => {
        if (!kernel.has(name)) return -38n;
        let answer;
        const value = kernel.call(name, given, (it) => (answer = it));
        if (value !== WAITS) return value;
        while (answer === undefined) {
          if (kernel.next === Infinity) {
            throw new Error(
              `the program waits in ${name} for something that only it could do`,
            );
          }
          sleep(Math.max(0, kernel.next - performance.now()));
          kernel.tick();
        }
        return answer;
      };
      const host = createHost({ ask, sleep, onMissing: () => {} });
      const { exports } = new WebAssembly.Instance(module, {
        rattle: host.rattle,
      });
      host.attach(exports.memory);
      kernel.attach(exports.memory);
      giveInputs(exports.memory, notesOf(module), args, process.env);
      try {
        return { status: exports.main() ?? 0 };
      } catch (error) {
        if (error instanceof Exit || error instanceof Abort) {
          return endOf(error);
        }
        if (error instanceof WebAssembly.RuntimeError) {
          return { kind: 1, text: error.message };
        }
        if (error instanceof RangeError && /call stack/i.test(error.message)) {
          return endOf(new Abort(1));
        }
        throw error;
      }
    }

    return await new Promise((done, failed) => {
      const workerUrl = new URL("./node-thread.js", hostNodeUrl);
      const pool = createPool(module, {
        kernel,
        args,
        env: process.env,
        onMissing: () => {},
        hasOwnOutput: true,
        onEnd: done,
        processors: availableParallelism(),
        makeWorker(first, hear) {
          const worker = new Worker(workerUrl, {
            workerData: first,
            execArgv: [],
            resourceLimits: {
              stackSizeMb: Math.min(
                1024,
                Math.max(4, Math.ceil(first.stackSize / 2 ** 20)),
              ),
            },
          });
          worker
            .on("message", hear)
            .on("error", (error) => hear(endOf(error)));
          return { stop: () => void worker.terminate() };
        },
      });
      pool.runMain().catch(failed);
    });
  } finally {
    kernel.close();
    process.stdin.pause().unref?.();
    await own?.settle?.();
  }
}

let outcome;
try {
  const nodeMod = await import(hostNodeUrl.href);
  const structured = await loadStructuredHost(nodeMod);
  let end;
  if (structured !== null) {
    end = await runStructured(structured);
  } else if (typeof nodeMod.run === "function") {
    end = { status: await nodeMod.run(bytes, { args }) };
  } else {
    throw new Error(
      `wasm host ${hostNodePath} exports neither structured host hooks nor run()`,
    );
  }
  outcome = formatOutcome(end);
} catch (error) {
  outcome = {
    kind: "error",
    exit_code: 1,
    detail: formatErrorDetail(error) || "wasm execution failed",
  };
}
writeFileSync(outcomePath, JSON.stringify(outcome), "utf8");
await Promise.all([flushStream(process.stdout), flushStream(process.stderr)]);
process.exit(0);
