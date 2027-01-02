import fs, { existsSync, readFileSync, writeFileSync } from "node:fs";
import { availableParallelism } from "node:os";
import { dirname, join } from "node:path";
import { isatty } from "node:tty";
import { pathToFileURL } from "node:url";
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

function formatOutcome(end) {
  if ("status" in end) {
    if (typeof end.status !== "number" || !Number.isInteger(end.status)) {
      throw new Error(`invalid wasm exit status: ${String(end.status)}`);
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
  if (typeof end.error === "string") {
    const firstLine = end.error.split("\n", 1)[0];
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
  }
  throw new Error(end.error ?? "wasm execution failed");
}

async function runStructured() {
  const [{ writeAll }, hostMod, kernelMod, netMod, threadsMod] =
    await Promise.all([
      import(hostNodeUrl.href),
      import(pathToFileURL(join(hostDir, "host.js")).href),
      import(pathToFileURL(join(hostDir, "kernel.js")).href),
      import(pathToFileURL(join(hostDir, "node-network.js")).href),
      import(pathToFileURL(join(hostDir, "threads.js")).href),
    ]);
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

const hasStructuredHost = STRUCTURED_HOST_FILES.every((name) =>
  existsSync(join(hostDir, name)),
);

let end;
if (hasStructuredHost) {
  end = await runStructured();
} else {
  const { run } = await import(hostNodeUrl.href);
  end = { status: await run(bytes, { args }) };
}

writeFileSync(outcomePath, JSON.stringify(formatOutcome(end)), "utf8");
