"""Parallel isolated test execution across native, interpreter, and WebAssembly backends."""

from __future__ import annotations

import subprocess
import threading
import time
from collections.abc import Sequence
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from pathlib import Path

from .builder import BuiltTestSuite
from .models import BackendName, RTestError, SuiteReport, TestCase, TestResult
from .protocol import (
    NO_SUCH_TEST_EXIT_CODE,
    evaluate_interpret_outcome,
    evaluate_process_outcome,
    normalize_exit_code,
    render_interpret_harness,
)
from .toolchain_env import ALL_LIBRARY_CRATES, ToolchainEnv


def filter_test_cases(
    cases: Sequence[TestCase],
    *,
    filters: Sequence[str] = (),
    exact: bool = False,
    ignored_only: bool = False,
    include_ignored: bool = False,
) -> tuple[tuple[TestCase, ...], tuple[TestCase, ...], int]:
    """Partition cases into `(to_run, skipped_ignored, filtered_out_count)`."""
    to_run: list[TestCase] = []
    skipped_ignored: list[TestCase] = []
    filtered_out = 0

    for case in cases:
        if filters:
            matched = (
                case.name in filters
                if exact
                else any(pattern in case.name for pattern in filters)
            )
            if not matched:
                filtered_out += 1
                continue

        if ignored_only:
            if case.expected == "ignored":
                to_run.append(case)
            else:
                filtered_out += 1
        elif case.expected == "ignored" and not include_ignored:
            skipped_ignored.append(case)
        else:
            to_run.append(case)

    return tuple(to_run), tuple(skipped_ignored), filtered_out


def _decode_bytes(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def _run_subprocess(
    cmd: Sequence[str], *, timeout_s: float
) -> tuple[int, bytes, bytes, bool]:
    try:
        proc = subprocess.run(
            list(cmd),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout_s,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr, False
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout if isinstance(exc.stdout, bytes) else b""
        stderr = exc.stderr if isinstance(exc.stderr, bytes) else b""
        return 124, stdout, stderr, True


def _run_process_case(
    suite: BuiltTestSuite,
    env: ToolchainEnv,
    case: TestCase,
    *,
    timeout_s: float,
) -> TestResult:
    assert suite.backend in ("native", "native-o3", "wasm")
    backend: BackendName = suite.backend
    started = time.monotonic()
    deadline = started + timeout_s

    if backend in ("native", "native-o3"):
        assert suite.plain_binary is not None
        candidates: list[tuple[str, list[str]]] = [
            ("plain", [str(suite.plain_binary), case.test_id])
        ]
        if suite.io_binary is not None:
            candidates.append(("with_io", [str(suite.io_binary), case.test_id]))
    else:
        assert env.node_bin is not None
        assert suite.wasm_runner_js is not None
        assert suite.plain_wasm is not None
        candidates = [
            (
                "plain",
                [
                    env.node_bin,
                    "--no-warnings",
                    str(suite.wasm_runner_js),
                    str(suite.plain_wasm),
                    case.test_id,
                ],
            )
        ]
        if suite.io_wasm is not None:
            candidates.append(
                (
                    "with_io",
                    [
                        env.node_bin,
                        "--no-warnings",
                        str(suite.wasm_runner_js),
                        str(suite.io_wasm),
                        case.test_id,
                    ],
                )
            )

    chosen_harness = "plain"
    rc = NO_SUCH_TEST_EXIT_CODE
    stdout_bytes = b""
    stderr_bytes = b""
    timed_out = False

    for harness_name, cmd in candidates:
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            timed_out = True
            rc = 124
            break
        chosen_harness = harness_name
        rc, stdout_bytes, stderr_bytes, timed_out = _run_subprocess(
            cmd, timeout_s=remaining
        )
        if timed_out or normalize_exit_code(rc) != NO_SUCH_TEST_EXIT_CODE:
            break

    status, reason = evaluate_process_outcome(
        case, rc, stderr_bytes, timed_out=timed_out
    )
    return TestResult(
        case=case,
        backend=backend,
        status=status,
        reason=reason,
        duration_s=time.monotonic() - started,
        harness=chosen_harness,
        stdout=_decode_bytes(stdout_bytes),
        stderr=_decode_bytes(stderr_bytes),
    )


def _compile_interpret_harness_mir(
    suite: BuiltTestSuite,
    env: ToolchainEnv,
    test_id: str,
    *,
    with_io: bool,
    timeout_s: float | None = None,
) -> Path:
    kind = "io" if with_io else "plain"
    crate_name = f"rtest_interp_{kind}"
    case_dir = suite.work_dir / "interp" / test_id
    case_dir.mkdir(parents=True, exist_ok=True)
    src_path = case_dir / f"{crate_name}.rt"
    mir_path = case_dir / f"{crate_name}.mir"
    mir_path.unlink(missing_ok=True)
    src_path.write_text(
        render_interpret_harness(test_id, with_io=with_io), encoding="utf-8"
    )
    proc = subprocess.run(
        [
            str(env.rattle_bin),
            "mir",
            "--crate-name",
            crate_name,
            "--output",
            str(mir_path),
            "--library-crates",
            ALL_LIBRARY_CRATES,
            *suite.interpret_iface_args,
            str(src_path),
        ],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
    )
    if proc.returncode != 0:
        detail = (
            proc.stderr or proc.stdout
        ).strip() or f"exit status {proc.returncode}"
        raise RTestError(
            f"Failed to compile interpreter harness for test {test_id} ({kind}):\n{detail}"
        )
    return mir_path


def _run_interpret_case_seeds(
    suite: BuiltTestSuite,
    env: ToolchainEnv,
    case: TestCase,
    seeds: Sequence[int],
    *,
    timeout_s: float,
    stop_event: threading.Event,
    fail_fast: bool,
) -> list[TestResult]:
    if not seeds or (fail_fast and stop_event.is_set()):
        return []
    active_harness = "plain"
    active_crate = "rtest_interp_plain"
    active_mir: Path | None = None

    def _run_interpret_once(
        harness: str,
        crate: str,
        mir_path: Path,
        *,
        run_idx: int,
        seed: int,
        run_timeout_s: float,
    ) -> tuple[int, bytes, bytes, bool, str]:
        outcome_path = (
            suite.work_dir
            / "interp"
            / case.test_id
            / f"{harness}-run-{run_idx}-seed-{seed}.outcome"
        )
        outcome_path.unlink(missing_ok=True)
        proc_rc, out_bytes, err_bytes, proc_timed_out = _run_subprocess(
            [
                str(env.rattle_bin),
                "interpret",
                "--crate-name",
                crate,
                "--seed",
                str(seed),
                "--output",
                str(outcome_path),
                *(str(p) for p in suite.interpret_mirs),
                str(mir_path),
            ],
            timeout_s=run_timeout_s,
        )
        text = (
            outcome_path.read_text(encoding="utf-8", errors="replace").strip()
            if outcome_path.is_file()
            else ""
        )
        return proc_rc, out_bytes, err_bytes, proc_timed_out, text

    results: list[TestResult] = []
    for idx, seed in enumerate(seeds):
        if fail_fast and stop_event.is_set():
            break
        started = time.monotonic()
        deadline = started + timeout_s
        executed_harness = active_harness
        rc = 0
        stdout_bytes = b""
        stderr_bytes = b""
        timed_out = False
        outcome_text = ""

        if active_mir is None:
            try:
                active_mir = _compile_interpret_harness_mir(
                    suite,
                    env,
                    case.test_id,
                    with_io=False,
                    timeout_s=timeout_s,
                )
            except subprocess.TimeoutExpired:
                timed_out = True
                rc = 124
            else:
                if fail_fast and stop_event.is_set():
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    timed_out = True
                    rc = 124
                else:
                    rc, stdout_bytes, stderr_bytes, timed_out, outcome_text = (
                        _run_interpret_once(
                            active_harness,
                            active_crate,
                            active_mir,
                            run_idx=idx,
                            seed=seed,
                            run_timeout_s=remaining,
                        )
                    )
        else:
            rc, stdout_bytes, stderr_bytes, timed_out, outcome_text = (
                _run_interpret_once(
                    active_harness,
                    active_crate,
                    active_mir,
                    run_idx=idx,
                    seed=seed,
                    run_timeout_s=timeout_s,
                )
            )

        if (
            not timed_out
            and rc == 0
            and active_harness == "plain"
            and suite.has_io_tests
            and outcome_text.splitlines()[:1] == [f"returned {NO_SUCH_TEST_EXIT_CODE}"]
        ):
            if fail_fast and stop_event.is_set():
                break
            remaining = deadline - time.monotonic()
            io_mir: Path | None = None
            if remaining > 0.0:
                try:
                    io_mir = _compile_interpret_harness_mir(
                        suite,
                        env,
                        case.test_id,
                        with_io=True,
                        timeout_s=remaining,
                    )
                except subprocess.TimeoutExpired:
                    io_mir = None
            if io_mir is None:
                timed_out = True
                rc = 124
                outcome_text = ""
            else:
                active_mir = io_mir
                active_harness = "with_io"
                active_crate = "rtest_interp_io"
                if fail_fast and stop_event.is_set():
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    timed_out = True
                    rc = 124
                    outcome_text = ""
                else:
                    executed_harness = active_harness
                    rc, stdout_bytes, stderr_bytes, timed_out, outcome_text = (
                        _run_interpret_once(
                            active_harness,
                            active_crate,
                            active_mir,
                            run_idx=idx,
                            seed=seed,
                            run_timeout_s=remaining,
                        )
                    )

        if not timed_out and rc != 0:
            status: str = "failed"
            reason = f"rattle interpret exited {rc}"
        else:
            status, reason = evaluate_interpret_outcome(
                case, outcome_text, stderr_bytes, timed_out=timed_out
            )
        result = TestResult(
            case=case,
            backend="interpret",
            status="passed" if status == "passed" else "failed",
            reason=reason,
            duration_s=time.monotonic() - started,
            harness=executed_harness,
            seed=seed,
            stdout=_decode_bytes(stdout_bytes),
            stderr=_decode_bytes(stderr_bytes),
            outcome=outcome_text,
        )
        results.append(result)
        if result.status == "failed" and fail_fast:
            stop_event.set()
            break
    return results


def execute_test_suite(
    suite: BuiltTestSuite,
    env: ToolchainEnv,
    *,
    filters: Sequence[str] = (),
    exact: bool = False,
    ignored_only: bool = False,
    include_ignored: bool = False,
    jobs: int = 1,
    timeout_s: float = 60.0,
    seeds: Sequence[int] = (0,),
    fail_fast: bool = False,
    build_duration_s: float = 0.0,
) -> SuiteReport:
    """Filter and execute compiled test cases, preserving deterministic test order."""
    if suite.backend == "list":
        raise RTestError("Cannot execute a test suite built for `list` mode")
    backend: BackendName = suite.backend
    run_started = time.monotonic()

    to_run, skipped_ignored, filtered_out = filter_test_cases(
        suite.cases,
        filters=filters,
        exact=exact,
        ignored_only=ignored_only,
        include_ignored=include_ignored,
    )

    ignored_by_id: dict[str, TestResult] = {
        case.test_id: TestResult(
            case=case,
            backend=backend,
            status="ignored",
            reason="ignored",
            duration_s=0.0,
            harness="none",
        )
        for case in skipped_ignored
    }

    executed_by_id: dict[str, list[TestResult]] = {}
    stop_event = threading.Event()
    max_workers = max(1, jobs)

    if to_run:
        if backend == "interpret":
            with ThreadPoolExecutor(max_workers=max_workers) as pool:
                futures: dict[Future[list[TestResult]], TestCase] = {}
                for case in to_run:
                    fut = pool.submit(
                        _run_interpret_case_seeds,
                        suite,
                        env,
                        case,
                        seeds,
                        timeout_s=timeout_s,
                        stop_event=stop_event,
                        fail_fast=fail_fast,
                    )
                    futures[fut] = case
                for fut in as_completed(futures):
                    if fut.cancelled():
                        continue
                    case = futures[fut]
                    case_results = fut.result()
                    executed_by_id[case.test_id] = case_results
                    if fail_fast and any(r.status == "failed" for r in case_results):
                        stop_event.set()
                        for pending in futures:
                            pending.cancel()
        else:

            def _worker(case: TestCase) -> TestResult | None:
                if fail_fast and stop_event.is_set():
                    return None
                res = _run_process_case(suite, env, case, timeout_s=timeout_s)
                if fail_fast and res.status == "failed":
                    stop_event.set()
                return res

            with ThreadPoolExecutor(max_workers=max_workers) as pool:
                proc_futures: dict[Future[TestResult | None], TestCase] = {
                    pool.submit(_worker, case): case for case in to_run
                }
                for fut in as_completed(proc_futures):
                    if fut.cancelled():
                        continue
                    case = proc_futures[fut]
                    res = fut.result()
                    if res is not None:
                        executed_by_id[case.test_id] = [res]
                        if fail_fast and res.status == "failed":
                            stop_event.set()
                            for pending in proc_futures:
                                pending.cancel()

    ordered_results: list[TestResult] = []
    for case in suite.cases:
        if case.test_id in ignored_by_id:
            ordered_results.append(ignored_by_id[case.test_id])
        elif case.test_id in executed_by_id:
            ordered_results.extend(executed_by_id[case.test_id])

    total_duration_s = build_duration_s + (time.monotonic() - run_started)
    return SuiteReport(
        crate_name=suite.target.name,
        backend=backend,
        results=tuple(ordered_results),
        filtered_out=filtered_out,
        build_duration_s=build_duration_s,
        total_duration_s=total_duration_s,
    )
