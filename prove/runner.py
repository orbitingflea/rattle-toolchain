"""Formal proof pipeline executor: `trial`, `check`, and verified `verdict` builds."""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import subprocess
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from toolchain.archive import sha256_file
from toolchain.common import file_lock

from .crate import transitive_deps_of, transitive_stdlib_for_graph
from .diagnostics import (
    ProveOptions,
    antt_args,
    crate_condition_args,
    invoke_rattle,
    limit_args,
    parse_open_goals,
    read_verdict_axioms,
    selection_args,
)
from .env import ProveEnv, ensure_stdlib_interfaces
from .logic import ResolvedLogic
from .models import (
    CrateSpec,
    OpenGoal,
    ProveError,
    ProveResult,
    StepTiming,
    expand_stdlib_deps,
)

_DEFAULT_OPTIONS = ProveOptions()


@dataclass(frozen=True)
class _BuiltDepArtifacts:
    rti: Path
    rtc: Path
    contracts: Path
    records: Path
    theorem: Path
    typing: Path

    def verdict_theorem(self, sliced: bool) -> Path:
        return self.theorem if sliced else self.typing


def _direct_interface_args(
    crate: CrateSpec,
    stdlib_ifaces: dict[str, tuple[Path, Path]],
    built_deps: dict[str, _BuiltDepArtifacts],
) -> list[str]:
    args: list[str] = []
    for std_crate in crate.stdlib_deps:
        rti, rtc = stdlib_ifaces[std_crate]
        args.extend(["--interface", str(rti), "--codegen-interface", str(rtc)])
    for dep_name in crate.deps:
        dep = built_deps[dep_name]
        args.extend(["--interface", str(dep.rti), "--codegen-interface", str(dep.rtc)])
    return args


def _crate_stdlib_closure(
    crate: CrateSpec, by_name: dict[str, CrateSpec]
) -> tuple[str, ...]:
    direct: list[str] = list(crate.stdlib_deps)
    for dep in transitive_deps_of(crate, by_name):
        direct.extend(dep.stdlib_deps)
    return expand_stdlib_deps(tuple(dict.fromkeys(direct)))


def _contracts_below_args(
    crate: CrateSpec,
    by_name: dict[str, CrateSpec],
    env: ProveEnv,
    built_deps: dict[str, _BuiltDepArtifacts],
    *,
    all_transitive: bool = False,
) -> list[str]:
    args: list[str] = []
    for std_crate in _crate_stdlib_closure(crate, by_name):
        args.extend(["--contracts", str(env.checked_store.stdlib_contracts(std_crate))])
    dep_list = (
        [dep.name for dep in transitive_deps_of(crate, by_name)]
        if all_transitive
        else list(crate.deps)
    )
    for dep_name in dep_list:
        args.extend(["--contracts", str(built_deps[dep_name].contracts)])
    return args


def _prove_library_crate(
    env: ProveEnv,
    crate: CrateSpec,
    by_name: dict[str, CrateSpec],
    logic: ResolvedLogic,
    stdlib_ifaces: dict[str, tuple[Path, Path]],
    built_deps: dict[str, _BuiltDepArtifacts],
    work_dir: Path,
    options: ProveOptions,
    steps: list[StepTiming],
) -> _BuiltDepArtifacts | None:
    crate_dir = work_dir / crate.name
    crate_dir.mkdir(parents=True, exist_ok=True)
    rti = crate_dir / f"{crate.name}.rti"
    rtc = crate_dir / f"{crate.name}.rtc"
    contracts_out = crate_dir / f"{crate.name}.contracts"
    theorem_out = crate_dir / f"{crate.name}.theorem"
    typing_out = crate_dir / f"{crate.name}.typing"

    direct_ifaces = _direct_interface_args(crate, stdlib_ifaces, built_deps)
    iface_args = [
        "interface",
        *crate_condition_args(crate),
        "--output",
        str(rti),
        "--codegen-output",
        str(rtc),
        *limit_args(options),
        *direct_ifaces,
        str(crate.root_file),
    ]
    step_iface = invoke_rattle(
        env.rattle_bin,
        crate.name,
        "interface",
        iface_args,
        output_path=rti,
        timeout_s=options.timeout_s,
    )
    steps.append(step_iface)
    if not step_iface.ok:
        return None

    direct_contracts = _contracts_below_args(
        crate, by_name, env, built_deps, all_transitive=False
    )
    contracts_args = [
        "contracts",
        *crate_condition_args(crate),
        "--output",
        str(contracts_out),
        "--threads",
        str(options.threads),
        *logic.cli_args(),
        *limit_args(options),
        *direct_ifaces,
        *direct_contracts,
        *antt_args("--antt", crate.specs),
        "--untracked",
        str(crate.root_file),
    ]
    step_contracts = invoke_rattle(
        env.rattle_bin,
        crate.name,
        "contracts",
        contracts_args,
        output_path=contracts_out,
        timeout_s=options.timeout_s,
    )
    steps.append(step_contracts)
    if not step_contracts.ok:
        return None

    theorem_args = [
        "theorem",
        *crate_condition_args(crate),
        "--output",
        str(theorem_out),
        "--threads",
        str(options.threads),
        *logic.cli_args(),
        *limit_args(options),
        *direct_ifaces,
        *direct_contracts,
        "--contracts",
        str(contracts_out),
        *selection_args(crate, options),
        *(["--sliced"] if crate.sliced else []),
        *antt_args("--antt", crate.proofs),
        "--untracked",
        str(crate.root_file),
    ]
    step_theorem = invoke_rattle(
        env.rattle_bin,
        crate.name,
        "theorem",
        theorem_args,
        output_path=theorem_out,
        timeout_s=options.timeout_s,
    )
    steps.append(step_theorem)
    if not step_theorem.ok:
        return None

    all_below_contracts = _contracts_below_args(
        crate, by_name, env, built_deps, all_transitive=True
    )
    typing_args = [
        "typing",
        *crate_condition_args(crate),
        "--output",
        str(typing_out),
        "--threads",
        str(options.threads),
        *logic.cli_args(),
        *limit_args(options),
        *all_below_contracts,
        *(["--sliced"] if crate.sliced else []),
        str(theorem_out),
    ]
    step_typing = invoke_rattle(
        env.rattle_bin,
        crate.name,
        "typing",
        typing_args,
        output_path=typing_out,
        timeout_s=options.timeout_s,
    )
    steps.append(step_typing)
    if not step_typing.ok:
        return None

    return _BuiltDepArtifacts(
        rti=rti,
        rtc=rtc,
        contracts=contracts_out,
        records=Path(f"{contracts_out}.records"),
        theorem=theorem_out,
        typing=typing_out,
    )


def _prove_binary_theorem(
    env: ProveEnv,
    crate: CrateSpec,
    by_name: dict[str, CrateSpec],
    logic: ResolvedLogic,
    stdlib_ifaces: dict[str, tuple[Path, Path]],
    built_deps: dict[str, _BuiltDepArtifacts],
    work_dir: Path,
    options: ProveOptions,
    steps: list[StepTiming],
) -> Path | None:
    crate_dir = work_dir / crate.name
    crate_dir.mkdir(parents=True, exist_ok=True)
    theorem_out = crate_dir / f"{crate.name}.theorem"

    cmd_args = [
        "theorem",
        *crate_condition_args(crate),
        "--output",
        str(theorem_out),
        "--threads",
        str(options.threads),
        *logic.cli_args(),
        *limit_args(options),
        *_direct_interface_args(crate, stdlib_ifaces, built_deps),
        *_contracts_below_args(crate, by_name, env, built_deps, all_transitive=False),
        *selection_args(crate, options),
        *antt_args("--spec", crate.specs),
        *antt_args("--antt", crate.proofs),
        "--untracked",
        str(crate.root_file),
    ]
    step = invoke_rattle(
        env.rattle_bin,
        crate.name,
        "theorem",
        cmd_args,
        output_path=theorem_out,
        timeout_s=options.timeout_s,
    )
    steps.append(step)
    return theorem_out if step.ok else None


def _run_graph_proofs(
    env: ProveEnv,
    graph: Sequence[CrateSpec],
    work_dir: Path,
    options: ProveOptions,
) -> tuple[bool, list[StepTiming], dict[str, _BuiltDepArtifacts], Path | None]:
    by_name = {c.name: c for c in graph}
    stdlib_closure = transitive_stdlib_for_graph(graph)
    stdlib_ifaces = ensure_stdlib_interfaces(env, stdlib_closure)
    logic = env.resolve_logic(linux=False)

    steps: list[StepTiming] = []
    built_deps: dict[str, _BuiltDepArtifacts] = {}
    target = graph[-1]
    target_theorem: Path | None = None

    for crate in graph:
        if crate.name != target.name or crate.kind == "lib":
            built = _prove_library_crate(
                env,
                crate,
                by_name,
                logic,
                stdlib_ifaces,
                built_deps,
                work_dir,
                options,
                steps,
            )
            if built is None:
                return False, steps, built_deps, None
            built_deps[crate.name] = built
            if crate.name == target.name:
                target_theorem = built.typing
        else:
            target_theorem = _prove_binary_theorem(
                env,
                crate,
                by_name,
                logic,
                stdlib_ifaces,
                built_deps,
                work_dir,
                options,
                steps,
            )
            if target_theorem is None:
                return False, steps, built_deps, None

    return True, steps, built_deps, target_theorem


def _extract_goals_from_steps(steps: Sequence[StepTiming]) -> tuple[OpenGoal, ...]:
    goals: list[OpenGoal] = []
    for step in steps:
        if not step.ok and step.stderr:
            goals.extend(parse_open_goals(step.stderr))
    return tuple(goals)


def run_check(
    env: ProveEnv,
    graph: Sequence[CrateSpec],
    *,
    options: ProveOptions = _DEFAULT_OPTIONS,
    work_dir: Path | None = None,
) -> ProveResult:
    """Formally prove a library or binary crate and all user dependencies."""
    target = graph[-1]
    if work_dir is not None:
        work_dir.mkdir(parents=True, exist_ok=True)
        ok, steps, _, _ = _run_graph_proofs(env, graph, work_dir, options)
    else:
        with tempfile.TemporaryDirectory(prefix="rattle-prove-check-") as tmp:
            ok, steps, _, _ = _run_graph_proofs(env, graph, Path(tmp), options)
    return ProveResult(
        ok=ok,
        command="check",
        target=target.name,
        steps=tuple(steps),
        open_goals=_extract_goals_from_steps(steps),
    )


def run_trial(
    env: ProveEnv,
    graph: Sequence[CrateSpec],
    *,
    options: ProveOptions = _DEFAULT_OPTIONS,
    only_prefix: str | None = None,
    no_callees: bool = False,
    fresh: bool = False,
) -> ProveResult:
    """Run incremental `rattle theorem --trial` with a persistent locked AnTT cache."""
    target = graph[-1]
    by_name = {c.name: c for c in graph}
    stdlib_closure = transitive_stdlib_for_graph(graph)
    stdlib_ifaces = ensure_stdlib_interfaces(env, stdlib_closure)
    logic = env.resolve_logic(linux=False)

    steps: list[StepTiming] = []
    built_deps: dict[str, _BuiltDepArtifacts] = {}

    crate_key = hashlib.sha256(
        f"{target.name}:{target.root_file}".encode()
    ).hexdigest()[:16]
    state_dir = env.cache_root / "trials" / f"{target.name}-{crate_key}"
    lock_path = env.cache_root / "locks" / f"trial-{target.name}-{crate_key}.lock"

    with (
        file_lock(lock_path, error_type=ProveError),
        tempfile.TemporaryDirectory(prefix="rattle-prove-deps-") as tmp,
    ):
        dep_work = Path(tmp)
        for dep_crate in graph[:-1]:
            built = _prove_library_crate(
                env,
                dep_crate,
                by_name,
                logic,
                stdlib_ifaces,
                built_deps,
                dep_work,
                options,
                steps,
            )
            if built is None:
                return ProveResult(
                    ok=False,
                    command="trial",
                    target=target.name,
                    steps=tuple(steps),
                    open_goals=_extract_goals_from_steps(steps),
                )
            built_deps[dep_crate.name] = built

        state_dir.mkdir(parents=True, exist_ok=True)
        cache_dir = state_dir / "theorem.cache"
        logic_stamp = state_dir / "logic.hashes"
        current_hashes = logic.hashes_file.read_bytes()
        if (
            fresh
            or not logic_stamp.is_file()
            or logic_stamp.read_bytes() != current_hashes
        ):
            shutil.rmtree(cache_dir, ignore_errors=True)
            logic_stamp.write_bytes(current_hashes)

        trial_out = state_dir / "theorem"
        trial_out.unlink(missing_ok=True)

        records_args: list[str] = []
        for std_crate in _crate_stdlib_closure(target, by_name):
            records_args.extend(
                ["--records", str(env.checked_store.stdlib_records(std_crate))]
            )
        for dep in transitive_deps_of(target, by_name):
            rec_path = built_deps[dep.name].records
            if rec_path.is_file():
                records_args.extend(["--records", str(rec_path)])

        cmd_args = [
            "theorem",
            "--trial",
            *crate_condition_args(target),
            "--output",
            str(trial_out),
            "--threads",
            str(options.threads),
            *logic.cli_args(),
            *limit_args(options),
            *_direct_interface_args(target, stdlib_ifaces, built_deps),
            *_contracts_below_args(
                target, by_name, env, built_deps, all_transitive=False
            ),
            *records_args,
            *selection_args(target, options),
            *(["--only", only_prefix] if only_prefix else []),
            *(["--no-callees"] if no_callees else []),
            *antt_args("--spec", target.specs),
            *antt_args("--antt", target.proofs),
            "--untracked",
            str(target.root_file),
        ]
        step = invoke_rattle(
            env.rattle_bin,
            target.name,
            "trial",
            cmd_args,
            output_path=None,
            timeout_s=options.timeout_s,
        )
        steps.append(step)

    return ProveResult(
        ok=step.ok,
        command="trial",
        target=target.name,
        steps=tuple(steps),
        open_goals=_extract_goals_from_steps(steps),
    )


def run_build(
    env: ProveEnv,
    graph: Sequence[CrateSpec],
    output_path: Path,
    *,
    options: ProveOptions = _DEFAULT_OPTIONS,
    work_dir: Path | None = None,
    run_after: bool = False,
    run_args: Sequence[str] = (),
) -> ProveResult:
    """Prove all crates and emit a formally verified x86-64 Linux executable (or MIR)."""
    target = graph[-1]
    if target.kind != "bin":
        raise ProveError(
            f"`build` requires a binary crate with src/main.rt, but {target.name!r} is a library"
        )
    if run_after and options.writes_mir:
        raise ProveError("Cannot combine --run with --mir")

    resolved_out = output_path.expanduser().resolve()
    resolved_out.parent.mkdir(parents=True, exist_ok=True)
    by_name = {c.name: c for c in graph}

    def _execute(active_work: Path) -> ProveResult:
        ok, steps, built_deps, target_theorem = _run_graph_proofs(
            env, graph, active_work, options
        )
        if not ok or target_theorem is None:
            return ProveResult(
                ok=False,
                command="build",
                target=target.name,
                steps=tuple(steps),
                open_goals=_extract_goals_from_steps(steps),
            )

        linux_logic = env.resolve_logic(linux=True)
        stdlib_closure = _crate_stdlib_closure(target, by_name)
        theorems: list[str] = [
            str(env.checked_store.stdlib_theorem(crate)) for crate in stdlib_closure
        ]
        for dep in transitive_deps_of(target, by_name):
            theorems.append(str(built_deps[dep.name].verdict_theorem(dep.sliced)))
        theorems.append(str(target_theorem))

        verdict_args = [
            "verdict",
            *crate_condition_args(target),
            "--output",
            str(resolved_out),
            "--threads",
            str(options.threads),
            *linux_logic.cli_args(),
            *limit_args(options),
            *(["--processor", options.processor] if options.processor else []),
            *(["-O3"] if options.o3 else []),
            *(["--baseline"] if options.baseline else []),
            *(["--no-fallback"] if options.no_fallback else []),
            *(["--mir"] if options.writes_mir else []),
            *(["--stack-size", str(options.stack_size)] if options.stack_size else []),
            *(
                ["--table-space", str(options.table_space)]
                if options.table_space
                else []
            ),
            *theorems,
        ]
        Path(f"{resolved_out}.axioms").unlink(missing_ok=True)
        step_verdict = invoke_rattle(
            env.rattle_bin,
            target.name,
            "verdict",
            verdict_args,
            output_path=resolved_out,
            timeout_s=options.timeout_s,
        )
        steps.append(step_verdict)
        if not step_verdict.ok:
            return ProveResult(
                ok=False,
                command="build",
                target=target.name,
                steps=tuple(steps),
                open_goals=_extract_goals_from_steps(steps),
            )

        if not options.writes_mir:
            mode = stat.S_IMODE(resolved_out.stat().st_mode)
            os.chmod(resolved_out, mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

        axioms_file, axioms = read_verdict_axioms(resolved_out)
        bin_sha = sha256_file(resolved_out)
        bin_size = resolved_out.stat().st_size

        run_rc: int | None = None
        run_out: str | None = None
        run_err: str | None = None
        if run_after:
            try:
                proc = subprocess.run(
                    [str(resolved_out), *run_args],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=options.timeout_s,
                    check=False,
                )
                run_rc = proc.returncode
                run_out = proc.stdout
                run_err = proc.stderr
            except subprocess.TimeoutExpired as exc:
                run_rc = 124
                if isinstance(exc.stdout, str):
                    run_out = exc.stdout
                elif isinstance(exc.stdout, bytes):
                    run_out = exc.stdout.decode("utf-8", errors="replace")
                else:
                    run_out = ""
                run_err = str(exc)
            except OSError as exc:
                run_rc = 1
                run_out = ""
                run_err = str(exc)

        return ProveResult(
            ok=run_rc is None or run_rc == 0,
            command="build",
            target=target.name,
            steps=tuple(steps),
            binary_path=resolved_out,
            binary_sha256=bin_sha,
            binary_size=bin_size,
            axioms=axioms,
            axioms_file=axioms_file,
            run_returncode=run_rc,
            run_stdout=run_out,
            run_stderr=run_err,
        )

    if work_dir is not None:
        work_dir.mkdir(parents=True, exist_ok=True)
        return _execute(work_dir)
    with tempfile.TemporaryDirectory(prefix="rattle-prove-build-") as tmp:
        return _execute(Path(tmp))
