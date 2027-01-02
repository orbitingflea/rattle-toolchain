"""Prover subprocess invocation, CLI flag assembly, open-goal parsing, and axiom reading."""

from __future__ import annotations

import os
import re
import subprocess
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from .models import CrateSpec, OpenGoal, StepTiming

_MALLOC_TUNING = "glibc.malloc.top_pad=67108864:glibc.malloc.hugetlb=1:glibc.malloc.tcache_count=1000"
_FN_ERROR_RE = re.compile(r"^error:\s+`([^`]+)`\s+has goals that\b")
_LOC_RE = re.compile(r"^\s*-->\s+(.+):(\d+):(\d+)\s*$")
_GOAL_RE = re.compile(r"^\s*goal\s+([^,\s]+)(?:,\s*line\s+(\d+))?\s*:\s*(.+)$")


@dataclass(frozen=True)
class ProveOptions:
    """Shared execution options for prover and verdict steps."""

    threads: int = 4
    processor: str | None = None
    max_type_depth: int | None = None
    o3: bool = False
    baseline: bool = False
    no_fallback: bool = False
    writes_mir: bool = False
    stack_size: int | None = None
    table_space: int | None = None
    timeout_s: float = 600.0


def prover_process_env() -> dict[str, str]:
    """Return environment with Rattle's recommended glibc malloc tuning for AnTT."""
    proc_env = dict(os.environ)
    proc_env.setdefault("GLIBC_TUNABLES", _MALLOC_TUNING)
    return proc_env


def parse_open_goals(stderr: str) -> tuple[OpenGoal, ...]:
    """Extract structured open proof goals from `rattle theorem` diagnostic output."""
    goals: list[OpenGoal] = []
    current_fn = ""
    current_file: str | None = None
    current_line: int | None = None

    for raw_line in stderr.splitlines():
        fn_match = _FN_ERROR_RE.match(raw_line)
        if fn_match:
            current_fn = fn_match.group(1)
            current_file = None
            current_line = None
            continue
        loc_match = _LOC_RE.match(raw_line)
        if loc_match and current_fn:
            current_file = loc_match.group(1)
            current_line = int(loc_match.group(2))
            continue
        goal_match = _GOAL_RE.match(raw_line)
        if goal_match and current_fn:
            goal_name = goal_match.group(1)
            goal_line = (
                int(goal_match.group(2)) if goal_match.group(2) else current_line
            )
            statement = goal_match.group(3).strip()
            goals.append(
                OpenGoal(
                    function=current_fn,
                    file=current_file,
                    line=goal_line,
                    goal=goal_name,
                    statement=statement,
                )
            )
    return tuple(goals)


def read_verdict_axioms(output_path: Path) -> tuple[Path | None, tuple[str, ...]]:
    """Read `<output>.axioms` emitted beside a verdict executable if present."""
    axioms_path = Path(f"{output_path}.axioms")
    if not axioms_path.is_file():
        return None, ()
    lines = tuple(
        line.strip()
        for line in axioms_path.read_text(
            encoding="utf-8", errors="replace"
        ).splitlines()
        if line.strip()
    )
    return axioms_path, lines


def crate_condition_args(crate: CrateSpec) -> list[str]:
    """Build `--crate-name`, feature, edition, env, and axiom CLI flags for one crate."""
    args: list[str] = ["--crate-name", crate.name]
    for feature in crate.features:
        args.extend(["--feature", f"{crate.name}/{feature}"])
    if not crate.debug_assertions:
        args.extend(["--no-debug-assertions", crate.name])
    if crate.edition:
        args.extend(["--edition", f"{crate.name}/{crate.edition}"])
    for key, value in crate.env_vars:
        args.extend(["--env", f"{crate.name}/{key}={value}"])
    for axiom in crate.axioms:
        args.extend(["--axiom", axiom])
    return args


def selection_args(crate: CrateSpec, options: ProveOptions) -> list[str]:
    """Build `--processor` and `--unproved-module` flags for theorem steps."""
    args: list[str] = []
    if options.processor:
        args.extend(["--processor", options.processor])
    for module in crate.unproved_modules:
        args.extend(["--unproved-module", module])
    return args


def limit_args(options: ProveOptions) -> list[str]:
    """Build `--max-type-depth` flag when configured."""
    if options.max_type_depth is not None:
        return ["--max-type-depth", str(options.max_type_depth)]
    return []


def antt_args(flag: str, files: Sequence[tuple[str, Path]]) -> list[str]:
    """Build repeated `--antt` or `--spec` `NAME=PATH` CLI arguments."""
    args: list[str] = []
    for logical, path in files:
        args.extend([flag, f"{logical}={path}"])
    return args


def invoke_rattle(
    rattle_bin: Path,
    crate_name: str,
    step_name: str,
    cmd_args: Sequence[str],
    *,
    output_path: Path | None,
    timeout_s: float,
) -> StepTiming:
    """Execute one `rattle` subprocess and return its structured timing and outputs."""
    started = time.monotonic()
    try:
        proc = subprocess.run(
            [str(rattle_bin), *cmd_args],
            env=prover_process_env(),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        duration = time.monotonic() - started
        return StepTiming(
            crate=crate_name,
            step=step_name,
            ok=proc.returncode == 0,
            duration_s=duration,
            output_path=output_path if proc.returncode == 0 else None,
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        duration = time.monotonic() - started
        return StepTiming(
            crate=crate_name,
            step=step_name,
            ok=False,
            duration_s=duration,
            output_path=None,
            returncode=124 if isinstance(exc, subprocess.TimeoutExpired) else 1,
            stdout="",
            stderr=str(exc),
        )
