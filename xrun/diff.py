"""Differential parity comparison and reporting across Rattle execution backends."""

from __future__ import annotations

import base64
import difflib
from collections.abc import Sequence
from dataclasses import dataclass

from xrun.models import RunResult


@dataclass(frozen=True)
class Discrepancy:
    kind: str
    summary: str
    details: str = ""


@dataclass(frozen=True)
class DiffReport:
    source: str
    results: tuple[RunResult, ...]
    discrepancies: tuple[Discrepancy, ...]

    @property
    def passed(self) -> bool:
        return not self.discrepancies


def _stream_bytes(text: str, raw: bytes | None) -> bytes:
    return raw if raw is not None else text.encode("utf-8")


def _stream_diff(
    left_label: str,
    left_text: str,
    left_raw: bytes,
    right_label: str,
    right_text: str,
    right_raw: bytes,
) -> str:
    if left_text != right_text:
        diff_lines = difflib.unified_diff(
            left_text.splitlines(keepends=True),
            right_text.splitlines(keepends=True),
            fromfile=left_label,
            tofile=right_label,
        )
        rendered = "".join(diff_lines).strip()
        if rendered:
            return rendered
    return f"{left_label}={left_raw!r}\n{right_label}={right_raw!r}"


def compare_results(source: str, results: Sequence[RunResult]) -> DiffReport:
    """Compare execution outcomes and outputs across backends and flag UB or divergence."""
    result_tuple = tuple(results)
    discrepancies: list[Discrepancy] = []

    for res in result_tuple:
        if res.kind == "fault":
            discrepancies.append(
                Discrepancy(
                    kind="ub_fault",
                    summary=f"{res.backend} detected undefined behavior",
                    details=res.detail,
                )
            )
        elif res.kind == "deadlock":
            discrepancies.append(
                Discrepancy(
                    kind="deadlock",
                    summary=f"{res.backend} deadlocked",
                    details=res.detail,
                )
            )
        elif res.kind == "compile_error":
            discrepancies.append(
                Discrepancy(
                    kind="compile_error",
                    summary=f"{res.backend} failed to compile",
                    details=res.detail,
                )
            )
        elif res.kind == "timeout":
            discrepancies.append(
                Discrepancy(
                    kind="timeout",
                    summary=f"{res.backend} timed out",
                    details=res.detail,
                )
            )
        elif res.kind == "error":
            discrepancies.append(
                Discrepancy(
                    kind="error",
                    summary=f"{res.backend} failed to run",
                    details=res.detail,
                )
            )

    comparable = [
        res
        for res in result_tuple
        if res.kind in ("ok", "exit", "abort", "trap", "signal")
    ]
    if len(comparable) >= 2:
        baseline = comparable[0]
        base_sig = (baseline.kind, baseline.exit_code)
        base_out = _stream_bytes(baseline.stdout, baseline.raw_stdout)
        base_err = _stream_bytes(baseline.stderr, baseline.raw_stderr)
        for other in comparable[1:]:
            other_sig = (other.kind, other.exit_code)
            if other_sig != base_sig:
                discrepancies.append(
                    Discrepancy(
                        kind="outcome_mismatch",
                        summary=(
                            f"outcome mismatch: {baseline.backend} had "
                            f"{baseline.kind} (code {baseline.exit_code}) vs "
                            f"{other.backend} had {other.kind} (code {other.exit_code})"
                        ),
                        details=f"{baseline.backend}: {baseline.detail}\n{other.backend}: {other.detail}",
                    )
                )
            other_out = _stream_bytes(other.stdout, other.raw_stdout)
            if other_out != base_out:
                discrepancies.append(
                    Discrepancy(
                        kind="stdout_mismatch",
                        summary=f"stdout mismatch between {baseline.backend} and {other.backend}",
                        details=_stream_diff(
                            f"{baseline.backend}:stdout",
                            baseline.stdout,
                            base_out,
                            f"{other.backend}:stdout",
                            other.stdout,
                            other_out,
                        ),
                    )
                )
            other_err = _stream_bytes(other.stderr, other.raw_stderr)
            if other_err != base_err:
                discrepancies.append(
                    Discrepancy(
                        kind="stderr_mismatch",
                        summary=f"stderr mismatch between {baseline.backend} and {other.backend}",
                        details=_stream_diff(
                            f"{baseline.backend}:stderr",
                            baseline.stderr,
                            base_err,
                            f"{other.backend}:stderr",
                            other.stderr,
                            other_err,
                        ),
                    )
                )
    elif not discrepancies:
        detail = (
            f"only {comparable[0].backend} produced a comparable result "
            f"({comparable[0].kind}, code {comparable[0].exit_code})"
            if len(comparable) == 1
            else "no comparable backend results were produced"
        )
        discrepancies.append(
            Discrepancy(
                kind="insufficient_results",
                summary=(
                    "differential comparison requires at least 2 comparable results "
                    f"(got {len(comparable)})"
                ),
                details=detail,
            )
        )

    return DiffReport(
        source=source,
        results=result_tuple,
        discrepancies=tuple(discrepancies),
    )


def result_to_dict(result: RunResult) -> dict[str, object]:
    raw_stdout = _stream_bytes(result.stdout, result.raw_stdout)
    raw_stderr = _stream_bytes(result.stderr, result.raw_stderr)
    return {
        "backend": result.backend,
        "kind": result.kind,
        "exit_code": result.exit_code,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "stdout_base64": base64.b64encode(raw_stdout).decode("ascii"),
        "stderr_base64": base64.b64encode(raw_stderr).decode("ascii"),
        "detail": result.detail,
        "compile_ms": round(result.compile_ms, 2),
        "run_ms": round(result.run_ms, 2),
        "seed": result.seed,
        "missing": [{"function": m.function, "needs": m.needs} for m in result.missing],
    }


def report_to_dict(report: DiffReport) -> dict[str, object]:
    return {
        "source": report.source,
        "passed": report.passed,
        "results": [result_to_dict(res) for res in report.results],
        "discrepancies": [
            {"kind": d.kind, "summary": d.summary, "details": d.details}
            for d in report.discrepancies
        ],
    }


def format_diff_report(report: DiffReport) -> str:
    """Format a human-readable differential parity report."""
    status = "PASS" if report.passed else "FAIL"
    lines = [f"{status}: {report.source}"]
    for res in report.results:
        code_str = "-" if res.exit_code is None else str(res.exit_code)
        lines.append(
            f"  [{res.backend}] {res.kind} (code={code_str}) "
            f"compile={res.compile_ms:.1f}ms run={res.run_ms:.1f}ms"
        )
        if res.missing:
            missing_names = ", ".join(f"{m.function} ({m.needs})" for m in res.missing)
            lines.append(f"    wasm missing capabilities: {missing_names}")
    if report.discrepancies:
        lines.append("Discrepancies:")
        for disc in report.discrepancies:
            lines.append(f"  - [{disc.kind}] {disc.summary}")
            if disc.details:
                for detail_line in disc.details.splitlines():
                    lines.append(f"      {detail_line}")
    return "\n".join(lines)
