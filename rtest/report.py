"""Human-readable text and JUnit XML reporting for Rattle test suites."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from .models import SuiteReport, TestResult

_XML_INVALID_CHARS_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ud800-\udfff\ufffe\uffff]"
)


def _xml_safe(text: str) -> str:
    return _XML_INVALID_CHARS_RE.sub("", text)


def _label(result: TestResult) -> str:
    if result.seed is not None:
        return f"{result.case.name} [seed={result.seed}]"
    return result.case.name


def format_text_report(report: SuiteReport, *, show_output: bool = False) -> str:
    """Render a Cargo-style human-readable test run summary."""
    lines: list[str] = []
    count = len(report.results)
    noun = "test" if count == 1 else "tests"
    lines.append(
        f"running {count} {noun} for {report.crate_name} (backend: {report.backend})"
    )

    for item in report.results:
        name = _label(item)
        if item.status == "ignored":
            lines.append(f"test {name} ... ignored")
        elif item.status == "passed":
            lines.append(f"test {name} ... ok ({item.duration_s * 1000:.0f}ms)")
        else:
            lines.append(f"test {name} ... FAILED ({item.duration_s * 1000:.0f}ms)")

    if show_output:
        passed_with_output = [
            item
            for item in report.results
            if item.status == "passed" and (item.stdout or item.stderr)
        ]
        if passed_with_output:
            lines.append("")
            lines.append("successes:")
            for item in passed_with_output:
                lines.append("")
                lines.append(f"---- {_label(item)} ----")
                if item.stdout:
                    lines.append(item.stdout.rstrip("\n"))
                if item.stderr:
                    lines.append(item.stderr.rstrip("\n"))

    failures = [item for item in report.results if item.status == "failed"]
    if failures:
        lines.append("")
        lines.append("failures:")
        for item in failures:
            lines.append("")
            lines.append(f"---- {_label(item)} ----")
            lines.append(f"reason: {item.reason}")
            if item.outcome:
                lines.append("outcome:")
                lines.append(item.outcome.rstrip("\n"))
            if item.stdout:
                lines.append("stdout:")
                lines.append(item.stdout.rstrip("\n"))
            if item.stderr:
                lines.append("stderr:")
                lines.append(item.stderr.rstrip("\n"))

    verdict = "ok" if report.ok else "FAILED"
    lines.append("")
    lines.append(
        f"test result: {verdict}. {report.passed} passed; {report.failed} failed; "
        f"{report.ignored} ignored; {report.filtered_out} filtered out; "
        f"finished in {report.total_duration_s:.2f}s (build {report.build_duration_s:.2f}s)"
    )
    return "\n".join(lines) + "\n"


def build_junit_xml(report: SuiteReport) -> str:
    """Serialize a `SuiteReport` to a standard JUnit XML document."""
    root = ET.Element("testsuites")
    suite_el = ET.SubElement(
        root,
        "testsuite",
        attrib={
            "name": f"{report.crate_name} ({report.backend})",
            "tests": str(len(report.results)),
            "failures": str(report.failed),
            "skipped": str(report.ignored),
            "time": f"{report.total_duration_s:.6f}",
        },
    )
    for item in report.results:
        case_el = ET.SubElement(
            suite_el,
            "testcase",
            attrib={
                "classname": report.crate_name,
                "name": _label(item),
                "time": f"{item.duration_s:.6f}",
            },
        )
        if item.status == "ignored":
            ET.SubElement(case_el, "skipped")
        elif item.status == "failed":
            detail_parts: list[str] = []
            if item.outcome:
                detail_parts.append(item.outcome.rstrip("\n"))
            if item.stderr:
                detail_parts.append(item.stderr.rstrip("\n"))
            fail_el = ET.SubElement(
                case_el,
                "failure",
                attrib={"message": _xml_safe(item.reason)},
            )
            if detail_parts:
                fail_el.text = _xml_safe("\n\n".join(detail_parts))
        if item.stdout:
            out_el = ET.SubElement(case_el, "system-out")
            out_el.text = _xml_safe(item.stdout)
        if item.stderr:
            err_el = ET.SubElement(case_el, "system-err")
            err_el.text = _xml_safe(item.stderr)

    ET.indent(root, space="  ")
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        + ET.tostring(root, encoding="unicode")
        + "\n"
    )


def write_junit_xml(report: SuiteReport, path: Path) -> None:
    """Write a JUnit XML report to disk."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(build_junit_xml(report), encoding="utf-8")
