"""Human-readable terminal output."""

from __future__ import annotations

import os
import sys
from itertools import groupby

from auditor.engine import ScanReport

_COLORS = {"high": "\033[31m", "medium": "\033[33m", "low": "\033[36m", "dim": "\033[2m", "bold": "\033[1m"}
_RESET = "\033[0m"


def _use_color(stream) -> bool:
    return hasattr(stream, "isatty") and stream.isatty() and "NO_COLOR" not in os.environ


def render(report: ScanReport, verbose: bool = False, stream=None) -> str:
    stream = stream or sys.stdout
    color = _use_color(stream)

    def paint(text: str, style: str) -> str:
        return f"{_COLORS[style]}{text}{_RESET}" if color else text

    out: list[str] = []
    for file, items in groupby(report.findings, key=lambda f: f.file):
        out.append(paint(file, "bold"))
        for f in items:
            tag = paint(f"{f.severity.upper():<6}", f.severity)
            sources = ", ".join([f.source, *f.also_reported_by])
            out.append(f"  {f.line:>4}  {tag} {f.message}  {paint(f'[{f.category} · {f.rule} · {sources}]', 'dim')}")
            if verbose and f.fix:
                out.append(f"              fix: {f.fix}")
        out.append("")

    counts = {s: sum(f.severity == s for f in report.findings) for s in ("high", "medium", "low")}
    out.append(
        f"{len(report.files)} file(s) scanned in {report.seconds:.2f}s, "
        f"{len(report.findings)} problem(s): "
        + ", ".join(paint(f"{n} {s}", s) for s, n in counts.items())
        + (
            f"  ({report.raw_count - len(report.findings)} duplicate(s) merged)"
            if report.raw_count > len(report.findings)
            else ""
        )
    )
    for run in report.runs:
        if run.status == "ok":
            line = f"  {run.tool:<9} {run.seconds:5.2f}s  {len(run.findings)} finding(s)"
        else:
            line = f"  {run.tool:<9} {run.status}: {run.detail}"
        out.append(paint(line, "dim") if run.status != "error" else paint(line, "high"))
    return "\n".join(out)
