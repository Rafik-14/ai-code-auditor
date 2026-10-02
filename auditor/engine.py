"""Runs all tools on a scan target and combines their results."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from auditor import __version__
from auditor.dedup import deduplicate
from auditor.files import ScanTarget
from auditor.finding import SEVERITY_RANK, Finding
from auditor.runners import RunResult, runners_for


@dataclass
class ScanReport:
    root: str
    mode: str
    files: list[str]
    findings: list[Finding]
    runs: list[RunResult]
    seconds: float
    raw_count: int = 0  # findings before deduplication
    version: str = __version__

    def worst_at_least(self, severity: str) -> list[Finding]:
        return [f for f in self.findings if f.rank >= SEVERITY_RANK[severity]]

    def to_dict(self) -> dict:
        return {
            "tool": "ai-code-auditor",
            "version": self.version,
            "root": self.root,
            "mode": self.mode,
            "seconds": round(self.seconds, 3),
            "files": self.files,
            "summary": {
                "findings": len(self.findings),
                "before_deduplication": self.raw_count,
                "by_severity": {s: sum(f.severity == s for f in self.findings) for s in ("high", "medium", "low")},
            },
            "tools": [
                {
                    "name": r.tool,
                    "status": r.status,
                    "seconds": round(r.seconds, 3),
                    "findings": len(r.findings),
                    "detail": r.detail,
                }
                for r in self.runs
            ],
            "findings": [f.to_dict() for f in self.findings],
        }


def scan(target: ScanTarget, mode: str = "fast", only: set[str] | None = None) -> ScanReport:
    start = time.perf_counter()
    runners = runners_for(mode, only)

    # Tools are separate processes or network calls, so threads run them truly in parallel.
    with ThreadPoolExecutor(max_workers=max(1, len(runners))) as pool:
        runs = list(pool.map(lambda r: r.execute(target), runners))

    raw = [f for run in runs for f in run.findings]
    findings = deduplicate(raw)
    findings.sort(key=lambda f: (f.file, f.line, -f.rank, f.source))
    return ScanReport(
        root=str(target.root),
        mode=mode,
        files=target.files,
        findings=findings,
        runs=runs,
        seconds=time.perf_counter() - start,
        raw_count=len(raw),
    )
