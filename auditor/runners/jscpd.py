"""jscpd: copy-pasted code.

jscpd scans the whole project (so it can see copies of code that already
exists), but only duplicates that touch a scanned file are reported.
Note: jscpd finds exact copies only; a copy with renamed variables is missed.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from auditor.advice import advice_for
from auditor.files import SKIPPED_DIRS, ScanTarget
from auditor.finding import Category as C
from auditor.finding import Finding
from auditor.runners.base import Runner, find_node_script, relative_path, run_command

MIN_LINES = 5
MIN_TOKENS = 40


class JscpdRunner(Runner):
    name = "jscpd"
    fast = False  # scans the whole project; ~2 s start-up even on small repos

    def _command(self, target: ScanTarget) -> list[str] | None:
        return find_node_script("jscpd", "bin/jscpd", target.root)

    def is_available(self, target: ScanTarget) -> bool:
        return self._command(target) is not None

    def install_hint(self) -> str:
        return "npm install --save-dev jscpd (in the project or next to the auditor)"

    def applies_to(self, target: ScanTarget) -> bool:
        return bool(target.by_languages("python", "javascript", "typescript"))

    def run(self, target: ScanTarget) -> list[Finding]:
        ignore = ",".join(f"**/{d}/**" for d in sorted(SKIPPED_DIRS))
        with tempfile.TemporaryDirectory(prefix="auditor-jscpd-") as out:
            cmd = [
                *self._command(target),
                "--silent",
                "--reporters", "json",
                "--output", out,
                "--format", "python,javascript,typescript,tsx",
                "--min-lines", str(MIN_LINES),
                "--min-tokens", str(MIN_TOKENS),
                "--ignore", ignore,
                ".",
            ]  # fmt: skip
            proc = run_command(cmd, cwd=target.root, timeout=300)
            report = Path(out) / "jscpd-report.json"
            if not report.exists():
                raise RuntimeError(proc.stderr.strip() or "jscpd produced no report")
            duplicates = json.loads(report.read_text(encoding="utf-8")).get("duplicates", [])

        scanned = set(target.files)
        findings = []
        for dup in duplicates:
            first = self._location(dup["firstFile"], target.root)
            second = self._location(dup["secondFile"], target.root)
            # Report each copy that is part of this scan, pointing at the other copy.
            for here, other in ((second, first), (first, second)):
                if here[0] in scanned:
                    findings.append(self._finding(here, other, dup["lines"]))
        return findings

    @staticmethod
    def _location(side: dict, root: Path) -> tuple[str, int, int]:
        return relative_path(side["name"], root), side["start"], side["end"]

    def _finding(self, here, other, lines: int) -> Finding:
        file, start, end = here
        other_file, other_start, other_end = other
        return Finding(
            file=file,
            line=start,
            end_line=end,
            rule="duplicate",
            category=C.DUPLICATE_CODE,
            severity="low",
            source=self.name,
            message=f"{lines} lines duplicated from {other_file}:{other_start}-{other_end}",
            fix=advice_for(C.DUPLICATE_CODE),
        )
