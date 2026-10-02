"""gitleaks: hardcoded secrets (API keys, tokens, private keys...)."""

from __future__ import annotations

import json
import shutil
import tempfile
from pathlib import Path

from auditor.advice import advice_for
from auditor.files import ScanTarget
from auditor.finding import Category as C
from auditor.finding import Finding
from auditor.runners.base import Runner, find_executable, run_command

INSTALL_HINT = "download from https://github.com/gitleaks/gitleaks/releases or `winget install gitleaks`"


class GitleaksRunner(Runner):
    name = "gitleaks"
    fast = True

    def is_available(self, target: ScanTarget) -> bool:
        return find_executable("gitleaks") is not None

    def install_hint(self) -> str:
        return INSTALL_HINT

    def applies_to(self, target: ScanTarget) -> bool:
        return bool(target.files)

    def run(self, target: ScanTarget) -> list[Finding]:
        # gitleaks scans folders, not file lists, so copy just the target files
        # into a temporary folder (keeping their relative paths) and scan that.
        with tempfile.TemporaryDirectory(prefix="auditor-gitleaks-") as tmp:
            tmp_root = Path(tmp) / "src"
            for rel in target.files:
                dest = tmp_root / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(target.absolute(rel), dest)
            report = Path(tmp) / "report.json"
            self._scan(tmp_root, report)
            items = json.loads(report.read_text(encoding="utf-8") or "[]") if report.exists() else []

        return [self._convert(item, tmp_root) for item in items]

    def _scan(self, folder: Path, report: Path) -> None:
        exe = find_executable("gitleaks")
        common = [
            "--report-format",
            "json",
            "--report-path",
            str(report),
            "--redact",
            "--no-banner",
            "--exit-code",
            "0",
        ]
        # `gitleaks dir` exists since v8.19; older v8 releases only have `detect --no-git`.
        proc = run_command([exe, "dir", str(folder), *common], cwd=folder)
        if proc.returncode != 0:
            proc = run_command([exe, "detect", "--no-git", "--source", str(folder), *common], cwd=folder)
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.strip() or "gitleaks failed")

    def _convert(self, item: dict, tmp_root: Path) -> Finding:
        file = Path(item.get("File", ""))
        try:
            rel = file.resolve().relative_to(tmp_root.resolve()).as_posix()
        except ValueError:
            rel = file.as_posix()
        rule = item.get("RuleID", "secret")
        return Finding(
            file=rel,
            line=int(item.get("StartLine", 1)),
            column=int(item.get("StartColumn", 0)),
            end_line=item.get("EndLine"),
            rule=rule,
            category=C.SECRET,
            severity="high",
            source=self.name,
            message=f"Possible secret: {item.get('Description') or rule}",
            fix=advice_for(C.SECRET),
        )
