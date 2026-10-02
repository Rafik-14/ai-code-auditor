"""Shared plumbing for runners.

A runner wraps one external tool: it checks the tool is installed, runs it on
the scan target, and converts the tool's output into Findings.
"""

from __future__ import annotations

import functools
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

from auditor.files import ScanTarget
from auditor.finding import Finding

# The auditor's own install folder; its node_modules holds ESLint/jscpd when
# they were installed with `npm install` next to the auditor.
AUDITOR_HOME = Path(__file__).resolve().parents[2]


@dataclass
class RunResult:
    tool: str
    status: str  # "ok", "skipped" (not installed / nothing to scan) or "error"
    findings: list[Finding] = field(default_factory=list)
    seconds: float = 0.0
    detail: str = ""


class Runner:
    name: str = ""
    # Fast runners are cheap enough for the pre-commit hook; the rest only run in --full mode.
    fast: bool = True

    def is_available(self, target: ScanTarget) -> bool:
        """Whether the tool is installed (it may live in the scanned project's node_modules)."""
        raise NotImplementedError

    def install_hint(self) -> str:
        return ""

    def applies_to(self, target: ScanTarget) -> bool:
        """False when the target has no files this tool understands."""
        return True

    def run(self, target: ScanTarget) -> list[Finding]:
        raise NotImplementedError

    def execute(self, target: ScanTarget) -> RunResult:
        """Run with timing and error handling, so one broken tool never stops the scan."""
        if not self.applies_to(target):
            return RunResult(self.name, "skipped", detail="no matching files")
        if not self.is_available(target):
            return RunResult(self.name, "skipped", detail=f"not installed. {self.install_hint()}".strip())
        start = time.perf_counter()
        try:
            findings = self.run(target)
        except Exception as exc:  # report the failure, keep the other tools' results
            return RunResult(self.name, "error", seconds=time.perf_counter() - start, detail=str(exc))
        return RunResult(self.name, "ok", findings, time.perf_counter() - start)


def run_command(cmd: list[str], cwd: Path, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        cwd=cwd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def find_executable(name: str) -> str | None:
    """Look on PATH, then next to the running Python (a venv's Scripts/bin folder)."""
    found = shutil.which(name)
    if found:
        return found
    scripts = Path(sys.executable).parent
    for candidate in (scripts / name, scripts / f"{name}.exe"):
        if candidate.is_file():
            return str(candidate)
    return None


@functools.lru_cache(maxsize=1)
def _global_node_modules() -> Path | None:
    npm = shutil.which("npm")
    if not npm:
        return None
    try:
        out = subprocess.run([npm, "root", "-g"], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return None
    path = Path(out.stdout.strip())
    return path if out.returncode == 0 and path.is_dir() else None


def find_node_script(package: str, script: str, project_root: Path) -> list[str] | None:
    """Command to run a Node tool's entry script with `node`.

    Running `node <script>` directly avoids Windows .cmd shims and their
    argument-quoting problems. Looks in the scanned project, then the auditor's
    own folder, then the global npm folder.
    """
    node = shutil.which("node")
    if not node:
        return None
    for root in (project_root / "node_modules", AUDITOR_HOME / "node_modules"):
        entry = root / package / script
        if entry.is_file():
            return [node, str(entry)]
    # Asking npm for the global folder costs ~1 s on Windows, so it is the last resort.
    global_root = _global_node_modules()
    if global_root and (global_root / package / script).is_file():
        return [node, str(global_root / package / script)]
    return None


def relative_path(path: str, root: Path) -> str:
    """A tool's reported path, made relative to the scan root with forward slashes."""
    p = Path(path)
    if not p.is_absolute():
        p = root / p
    try:
        return p.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return Path(path).as_posix()
