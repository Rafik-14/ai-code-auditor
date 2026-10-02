"""Runners for existing tools. Order here is the order results are listed in."""

from auditor.runners.base import Runner, RunResult
from auditor.runners.eslint import EslintRunner
from auditor.runners.gitleaks import GitleaksRunner
from auditor.runners.jscpd import JscpdRunner
from auditor.runners.osv import OsvRunner
from auditor.runners.ruff import RuffRunner
from auditor.runners.semgrep import SemgrepRunner

ALL_RUNNERS: list[type[Runner]] = [
    RuffRunner,
    EslintRunner,
    GitleaksRunner,
    OsvRunner,
    JscpdRunner,
    SemgrepRunner,
]


def runners_for(mode: str, only: set[str] | None = None) -> list[Runner]:
    """`fast` = pre-commit tools, `full` = everything. `only` limits by tool name."""
    selected = [cls() for cls in ALL_RUNNERS if mode == "full" or cls.fast]
    if only:
        selected = [r for r in selected if r.name in only]
    return selected


__all__ = ["ALL_RUNNERS", "RunResult", "Runner", "runners_for"]
