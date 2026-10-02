"""Ruff: Python code quality plus Bandit's security rules (the `S` rules)."""

from __future__ import annotations

import json
from pathlib import Path

from auditor.advice import advice_for
from auditor.files import ScanTarget
from auditor.finding import Category as C
from auditor.finding import Finding
from auditor.runners.base import Runner, find_executable, relative_path, run_command

SELECT = "F,E7,E9,S,B,BLE,DTZ,T20,C90"
# S101 (assert) and S603/S607 (any subprocess call) are too noisy to be useful here.
IGNORE = "S101,S603,S607"

# Exact rule codes first, then prefixes. Each maps to (category, severity).
RULES: dict[str, tuple[str, str]] = {
    "S105": (C.SECRET, "high"),
    "S106": (C.SECRET, "high"),
    "S107": (C.SECRET, "high"),
    "S324": (C.WEAK_CRYPTO, "high"),
    "S303": (C.WEAK_CRYPTO, "medium"),
    "S311": (C.INSECURE_RANDOM, "medium"),
    "S102": (C.CODE_INJECTION, "high"),
    "S307": (C.CODE_INJECTION, "high"),
    "S608": (C.SQL_INJECTION, "high"),
    "S602": (C.COMMAND_INJECTION, "high"),
    "S604": (C.COMMAND_INJECTION, "high"),
    "S605": (C.COMMAND_INJECTION, "high"),
    "S301": (C.INSECURE_DESERIALIZATION, "high"),
    "S302": (C.INSECURE_DESERIALIZATION, "high"),
    "S506": (C.INSECURE_DESERIALIZATION, "high"),
    "S501": (C.TLS_DISABLED, "high"),
    "S323": (C.TLS_DISABLED, "high"),
    "S201": (C.INSECURE_CONFIG, "high"),
    "S104": (C.INSECURE_CONFIG, "low"),
    "S113": (C.MISSING_TIMEOUT, "medium"),
    "S110": (C.SWALLOWED_EXCEPTION, "medium"),
    "S112": (C.SWALLOWED_EXCEPTION, "medium"),
    "BLE001": (C.SWALLOWED_EXCEPTION, "medium"),
    "E722": (C.SWALLOWED_EXCEPTION, "medium"),
    "F821": (C.BUG, "medium"),
    "F401": (C.UNUSED_CODE, "low"),
    "F841": (C.UNUSED_CODE, "low"),
    "C901": (C.COMPLEXITY, "low"),
    "DTZ003": (C.DEPRECATED_API, "low"),
    "DTZ004": (C.DEPRECATED_API, "low"),
}
PREFIXES: list[tuple[str, tuple[str, str]]] = [
    ("T20", (C.DEBUG_OUTPUT, "low")),
    ("E9", (C.BUG, "high")),  # syntax errors
    ("B", (C.BUG, "medium")),
    ("S", (C.OTHER, "medium")),
]


def classify(code: str) -> tuple[str, str]:
    if code in RULES:
        return RULES[code]
    for prefix, value in PREFIXES:
        if code.startswith(prefix):
            return value
    return (C.OTHER, "low")


class RuffRunner(Runner):
    name = "ruff"
    fast = True

    def is_available(self, target: ScanTarget) -> bool:
        return find_executable("ruff") is not None

    def install_hint(self) -> str:
        return "pip install ruff"

    def applies_to(self, target: ScanTarget) -> bool:
        return bool(target.by_language("python"))

    def run(self, target: ScanTarget) -> list[Finding]:
        files = target.by_language("python")
        cmd = [
            find_executable("ruff"),
            "check",
            "--isolated",  # ignore the project's ruff config so results are consistent
            "--no-cache",
            "--exit-zero",
            "--output-format",
            "json",
            "--select",
            SELECT,
            "--ignore",
            IGNORE,
            *files,
        ]
        proc = run_command(cmd, cwd=target.root)
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.strip() or "ruff failed")
        return [self._convert(item, target.root) for item in json.loads(proc.stdout or "[]")]

    def _convert(self, item: dict, root: Path) -> Finding:
        code = item.get("code") or "E999"
        category, severity = classify(code)
        fix = (item.get("fix") or {}).get("message") or advice_for(category)
        return Finding(
            file=relative_path(item["filename"], root),
            line=item["location"]["row"],
            column=item["location"]["column"],
            end_line=(item.get("end_location") or {}).get("row"),
            rule=code,
            category=category,
            severity=severity,
            source=self.name,
            message=item["message"],
            fix=fix,
        )
