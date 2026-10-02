"""ESLint: JavaScript code quality and a few security rules.

The auditor passes its own rule set on the command line (`--no-config-lookup`)
so results do not depend on whatever ESLint config the project has.
"""

from __future__ import annotations

import json

from auditor.advice import advice_for
from auditor.files import ScanTarget
from auditor.finding import Category as C
from auditor.finding import Finding
from auditor.runners.base import Runner, find_node_script, relative_path, run_command

# rule -> (ESLint setting, category, severity)
RULES: dict[str, tuple[str, str, str]] = {
    "no-eval": ("error", C.CODE_INJECTION, "high"),
    "no-implied-eval": ("error", C.CODE_INJECTION, "high"),
    "no-new-func": ("error", C.CODE_INJECTION, "high"),
    "no-script-url": ("error", C.XSS, "medium"),
    "no-empty": ("warn", C.SWALLOWED_EXCEPTION, "medium"),  # reclassified below for non-catch blocks
    "no-useless-catch": ("warn", C.SWALLOWED_EXCEPTION, "low"),
    "no-unused-vars": ("warn", C.UNUSED_CODE, "low"),
    "no-unreachable": ("warn", C.UNUSED_CODE, "low"),
    "no-debugger": ("error", C.DEBUG_OUTPUT, "medium"),
    "no-console": ("warn", C.DEBUG_OUTPUT, "low"),
    "complexity": ("[warn, 10]", C.COMPLEXITY, "low"),
    "max-depth": ("[warn, 4]", C.COMPLEXITY, "low"),
    "no-unsafe-finally": ("error", C.BUG, "medium"),
    "no-dupe-keys": ("error", C.BUG, "medium"),
    "no-self-compare": ("warn", C.BUG, "low"),
}

JS_EXTENSIONS = (".js", ".mjs", ".cjs")  # .jsx needs a JSX parser config; added later


class EslintRunner(Runner):
    name = "eslint"
    fast = True

    def _command(self, target: ScanTarget) -> list[str] | None:
        return find_node_script("eslint", "bin/eslint.js", target.root)

    def is_available(self, target: ScanTarget) -> bool:
        return self._command(target) is not None

    def install_hint(self) -> str:
        return "npm install --save-dev eslint (in the project or next to the auditor)"

    def applies_to(self, target: ScanTarget) -> bool:
        return bool(self._files(target))

    def _files(self, target: ScanTarget) -> list[str]:
        return [f for f in target.by_language("javascript") if f.endswith(JS_EXTENSIONS)]

    def run(self, target: ScanTarget) -> list[Finding]:
        cmd = [*self._command(target), "--no-config-lookup", "--format", "json"]
        for rule, (setting, _, _) in RULES.items():
            cmd += ["--rule", f"{rule}: {setting}"]
        cmd += self._files(target)
        proc = run_command(cmd, cwd=target.root)
        # ESLint exits 1 when it finds problems; 2 means it crashed.
        if proc.returncode not in (0, 1):
            raise RuntimeError(proc.stderr.strip() or "eslint failed")

        findings = []
        for file_result in json.loads(proc.stdout or "[]"):
            rel = relative_path(file_result["filePath"], target.root)
            lines = (target.root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
            for msg in file_result["messages"]:
                rule = msg.get("ruleId")
                if rule not in RULES:
                    continue  # parse errors and rules we did not ask for
                _, category, severity = RULES[rule]
                line = msg.get("line", 1)
                if rule == "no-empty" and "catch" not in _line(lines, line):
                    category, severity = C.UNUSED_CODE, "low"  # an empty if/else block, not an ignored error
                findings.append(
                    Finding(
                        file=rel,
                        line=line,
                        column=msg.get("column", 0),
                        end_line=msg.get("endLine"),
                        rule=rule,
                        category=category,
                        severity=severity,
                        source=self.name,
                        message=msg["message"],
                        fix=advice_for(category),
                    )
                )
        return findings


def _line(lines: list[str], number: int) -> str:
    return lines[number - 1] if 0 < number <= len(lines) else ""
