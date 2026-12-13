"""ESLint: JavaScript and TypeScript code quality and a few security rules.

The auditor writes its own small ESLint config for each run (`--config`), so
results do not depend on whatever ESLint config the project has. TypeScript
files are linted only when the typescript-eslint parser is installed next to
ESLint; without it they are left out and JavaScript files are still checked.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from auditor.advice import advice_for
from auditor.files import ScanTarget
from auditor.finding import Category as C
from auditor.finding import Finding
from auditor.runners.base import Runner, find_node_script, relative_path, run_command

# rule -> (ESLint setting, category, severity)
RULES: dict[str, tuple[str | list, str, str]] = {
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
    "complexity": (["warn", 10], C.COMPLEXITY, "low"),
    "max-depth": (["warn", 4], C.COMPLEXITY, "low"),
    "no-unsafe-finally": ("error", C.BUG, "medium"),
    "no-dupe-keys": ("error", C.BUG, "medium"),
    "no-self-compare": ("warn", C.BUG, "low"),
}

# In TypeScript the core rule misreads names used only in types, so its typescript-eslint
# version replaces it there; findings are classified like the core rule.
TS_REPLACEMENTS = {"no-unused-vars": "@typescript-eslint/no-unused-vars"}
TS_RULE_TO_CORE = {ts: core for core, ts in TS_REPLACEMENTS.items()}

JS_EXTENSIONS = (".js", ".mjs", ".cjs")  # .jsx needs a JSX parser config; added later
TS_EXTENSIONS = (".ts", ".tsx", ".mts", ".cts")
TS_PACKAGES = ("@typescript-eslint/parser", "@typescript-eslint/eslint-plugin")


class EslintRunner(Runner):
    name = "eslint"
    fast = True

    def _command(self, target: ScanTarget) -> list[str] | None:
        return find_node_script("eslint", "bin/eslint.js", target.root)

    def _ts_modules(self, target: ScanTarget) -> Path | None:
        """The node_modules folder holding ESLint, if typescript-eslint is installed there too."""
        command = self._command(target)
        if command is None:
            return None
        modules = Path(command[1]).parents[2]  # <node_modules>/eslint/bin/eslint.js
        if all((modules / pkg / "package.json").is_file() for pkg in TS_PACKAGES):
            return modules
        return None

    def is_available(self, target: ScanTarget) -> bool:
        return self._command(target) is not None

    def install_hint(self) -> str:
        return (
            "npm install --save-dev eslint (in the project or next to the auditor); "
            "for TypeScript also @typescript-eslint/parser @typescript-eslint/eslint-plugin typescript"
        )

    def applies_to(self, target: ScanTarget) -> bool:
        return bool(self._files(target))

    def _files(self, target: ScanTarget) -> list[str]:
        files = [f for f in target.by_language("javascript") if f.endswith(JS_EXTENSIONS)]
        if self._ts_modules(target) is not None:
            files += [f for f in target.by_language("typescript") if f.endswith(TS_EXTENSIONS)]
        return files

    def run(self, target: ScanTarget) -> list[Finding]:
        files = self._files(target)
        with tempfile.TemporaryDirectory(prefix="auditor-eslint-") as tmp:
            config = Path(tmp) / "eslint.config.mjs"
            config.write_text(_config(self._ts_modules(target)), encoding="utf-8")
            cmd = [*self._command(target), "--config", str(config), "--format", "json", *files]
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
                core_rule = TS_RULE_TO_CORE.get(rule, rule)
                if core_rule not in RULES:
                    continue  # parse errors and rules we did not ask for
                _, category, severity = RULES[core_rule]
                line = msg.get("line", 1)
                if core_rule == "no-empty" and "catch" not in _line(lines, line):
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


def _config(ts_modules: Path | None) -> str:
    """A flat ESLint config with the auditor's rules; a TypeScript block when the parser is available."""
    rules = {rule: setting for rule, (setting, _, _) in RULES.items()}
    js_files = [f"**/*{ext}" for ext in JS_EXTENSIONS]
    blocks = [f"  {{ files: {json.dumps(js_files)}, rules: {json.dumps(rules)} }}"]
    header = ""
    if ts_modules is not None:
        ts_rules = {TS_REPLACEMENTS.get(rule, rule): setting for rule, setting in rules.items()}
        ts_files = [f"**/*{ext}" for ext in TS_EXTENSIONS]
        # createRequire loads the parser from the folder ESLint was found in, wherever the scanned project is.
        header = (
            'import { createRequire } from "node:module";\n'
            f"const require = createRequire({json.dumps(ts_modules.as_posix() + '/')});\n"
        )
        blocks.append(
            f"  {{ files: {json.dumps(ts_files)},\n"
            '    languageOptions: { parser: require("@typescript-eslint/parser"),\n'
            "                       parserOptions: { ecmaFeatures: { jsx: true } } },\n"
            '    plugins: { "@typescript-eslint": require("@typescript-eslint/eslint-plugin") },\n'
            f"    rules: {json.dumps(ts_rules)} }}"
        )
    return header + "export default [\n" + ",\n".join(blocks) + "\n];\n"


def _line(lines: list[str], number: int) -> str:
    return lines[number - 1] if 0 < number <= len(lines) else ""
