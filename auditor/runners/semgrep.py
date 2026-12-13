"""Semgrep: extra security patterns (command injection and XSS in JavaScript, etc.).

Slow to start, so it only runs in --full mode (CI), not in the pre-commit hook.
"""

from __future__ import annotations

import json

from auditor.advice import advice_for
from auditor.files import ScanTarget
from auditor.finding import Category as C
from auditor.finding import Finding
from auditor.runners.base import Runner, find_executable, relative_path, run_command

CONFIG = "p/default"

# Keywords in Semgrep rule ids -> category, checked in order.
KEYWORDS: list[tuple[tuple[str, ...], str]] = [
    # Weak hashes first: "md5-used-as-password" names a hash problem, not a secret.
    (("md5", "sha1", "weak-hash", "insecure-hash"), C.WEAK_CRYPTO),
    (("secret", "hardcoded", "api-key", "password"), C.SECRET),
    (("sql",), C.SQL_INJECTION),
    (("child-process", "subprocess", "shell", "command", "os-system", "exec-"), C.COMMAND_INJECTION),
    (("eval", "code-injection", "function-constructor", "code-string-concat"), C.CODE_INJECTION),
    (("xss", "innerhtml", "dangerouslysetinnerhtml", "insecure-document-method"), C.XSS),
    (("pickle", "deserial", "yaml-load", "marshal"), C.INSECURE_DESERIALIZATION),
    (("crypto",), C.WEAK_CRYPTO),
    (("random",), C.INSECURE_RANDOM),
    (("verify", "ssl", "tls", "cert"), C.TLS_DISABLED),
    (("debug",), C.INSECURE_CONFIG),
    (("timeout",), C.MISSING_TIMEOUT),
]
SEVERITY = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}


def classify(check_id: str) -> str:
    lowered = check_id.lower()
    for words, category in KEYWORDS:
        if any(w in lowered for w in words):
            return category
    return C.OTHER


class SemgrepRunner(Runner):
    name = "semgrep"
    fast = False

    def is_available(self, target: ScanTarget) -> bool:
        return find_executable("semgrep") is not None

    def install_hint(self) -> str:
        return "pip install semgrep"

    def applies_to(self, target: ScanTarget) -> bool:
        return bool(target.by_language("python") or target.by_language("javascript"))

    def run(self, target: ScanTarget) -> list[Finding]:
        files = target.by_language("python") + target.by_language("javascript")
        cmd = [find_executable("semgrep"), "scan", "--config", CONFIG, "--json", "--quiet", "--metrics", "off", *files]
        proc = run_command(cmd, cwd=target.root, timeout=600)
        if not proc.stdout.strip():
            raise RuntimeError(proc.stderr.strip() or "semgrep failed")
        findings = []
        for item in json.loads(proc.stdout).get("results", []):
            extra = item.get("extra", {})
            category = classify(item["check_id"])
            findings.append(
                Finding(
                    file=relative_path(item["path"], target.root),
                    line=item["start"]["line"],
                    column=item["start"].get("col", 0),
                    end_line=item.get("end", {}).get("line"),
                    rule=item["check_id"].rsplit(".", 1)[-1],
                    category=category,
                    severity=SEVERITY.get(extra.get("severity", ""), "medium"),
                    source=self.name,
                    message=extra.get("message", "").strip().split("\n")[0],
                    fix=extra.get("fix") or advice_for(category),
                )
            )
        return findings
