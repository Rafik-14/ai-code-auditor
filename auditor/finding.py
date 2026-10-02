"""The common result format.

Every problem, whichever tool found it, is converted into a Finding. The rest
of the auditor (deduplication, reports, dashboard, scoring) only ever works
with Findings, so adding a new tool means writing one converter and nothing else.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITIES = ("low", "medium", "high")
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}


# Canonical categories. Tools name the same problem differently (Ruff "S307",
# ESLint "no-eval", Semgrep "...eval-detected"); mapping them to one category
# is what makes deduplication and per-category scoring possible.
class Category:
    SECRET = "secret"
    WEAK_CRYPTO = "weak-crypto"
    INSECURE_RANDOM = "insecure-random"
    CODE_INJECTION = "code-injection"
    SQL_INJECTION = "sql-injection"
    COMMAND_INJECTION = "command-injection"
    XSS = "xss"
    INSECURE_DESERIALIZATION = "insecure-deserialization"
    TLS_DISABLED = "tls-disabled"
    INSECURE_CONFIG = "insecure-config"
    MISSING_TIMEOUT = "missing-timeout"
    SWALLOWED_EXCEPTION = "swallowed-exception"
    VULNERABLE_DEPENDENCY = "vulnerable-dependency"
    DUPLICATE_CODE = "duplicate-code"
    UNUSED_CODE = "unused-code"
    COMPLEXITY = "complexity"
    DEPRECATED_API = "deprecated-api"
    DEBUG_OUTPUT = "debug-output"
    BUG = "bug"
    OTHER = "other"

    # AI-specific categories, produced by the Phase 5 checks.
    HALLUCINATED_PACKAGE = "hallucinated-package"
    HALLUCINATED_API = "hallucinated-api"
    STUB_CODE = "stub-code"
    SECURITY_REGRESSION = "security-regression"
    CONVENTION_VIOLATION = "convention-violation"
    CLAIM_MISMATCH = "claim-mismatch"


AI_CATEGORIES = frozenset(
    {
        Category.HALLUCINATED_PACKAGE,
        Category.HALLUCINATED_API,
        Category.STUB_CODE,
        Category.SECURITY_REGRESSION,
        Category.CONVENTION_VIOLATION,
        Category.CLAIM_MISMATCH,
    }
)


@dataclass
class Finding:
    file: str  # path relative to the scanned root, with forward slashes
    line: int  # 1-based
    rule: str  # the tool's own rule id, e.g. "S307" or "no-eval"
    category: str  # one of Category
    severity: str  # one of SEVERITIES
    source: str  # which tool produced it, e.g. "ruff"
    message: str
    fix: str = ""
    column: int = 0
    end_line: int | None = None
    # Filled in by deduplication: other tools that reported the same problem.
    also_reported_by: list[str] = field(default_factory=list)

    @property
    def rank(self) -> int:
        return SEVERITY_RANK[self.severity]

    @property
    def is_ai_specific(self) -> bool:
        return self.category in AI_CATEGORIES

    def to_dict(self) -> dict:
        data = asdict(self)
        data["ai_specific"] = self.is_ai_specific
        return data

    @classmethod
    def from_dict(cls, data: dict) -> Finding:
        data = {k: v for k, v in data.items() if k != "ai_specific"}
        return cls(**data)
