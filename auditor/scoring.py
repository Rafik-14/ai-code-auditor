"""Measure detection against the planted problems in tests/fixtures.

expected.json lists every planted problem. Lines are found by searching for a
snippet (`contains`), so editing a fixture does not break the answer key:

    {"file": "py_app/app.py", "contains": "pickle.loads(", "category": "insecure-deserialization", "kind": "general"}

Results are reported per layer, so the comparison stays fair:
  - each existing tool on its own,
  - the combined system (all tools, duplicates merged),
  - and, from Phase 5, the auditor's own AI checks on their own.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from auditor.engine import scan
from auditor.files import ScanTarget, expand
from auditor.finding import SEVERITY_RANK, Finding

COMBINED = "combined"


@dataclass
class Expected:
    file: str
    line: int
    category: str
    kind: str  # "general" or "ai"
    note: str
    tolerance: int = 1

    def matches(self, f: Finding) -> bool:
        return f.file == self.file and f.category == self.category and abs(f.line - self.line) <= self.tolerance


def load_expected(fixtures: Path) -> list[Expected]:
    data = json.loads((fixtures / "expected.json").read_text(encoding="utf-8"))
    items = []
    for entry in data["problems"]:
        lines = (fixtures / entry["file"]).read_text(encoding="utf-8").splitlines()
        hits = [n for n, text in enumerate(lines, start=1) if entry["contains"] in text]
        if not hits:
            raise ValueError(f"expected.json: {entry['contains']!r} not found in {entry['file']}")
        items.append(
            Expected(
                file=entry["file"],
                line=hits[entry.get("occurrence", 1) - 1],
                category=entry["category"],
                kind=entry["kind"],
                note=entry.get("note", ""),
                tolerance=entry.get("tolerance", 1),
            )
        )
    return items


@dataclass
class LayerScore:
    name: str
    found: set[int]  # indexes of expected problems detected
    true_pos: int
    false_pos: list[Finding]

    def recall(self, expected: list[Expected], kind: str | None = None) -> tuple[int, int]:
        pool = [i for i, e in enumerate(expected) if kind is None or e.kind == kind]
        return sum(i in self.found for i in pool), len(pool)

    @property
    def precision(self) -> float | None:
        total = self.true_pos + len(self.false_pos)
        return self.true_pos / total if total else None


def score_layer(name: str, findings: list[Finding], expected: list[Expected]) -> LayerScore:
    """Precision only counts medium/high findings: low ones (unused imports...) are
    real but not what the fixtures are annotated for."""
    found: set[int] = set()
    true_pos, false_pos = 0, []
    for f in findings:
        # A finding counts for the closest matching planted problem only, so one
        # finding on line 16 cannot also "detect" a different problem on line 15.
        candidates = [i for i, e in enumerate(expected) if e.matches(f)]
        hits = sorted(candidates, key=lambda i: abs(expected[i].line - f.line))[:1]
        found.update(hits)
        if f.rank >= SEVERITY_RANK["medium"]:
            if hits:
                true_pos += 1
            else:
                false_pos.append(f)
    return LayerScore(name, found, true_pos, false_pos)


def run_scoring(fixtures: Path, mode: str = "full") -> int:
    expected = load_expected(fixtures)
    target = ScanTarget(fixtures, expand([fixtures], fixtures))
    report = scan(target, mode=mode)

    layers = [score_layer(r.tool, r.findings, expected) for r in report.runs if r.status == "ok"]
    layers.append(score_layer(COMBINED, report.findings, expected))
    skipped = [f"{r.tool} ({r.status}: {r.detail})" for r in report.runs if r.status != "ok"]

    _print_matrix(expected, layers)
    _print_summary(expected, layers, report)
    if skipped:
        print("\nNot run: " + "; ".join(skipped))
    return 0


def _print_matrix(expected: list[Expected], layers: list[LayerScore]) -> None:
    names = [layer.name for layer in layers]
    width = max(len(n) for n in names) + 1
    print("Planted problem".ljust(58) + "".join(n[:width].rjust(width) for n in names))
    print("-" * (58 + width * len(names)))
    for kind in ("general", "ai"):
        print(f"[{kind}]")
        for i, e in enumerate(expected):
            if e.kind != kind:
                continue
            label = f"  {e.category:<24} {e.file}:{e.line}"
            row = "".join(("x" if i in layer.found else ".").rjust(width) for layer in layers)
            print(label[:58].ljust(58) + row)
    print()


def _print_summary(expected: list[Expected], layers: list[LayerScore], report) -> None:
    print(f"{'Layer':<10} {'recall (all)':>14} {'general':>10} {'ai':>8} {'precision':>10}")
    for layer in layers:
        all_found, all_total = layer.recall(expected)
        gen_found, gen_total = layer.recall(expected, "general")
        ai_found, ai_total = layer.recall(expected, "ai")
        precision = "-" if layer.precision is None else f"{layer.precision:.0%}"
        print(
            f"{layer.name:<10} {f'{all_found}/{all_total}':>8} {all_found / all_total:>5.0%}"
            f" {f'{gen_found}/{gen_total}':>10} {f'{ai_found}/{ai_total}':>8} {precision:>10}"
        )
    merged = report.raw_count - len(report.findings)
    print(f"\nDeduplication: {report.raw_count} raw findings -> {len(report.findings)} ({merged} merged)")
    combined = layers[-1]
    if combined.false_pos:
        print("\nFalse alarms (medium/high findings that match no planted problem):")
        for f in combined.false_pos:
            print(f"  {f.file}:{f.line}  {f.category}  [{f.source} {f.rule}]  {f.message[:70]}")
