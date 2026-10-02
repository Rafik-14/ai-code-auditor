"""Merging findings that different tools report for the same problem."""

from __future__ import annotations

from auditor.finding import Category, Finding


def _key(f: Finding) -> tuple:
    # "other" is a catch-all, so two "other" findings are only the same problem
    # when they also come from the same rule.
    extra = f.rule if f.category == Category.OTHER else ""
    return (f.file, f.line, f.category, extra)


def deduplicate(findings: list[Finding]) -> list[Finding]:
    """Same file + line + category = same problem.

    The most severe finding is kept, and the other tools are listed in
    `also_reported_by`, so the report shows one problem confirmed by several tools.
    """
    groups: dict[tuple, list[Finding]] = {}
    for f in findings:
        groups.setdefault(_key(f), []).append(f)

    merged = []
    for group in groups.values():
        group.sort(key=lambda f: -f.rank)
        keep = group[0]
        others = sorted({f.source for f in group[1:]} - {keep.source})
        keep.also_reported_by = sorted(set(keep.also_reported_by) | set(others))
        merged.append(keep)
    return merged
