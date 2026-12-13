"""Deciding which files to scan and what kind of file each one is."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass
from pathlib import Path

LANGUAGE_BY_EXTENSION = {
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".tsx": "typescript",
}

MANIFEST_PATTERNS = ("requirements*.txt", "package.json")

# Folders that never contain the developer's own code.
SKIPPED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "__pycache__",
    "dist",
    "build",
    ".auditor_cache",
    ".ruff_cache",
    ".pytest_cache",
}


def language_of(path: str) -> str | None:
    return LANGUAGE_BY_EXTENSION.get(Path(path).suffix.lower())


def is_manifest(path: str) -> bool:
    name = Path(path).name
    return any(fnmatch.fnmatch(name, pattern) for pattern in MANIFEST_PATTERNS)


def is_skipped(path: str) -> bool:
    return any(part in SKIPPED_DIRS for part in Path(path).parts)


@dataclass
class ScanTarget:
    """The set of files one scan looks at."""

    root: Path  # paths below are relative to this folder
    files: list[str]  # forward-slash relative paths

    def absolute(self, rel: str) -> Path:
        return self.root / rel

    def by_language(self, language: str) -> list[str]:
        return [f for f in self.files if language_of(f) == language]

    def by_languages(self, *languages: str) -> list[str]:
        return [f for f in self.files if language_of(f) in languages]

    @property
    def manifests(self) -> list[str]:
        return [f for f in self.files if is_manifest(f)]


def normalise(paths: list[str], root: Path) -> list[str]:
    """Keep existing source files and manifests, as sorted relative paths."""
    kept = set()
    for p in paths:
        rel = Path(p).as_posix()
        if is_skipped(rel):
            continue
        if not (language_of(rel) or is_manifest(rel)):
            continue
        if not (root / rel).is_file():
            continue
        kept.add(rel)
    return sorted(kept)


def expand(paths: list[Path], root: Path) -> list[str]:
    """Turn user-given files and folders into relative file paths under `root`."""
    found: list[str] = []
    for p in paths:
        p = p.resolve()
        candidates = (x for x in p.rglob("*") if x.is_file()) if p.is_dir() else [p]
        for c in candidates:
            try:
                found.append(c.relative_to(root.resolve()).as_posix())
            except ValueError:
                continue  # outside the root folder
    return normalise(found, root)
