"""A tiny JSON file cache for answers from online services (OSV, PyPI, npm).

Commits must stay fast, so the same question is never asked twice within the
time limit. The cache lives in `<project>/.auditor_cache/` (add it to .gitignore).
"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

CACHE_DIR = ".auditor_cache"


class JsonCache:
    def __init__(self, root: Path, name: str, max_age_seconds: float = 24 * 3600):
        self.path = root / CACHE_DIR / f"{name}.json"
        self.max_age = max_age_seconds
        self._lock = threading.Lock()
        self._data: dict = {}
        if self.path.is_file():
            try:
                self._data = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                self._data = {}  # a corrupt cache is just an empty cache

    def get(self, key: str):
        entry = self._data.get(key)
        if entry is None or time.time() - entry["at"] > self.max_age:
            return None
        return entry["value"]

    def set(self, key: str, value) -> None:
        with self._lock:
            self._data[key] = {"at": time.time(), "value": value}

    def save(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps(self._data), encoding="utf-8")
        except OSError:
            pass  # caching is an optimisation; never fail a scan because of it
