"""OSV.dev: known vulnerabilities in pinned dependencies.

Reads requirements*.txt and package.json from the scan target and asks the free
OSV.dev API about every pinned package version. Answers are cached for a day.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from auditor.cache import JsonCache
from auditor.files import ScanTarget
from auditor.finding import SEVERITY_RANK, Finding
from auditor.finding import Category as C
from auditor.runners.base import Runner

API = "https://api.osv.dev/v1"
TIMEOUT = 10  # seconds per request


@dataclass
class Dependency:
    ecosystem: str  # "PyPI" or "npm"
    name: str
    version: str
    file: str
    line: int

    @property
    def key(self) -> str:
        return f"{self.ecosystem}:{self.name.lower()}:{self.version}"


# ---- manifest parsing -----------------------------------------------------

_REQ_PIN = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9.+!_-]+)")


def parse_requirements(text: str, file: str) -> list[Dependency]:
    """Only exact pins (`name==1.2.3`) can be checked; ranges are skipped."""
    deps = []
    for number, line in enumerate(text.splitlines(), start=1):
        match = _REQ_PIN.match(line.split("#", 1)[0])
        if match:
            deps.append(Dependency("PyPI", match.group(1), match.group(2), file, number))
    return deps


_NPM_VERSION = re.compile(r"^[\^~=v]*(\d+\.\d+\.\d+[0-9A-Za-z.+-]*)$")


def parse_package_json(text: str, file: str) -> list[Dependency]:
    """`^1.2.3` / `~1.2.3` are treated as 1.2.3 (the lowest version the range allows)."""
    try:
        data = json.loads(text)
    except ValueError:
        return []
    lines = text.splitlines()
    deps = []
    for section in ("dependencies", "devDependencies"):
        for name, spec in (data.get(section) or {}).items():
            match = _NPM_VERSION.match(str(spec).strip())
            if not match:
                continue  # "*", "latest", git URLs, complex ranges
            deps.append(Dependency("npm", name, match.group(1), file, _line_of(lines, f'"{name}"')))
    return deps


def _version_key(version: str) -> tuple:
    """Rough ordering for version strings: "1.2.10" > "1.2.9"."""
    return tuple(int(p) if p.isdigit() else -1 for p in re.split(r"[.+-]", version))


def _line_of(lines: list[str], needle: str) -> int:
    for number, line in enumerate(lines, start=1):
        if needle in line:
            return number
    return 1


def read_dependencies(target: ScanTarget) -> list[Dependency]:
    deps = []
    for rel in target.manifests:
        text = target.absolute(rel).read_text(encoding="utf-8", errors="replace")
        if Path(rel).name == "package.json":
            deps += parse_package_json(text, rel)
        else:
            deps += parse_requirements(text, rel)
    return deps


# ---- OSV API ---------------------------------------------------------------


def _post(url: str, body: dict) -> dict:
    request = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
        return json.load(response)


def _get(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=TIMEOUT) as response:
        return json.load(response)


def summarise_vuln(vuln: dict, package: str) -> dict:
    """Keep only what a finding needs from an OSV record."""
    raw = str((vuln.get("database_specific") or {}).get("severity", "")).upper()
    severity = {"CRITICAL": "high", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}.get(
        raw, "medium"
    )
    fixed = []
    for affected in vuln.get("affected", []):
        if (affected.get("package") or {}).get("name", "").lower() != package.lower():
            continue
        for rng in affected.get("ranges", []):
            fixed += [e["fixed"] for e in rng.get("events", []) if "fixed" in e]
    aliases = [a for a in vuln.get("aliases", []) if a.startswith("CVE-")]
    return {
        "id": vuln["id"],
        "cve": aliases[0] if aliases else None,
        "summary": vuln.get("summary") or vuln.get("details", "")[:160],
        "severity": severity,
        "fixed": sorted(set(fixed)),
    }


class OsvRunner(Runner):
    name = "osv"
    fast = True

    def is_available(self, target: ScanTarget) -> bool:
        return True  # plain HTTPS, no install needed

    def applies_to(self, target: ScanTarget) -> bool:
        return bool(target.manifests)

    def run(self, target: ScanTarget) -> list[Finding]:
        deps = read_dependencies(target)
        cache = JsonCache(target.root, "osv")
        try:
            vulns_by_dep = self._lookup(deps, cache)
        finally:
            cache.save()

        return [self._finding(dep, vulns) for dep in deps if (vulns := vulns_by_dep.get(dep.key))]

    def _finding(self, dep: Dependency, vulns: list[dict]) -> Finding:
        """One finding per package (not per vulnerability), led by the worst one."""
        vulns = sorted(vulns, key=lambda v: -SEVERITY_RANK[v["severity"]])
        worst = vulns[0]
        labels = list(dict.fromkeys(v["cve"] or v["id"] for v in vulns))  # same CVE can appear under several ids
        shown = ", ".join(labels[:3]) + (f" +{len(labels) - 3} more" if len(labels) > 3 else "")
        count = f"{len(labels)} known vulnerabilities" if len(labels) > 1 else "a known vulnerability"
        summary = worst["summary"] if len(worst["summary"]) <= 90 else worst["summary"][:87] + "..."
        # Upgrading to the highest "fixed" version clears every listed vulnerability.
        fixed = sorted({v for vuln in vulns for v in vuln["fixed"]}, key=_version_key)
        newer = [v for v in fixed if _version_key(v) > _version_key(dep.version)]
        fix = (
            f"Upgrade {dep.name} to {newer[-1]} or later."
            if newer
            else "Upgrade to a version without these vulnerabilities."
        )
        return Finding(
            file=dep.file,
            line=dep.line,
            rule=worst["id"],
            category=C.VULNERABLE_DEPENDENCY,
            severity=worst["severity"],
            source=self.name,
            message=f"{dep.name} {dep.version} has {count} ({shown}). Worst: {summary}",
            fix=fix,
        )

    def _lookup(self, deps: list[Dependency], cache: JsonCache) -> dict[str, list[dict]]:
        result: dict[str, list[dict]] = {}
        missing = []
        for dep in {d.key: d for d in deps}.values():
            cached = cache.get(dep.key)
            if cached is None:
                missing.append(dep)
            else:
                result[dep.key] = cached
        if not missing:
            return result

        queries = [{"package": {"name": d.name, "ecosystem": d.ecosystem}, "version": d.version} for d in missing]
        try:
            # One batch request finds which packages have vulnerabilities (ids only)...
            batch = _post(f"{API}/querybatch", {"queries": queries})
            ids_per_dep = {
                dep.key: [v["id"] for v in (answer.get("vulns") or [])]
                for dep, answer in zip(missing, batch.get("results", []), strict=True)
            }
            # ...then the details of each vulnerability are fetched in parallel.
            all_ids = sorted({i for ids in ids_per_dep.values() for i in ids})
            with ThreadPoolExecutor(max_workers=8) as pool:
                details = dict(zip(all_ids, pool.map(lambda i: _get(f"{API}/vulns/{i}"), all_ids), strict=True))
        except (urllib.error.URLError, TimeoutError) as exc:
            raise RuntimeError(f"OSV.dev unreachable: {exc}") from exc

        for dep in missing:
            vulns = [summarise_vuln(details[i], dep.name) for i in ids_per_dep.get(dep.key, [])]
            cache.set(dep.key, vulns)
            result[dep.key] = vulns
        return result
