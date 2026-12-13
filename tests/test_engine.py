from auditor.dedup import deduplicate
from auditor.finding import Finding
from auditor.runners.osv import Dependency, OsvRunner, parse_package_json, parse_requirements, summarise_vuln
from auditor.runners.ruff import classify


def finding(source, line=3, category="secret", severity="high", rule="r"):
    return Finding(file="a.py", line=line, rule=rule, category=category, severity=severity, source=source, message="m")


def test_deduplicate_merges_same_problem_from_different_tools():
    merged = deduplicate([finding("ruff", severity="medium"), finding("gitleaks"), finding("ruff", line=9)])
    assert len(merged) == 2
    top = next(f for f in merged if f.line == 3)
    assert top.source == "gitleaks"  # the more severe report wins
    assert top.also_reported_by == ["ruff"]


def test_deduplicate_keeps_different_other_rules_apart():
    merged = deduplicate([finding("ruff", category="other", rule="S1"), finding("ruff", category="other", rule="S2")])
    assert len(merged) == 2


def test_ruff_classification():
    assert classify("S307") == ("code-injection", "high")
    assert classify("T201") == ("debug-output", "low")
    assert classify("B006")[0] == "bug"
    assert classify("S999") == ("other", "medium")


def test_parse_requirements_only_exact_pins():
    deps = parse_requirements("flask>=3\nrequests==2.19.0  # old\nPyYAML[extra]==5.3\n-r other.txt\n", "req.txt")
    assert [(d.name, d.version, d.line) for d in deps] == [("requests", "2.19.0", 2), ("PyYAML", "5.3", 3)]


def test_parse_package_json():
    text = (
        '{\n "dependencies": {\n  "lodash": "^4.17.15",\n  "x": "latest"\n },\n'
        ' "devDependencies": {"jest": "~29.1.0"}\n}'
    )
    deps = parse_package_json(text, "package.json")
    assert [(d.name, d.version, d.line) for d in deps] == [("lodash", "4.17.15", 3), ("jest", "29.1.0", 6)]


def test_osv_groups_vulnerabilities_per_package():
    raw = {
        "id": "GHSA-1",
        "aliases": ["CVE-2020-1"],
        "summary": "Bad thing",
        "database_specific": {"severity": "HIGH"},
        "affected": [
            {"package": {"name": "lodash"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}
        ],
    }
    vulns = [summarise_vuln(raw, "lodash"), {**summarise_vuln(raw, "lodash"), "id": "PYSEC-1"}]
    f = OsvRunner()._finding(Dependency("npm", "lodash", "4.17.15", "package.json", 3), vulns)
    assert f.severity == "high"
    assert "a known vulnerability (CVE-2020-1)" in f.message  # same CVE under two ids counts once
    assert f.fix == "Upgrade lodash to 4.17.21 or later."


def test_semgrep_classification_puts_weak_hash_before_secret():
    from auditor.runners.semgrep import classify as semgrep_classify

    assert semgrep_classify("python.lang.security.audit.md5-used-as-password.md5-used-as-password") == "weak-crypto"
    assert semgrep_classify("javascript.express.security.code-string-concat.code-string-concat") == "code-injection"
    assert semgrep_classify("generic.secrets.security.detected-generic-secret") == "secret"
