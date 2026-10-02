import json
import subprocess
from pathlib import Path

import pytest

from auditor.cli import main
from auditor.scoring import Expected, load_expected, score_layer
from tests.test_engine import finding

FIXTURES = Path(__file__).parent / "fixtures"


def test_expected_json_points_at_real_lines():
    expected = load_expected(FIXTURES)
    assert len(expected) > 30
    assert {e.kind for e in expected} == {"general", "ai"}


def test_scoring_counts_a_finding_for_the_closest_problem_only():
    expected = [Expected("a.py", 15, "secret", "general", ""), Expected("a.py", 16, "secret", "general", "")]
    layer = score_layer("ruff", [finding("ruff", line=16)], expected)
    assert layer.found == {1}


def test_scan_blocks_on_high_severity(capsys, monkeypatch):
    monkeypatch.chdir(FIXTURES)
    code = main(["scan", "py_app/app.py", "--only", "ruff", "--format", "json"])
    report = json.loads(capsys.readouterr().out)
    assert code == 1
    assert report["summary"]["by_severity"]["high"] > 5
    assert {f["source"] for f in report["findings"]} == {"ruff"}


def test_scan_passes_clean_code(tmp_path, monkeypatch):
    (tmp_path / "ok.py").write_text("def add(a, b):\n    return a + b\n")
    monkeypatch.chdir(tmp_path)
    assert main(["scan", "ok.py", "--only", "ruff"]) == 0


def _git(cwd, *args):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path, monkeypatch):
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "user.email", "t@example.com")
    _git(tmp_path, "config", "user.name", "t")
    monkeypatch.chdir(tmp_path)
    return tmp_path


def test_scan_only_looks_at_staged_files(repo, capsys):
    (repo / "staged.py").write_text("x = eval('1')\n")
    (repo / "unstaged.py").write_text("y = eval('2')\n")
    _git(repo, "add", "staged.py")
    code = main(["scan", "--only", "ruff", "--format", "json"])
    report = json.loads(capsys.readouterr().out)
    assert code == 1
    assert report["files"] == ["staged.py"]


def test_install_hook(repo):
    assert main(["install-hook"]) == 0
    hook = repo / ".git" / "hooks" / "pre-commit"
    assert "auditor scan --fast" in hook.read_text()
    assert main(["install-hook"]) == 2  # refuses to overwrite without --force
