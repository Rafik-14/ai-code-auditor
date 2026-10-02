# AI Code Auditor

A pre-commit and CI tool that finds technical debt and security problems in
AI-generated code. Bachelor's thesis project, Ksantini Mohamed Rafik.

Existing scanners cover general security and quality; the auditor runs them
together in one place, and adds checks for mistakes that are specific to
AI-generated code, which single-file scanners cannot see.

## Status

| Phase | What | Status |
|---|---|---|
| 1 | Skeleton, common finding format, planted-problem fixtures | done |
| 2 | Changed files → Ruff → report → git hook, scoring script | done |
| 3 | Runners for Ruff, ESLint, gitleaks, OSV.dev, jscpd, Semgrep; parallel runs; deduplication | done |
| 4 | Tree-sitter parser for Python and JavaScript | done |
| 5 | AI checks: security regression, project conventions, claim mismatch, hallucinated packages/APIs | next |
| 6 | SARIF output, GitHub Actions, config file | |
| 7 | React dashboard | |
| 8 | Provenance / similarity check (optional) | |

## Setup

```bash
python -m venv .venv
.venv/Scripts/activate        # Windows; on Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"
npm install                   # ESLint and jscpd, found automatically by the auditor
```

Optional tools (skipped with a warning when missing):
- **gitleaks** (secrets): `winget install gitleaks` or a release from GitHub
- **Semgrep** (extra patterns, `--full` only): `pip install semgrep`

Check what is installed with `auditor tools`.

## Usage

```bash
auditor scan                  # staged files, fast tools (what the hook runs)
auditor scan --all --full     # every tracked file, every tool (CI)
auditor scan src/ -v          # specific paths, with fix advice
auditor scan --format json -o report.json
auditor install-hook          # block bad commits in this repository
auditor parse app.py          # what the parser extracts from a file
auditor score                 # detection results against the planted problems
```

High-severity problems block the commit (exit code 1); change this with
`--fail-on medium|low`. Skip the hook once with `git commit --no-verify`.

## How it works

```
changed files ─┬─ Ruff ──────┐
               ├─ ESLint ────┤
               ├─ gitleaks ──┤   convert to       merge        text / JSON
               ├─ OSV.dev ───┼─► one Finding ──► duplicates ──► (SARIF and
               ├─ jscpd ─────┤   format                         dashboard
               ├─ Semgrep ───┤                                  in phase 6-7)
               └─ AI checks ─┘  (phase 5, built on the Tree-sitter parser)
```

| Folder | Contents |
|---|---|
| `auditor/finding.py` | The common `Finding` format and the category list |
| `auditor/runners/` | One file per external tool: run it, convert its output |
| `auditor/engine.py` | Runs tools in parallel, deduplicates, builds the report |
| `auditor/parsing/` | Tree-sitter extraction of imports, functions, calls, comments |
| `auditor/scoring.py` | Precision/recall per tool and combined, against `tests/fixtures` |
| `tests/fixtures/` | Fake projects with planted problems + `expected.json` answer key |

**Fast vs full.** `--fast` (pre-commit) runs Ruff, ESLint, gitleaks and OSV.dev;
`--full` (CI) adds jscpd and Semgrep, which are too slow for every commit.

## Current results (`auditor score`, without gitleaks and Semgrep)

Existing tools find 19/24 planted general problems and **0/12 AI-specific
ones**. Closing that gap is the purpose of phase 5.
