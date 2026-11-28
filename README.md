# AI Code Auditor

A pre-commit and CI tool that finds technical debt and security problems in
AI-generated code. Bachelor's thesis project, Ksantini Mohamed Rafik.

Existing scanners cover general security and quality; the auditor runs them
together in one place, and adds checks for mistakes that are specific to
AI-generated code, which single-file scanners cannot see.

Two modes are planned: a **developer mode** that blocks high-severity problems
in a pre-commit hook or CI, and a **learning mode** that explains each finding
and how to fix it without blocking.

**What it does not do:** it does not try to decide whether code was written by
an AI. Code similarity cannot prove authorship, so the tool reports no
"AI-generated" score. Similarity search is used only to find functions that
duplicate logic already present in the same project.

## Status

Work in progress. Phases 1–4 are implemented; the AI-specific checks are next.

| Phase | What | Status |
|---|---|---|
| 1 | Skeleton, common finding format, planted-problem fixtures | done |
| 2 | Changed files → Ruff → report → git hook, scoring script | done |
| 3 | Runners for Ruff, ESLint, gitleaks, OSV.dev, jscpd, Semgrep; parallel runs; deduplication | done |
| 4 | Tree-sitter parser for Python and JavaScript | done |
| 5 | AI-specific checks: hallucinated or suspicious packages, placeholder and stub code, swallowed exceptions, deprecated APIs | next |
| 6 | Duplicate-logic detection inside the project (local code embeddings) | |
| 7 | SARIF output, GitHub Actions, config file, learning mode | |
| 8 | HTML report | |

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
               ├─ OSV.dev ───┼─► one Finding ──► duplicates ──► (phase 1-4;
               ├─ jscpd ─────┤   format                         SARIF and
               ├─ Semgrep ───┤                                  HTML in phase 7-8)
               ├─ AI checks ─┤  (phase 5, built on the Tree-sitter parser)
               └─ duplicates ┘  (phase 6, local embeddings)
```

| Folder | Contents |
|---|---|
| `auditor/finding.py` | The common `Finding` format and the category list |
| `auditor/runners/` | One file per external tool: run it, convert its output |
| `auditor/engine.py` | Runs tools in parallel, deduplicates, builds the report |
| `auditor/parsing/` | Tree-sitter extraction of imports, functions, calls, comments |
| `auditor/scoring.py` | Precision/recall per tool and combined, against `tests/fixtures` |
| `tests/fixtures/` | Fake projects with planted problems + `expected.json` answer key |

The keys and passwords in `tests/fixtures/` are fake values planted on purpose,
so the auditor has something to find. They are not real credentials.

**Fast vs full.** `--fast` (pre-commit) runs Ruff, ESLint, gitleaks and OSV.dev;
`--full` (CI) adds jscpd and Semgrep, which are too slow for every commit.

## Current results (`auditor score`, without gitleaks and Semgrep)

Existing tools find 19/24 planted general problems and **0/12 AI-specific
ones**. Closing that gap is the purpose of phase 5.
