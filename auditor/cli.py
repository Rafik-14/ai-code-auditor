"""Command-line interface.

auditor scan                  scan staged files (what the pre-commit hook runs)
auditor scan --all            scan every tracked file in the repository
auditor scan src/ app.py      scan specific files or folders
auditor parse app.py          show what the parser extracts from a file
auditor score                 measure detection against the planted test problems
auditor tools                 show which external tools are installed
auditor install-hook          install a git pre-commit hook in this repository
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from auditor import __version__, git
from auditor.files import ScanTarget, expand, normalise
from auditor.finding import SEVERITIES

EXIT_OK, EXIT_BLOCKED, EXIT_USAGE = 0, 1, 2


def main(argv: list[str] | None = None) -> int:
    # Windows consoles default to a legacy code page; make output UTF-8 everywhere.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")

    parser = _build_parser()
    args = parser.parse_args(argv)
    if not hasattr(args, "func"):
        parser.print_help()
        return EXIT_USAGE
    return args.func(args)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="auditor", description="Audit AI-generated code before it is committed.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers()

    scan = sub.add_parser("scan", help="scan files for problems")
    scan.add_argument("paths", nargs="*", type=Path, help="files or folders (default: staged files)")
    scan.add_argument("--all", action="store_true", help="scan every tracked file instead of staged files")
    mode = scan.add_mutually_exclusive_group()
    mode.add_argument("--fast", dest="mode", action="store_const", const="fast", help="pre-commit tools only (default)")
    mode.add_argument("--full", dest="mode", action="store_const", const="full", help="all tools, for CI")
    scan.set_defaults(mode="fast")
    scan.add_argument("--only", help="comma-separated tool names to run, e.g. ruff,gitleaks")
    scan.add_argument("--format", choices=("text", "json"), default="text")
    scan.add_argument("--output", "-o", type=Path, help="write the report to a file instead of the terminal")
    scan.add_argument("--fail-on", choices=SEVERITIES, default="high", help="block when a problem this severe is found")
    scan.add_argument("--verbose", "-v", action="store_true", help="show how to fix each problem")
    scan.set_defaults(func=cmd_scan)

    parse = sub.add_parser("parse", help="print what the parser extracts from a file")
    parse.add_argument("file", type=Path)
    parse.add_argument("--json", action="store_true")
    parse.set_defaults(func=cmd_parse)

    score = sub.add_parser("score", help="measure detection against planted problems")
    score.add_argument("--fixtures", type=Path, default=None, help="fixtures folder (default: tests/fixtures)")
    score.add_argument("--full", dest="mode", action="store_const", const="full", default="full")
    score.add_argument("--fast", dest="mode", action="store_const", const="fast")
    score.set_defaults(func=cmd_score)

    tools = sub.add_parser("tools", help="show which external tools are installed")
    tools.set_defaults(func=cmd_tools)

    hook = sub.add_parser("install-hook", help="install a git pre-commit hook in the current repository")
    hook.add_argument("--force", action="store_true", help="overwrite an existing pre-commit hook")
    hook.set_defaults(func=cmd_install_hook)
    return parser


# ---- scan --------------------------------------------------------------------


def resolve_target(paths: list[Path], scan_all: bool) -> ScanTarget:
    cwd = Path.cwd()
    root = git.repo_root(cwd)
    if paths:
        base = root or cwd
        return ScanTarget(base, expand(paths, base))
    if root is None:
        raise SystemExit("Not inside a git repository: pass files or folders to scan.")
    files = git.tracked_files(root) if scan_all else git.staged_files(root)
    return ScanTarget(root, normalise(files, root))


def cmd_scan(args) -> int:
    from auditor.engine import scan
    from auditor.report import text

    target = resolve_target(args.paths, args.all)
    if not target.files:
        print("auditor: nothing to scan.", file=sys.stderr)
        return EXIT_OK

    only = {t.strip() for t in args.only.split(",")} if args.only else None
    report = scan(target, mode=args.mode, only=only)

    if args.format == "json":
        output = json.dumps(report.to_dict(), indent=2)
    else:
        output = text.render(report, verbose=args.verbose, stream=sys.stdout if not args.output else None)
    if args.output:
        args.output.write_text(output, encoding="utf-8")
        print(f"auditor: report written to {args.output}", file=sys.stderr)
    else:
        print(output, flush=True)  # before the "blocked" message on stderr

    blocking = report.worst_at_least(args.fail_on)
    if blocking:
        print(f"\nauditor: blocked: {len(blocking)} problem(s) at '{args.fail_on}' severity or above.", file=sys.stderr)
        return EXIT_BLOCKED
    return EXIT_OK


# ---- parse -------------------------------------------------------------------


def cmd_parse(args) -> int:
    from auditor.parsing import parse_file

    result = parse_file(args.file)
    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
        return EXIT_OK

    def short(value: str | None, width: int = 60) -> str:
        value = (value or "").replace("\n", " ")
        return value if len(value) <= width else value[: width - 3] + "..."

    print(f"{result.path} ({result.language}){'  [has syntax errors]' if result.has_errors else ''}\n")
    print("Imports:")
    for i in result.imports:
        what = f"{i.module}" + (f" -> {i.name}" if i.name else "") + (f" as {i.alias}" if i.alias else "")
        print(f"  {i.line:>4}  {what}  ({i.kind})")
    print("\nFunctions:")
    for f in result.functions:
        flags = " ".join(filter(None, ["async" if f.is_async else "", *(f"@{d}" for d in f.decorators)]))
        print(f"  {f.line:>4}-{f.end_line:<4} {f.qualname}({', '.join(f.params)})  {flags}")
        if f.docstring:
            print(f"             doc: {short(f.docstring)}")
        for r in f.returns:
            print(f"             return@{r.line}: {short(r.value) or '(nothing)'}")
        for r in f.raises:
            print(f"             raise@{r.line}: {short(r.value) or '(re-raise)'}")
    print("\nCalls:")
    for c in result.calls:
        extra = f" keywords={c.keywords}" if c.keywords else ""
        print(f"  {c.line:>4}  {'new ' if c.is_new else ''}{c.callee}(){extra}  in {c.function or '<module>'}")
    print("\nComments:")
    for c in result.comments:
        print(f"  {c.line:>4}  {short(c.text, 70)}")
    return EXIT_OK


# ---- score / tools / hook ----------------------------------------------------


def cmd_score(args) -> int:
    from auditor.scoring import run_scoring

    fixtures = args.fixtures or Path(__file__).resolve().parents[1] / "tests" / "fixtures"
    return run_scoring(fixtures, mode=args.mode)


def cmd_tools(args) -> int:
    from auditor.runners import ALL_RUNNERS

    target = ScanTarget(git.repo_root(Path.cwd()) or Path.cwd(), [])
    for cls in ALL_RUNNERS:
        runner = cls()
        ok = runner.is_available(target)
        mode = "fast+full" if runner.fast else "full only"
        hint = "" if ok else f"  -> {runner.install_hint()}"
        print(f"  {runner.name:<9} {'installed' if ok else 'MISSING':<10} ({mode}){hint}")
    return EXIT_OK


HOOK_SCRIPT = """#!/bin/sh
# Installed by ai-code-auditor. Skip once with: git commit --no-verify
exec "{python}" -m auditor scan --fast
"""


def cmd_install_hook(args) -> int:
    root = git.repo_root(Path.cwd())
    if root is None:
        print("auditor: not inside a git repository.", file=sys.stderr)
        return EXIT_USAGE
    hook = git.hooks_dir(root) / "pre-commit"
    if hook.exists() and not args.force:
        print(f"auditor: {hook} already exists. Use --force to replace it.", file=sys.stderr)
        return EXIT_USAGE
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text(HOOK_SCRIPT.format(python=Path(sys.executable).as_posix()), encoding="utf-8", newline="\n")
    hook.chmod(0o755)
    print(f"auditor: pre-commit hook installed at {hook}")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
