"""TypeScript support: file detection, parsing and the ESLint runner."""

import shutil
from pathlib import Path

import pytest

from auditor.files import ScanTarget, language_of
from auditor.parsing import parse_source
from auditor.runners.eslint import EslintRunner, _config

TS = """
import type { User } from "./types";
import { z } from "zod";
import fs = require("fs");

/** Validates an e-mail address. */
export function validateEmail(email: string, strict?: boolean, ...rest: string[]): boolean {
  return true;
}

export const load = async (id: number = 1, { a, b }: Opts): Promise<User> => {
  const res = await fetch(`/api/${id}`, { method: "GET", cache: "no-store" });
  return res.json() as User;
};

abstract class Repo<T> {
  constructor(private readonly db: Db) {}
  abstract find(id: string): Promise<T>;
  @memo
  save(item: T): void { this.db.insert!(item); }
}

function over(x: string): string;
function over(x: any) { return x; }
"""


def test_typescript_extensions_are_detected():
    assert [language_of(p) for p in ("a.ts", "b.tsx", "c.mts", "d.cts", "e.js")] == [
        "typescript", "typescript", "typescript", "typescript", "javascript",
    ]  # fmt: skip


def test_typescript_imports():
    result = parse_source(TS, "typescript", "x.ts")
    assert not result.has_errors
    got = [(i.module, i.name, i.alias, i.kind) for i in result.imports]
    assert got == [("./types", "User", None, "import"), ("zod", "z", None, "import"), ("fs", None, "fs", "require")]


def test_typescript_functions_drop_types_from_parameters():
    by_name = {f.qualname: f for f in parse_source(TS, "typescript", "x.ts").functions}
    # Abstract method and overload signatures have no body, so they are not functions.
    assert set(by_name) == {"validateEmail", "load", "Repo.constructor", "Repo.save", "over"}
    assert by_name["validateEmail"].params == ["email", "strict", "...rest"]
    assert by_name["validateEmail"].docstring == "Validates an e-mail address."
    assert by_name["validateEmail"].returns[0].value == "true"
    assert by_name["load"].params == ["id", "{ a, b }"]
    assert by_name["load"].is_async
    assert by_name["Repo.constructor"].params == ["db"]
    assert by_name["Repo.save"].class_name == "Repo"
    assert by_name["Repo.save"].decorators == ["memo"]


def test_typescript_calls():
    calls = [(c.callee, c.arg_count, c.keywords) for c in parse_source(TS, "typescript", "x.ts").calls]
    assert ("fetch", 2, ["method", "cache"]) in calls
    assert ("this.db.insert", 1, []) in calls  # the non-null `!` is not part of the name


def test_tsx_uses_the_jsx_grammar():
    source = (
        "export default function Page({ name }: { name: string }) {\n"
        "  return <b onClick={() => go(name)}>{name}</b>;\n"
        "}"
    )
    result = parse_source(source, "typescript", "page.tsx")
    assert not result.has_errors
    assert result.functions[0].params == ["{ name }"]
    assert [c.callee for c in result.calls] == ["go"]


def test_eslint_config_has_a_typescript_block_only_when_the_parser_is_installed():
    assert "@typescript-eslint" not in _config(None)
    ts = _config(Path("/tools/node_modules"))
    assert 'createRequire("/tools/node_modules/")' in ts
    assert '"**/*.tsx"' in ts
    assert '"@typescript-eslint/no-unused-vars": "warn"' in ts


@pytest.mark.skipif(shutil.which("node") is None, reason="needs Node.js")
def test_eslint_reports_problems_in_typescript(tmp_path):
    (tmp_path / "app.ts").write_text(
        "export function run(input: string, unused: number): void {\n  eval(input);\n}\n", encoding="utf-8"
    )
    target = ScanTarget(root=tmp_path, files=["app.ts"])
    runner = EslintRunner()
    if not runner.is_available(target) or not runner.applies_to(target):
        pytest.skip("ESLint with typescript-eslint is not installed")
    found = {(f.line, f.rule, f.category) for f in runner.run(target)}
    assert (2, "no-eval", "code-injection") in found
    assert (1, "@typescript-eslint/no-unused-vars", "unused-code") in found
