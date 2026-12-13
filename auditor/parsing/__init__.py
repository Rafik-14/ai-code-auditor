"""Parse Python, JavaScript and TypeScript into a language-independent structure.

    result = parse_file(Path("app.py"))
    for fn in result.functions: ...

The AI checks (Phase 5) build on this: imports for hallucinated packages,
calls + keywords for hallucinated APIs, functions/returns/docstrings for stubs
and claim checks, and `parse_source` on old file versions for regressions.
"""

from __future__ import annotations

import functools
from pathlib import Path

from tree_sitter import Language, Parser

from auditor.files import language_of
from auditor.parsing.javascript import JavaScriptExtractor
from auditor.parsing.model import Call, Comment, Function, Import, ParseResult, Raise, Return
from auditor.parsing.python import PythonExtractor

# TypeScript uses the JavaScript extractor: its grammar extends the JavaScript one with the
# same node names, plus type annotations that the extractor simply walks past.
_EXTRACTORS = {"python": PythonExtractor, "javascript": JavaScriptExtractor, "typescript": JavaScriptExtractor}


@functools.cache
def _parser(grammar_name: str) -> Parser:
    if grammar_name == "python":
        import tree_sitter_python as grammar

        return Parser(Language(grammar.language()))
    if grammar_name == "javascript":
        import tree_sitter_javascript as grammar

        return Parser(Language(grammar.language()))
    if grammar_name in ("typescript", "tsx"):
        import tree_sitter_typescript as grammar

        # .tsx needs its own grammar: `<T>x` is a type cast in .ts but a JSX tag in .tsx.
        return Parser(Language(grammar.language_tsx() if grammar_name == "tsx" else grammar.language_typescript()))
    raise ValueError(f"unsupported language: {grammar_name}")


def parse_source(source: str, language: str, path: str = "<string>") -> ParseResult:
    grammar_name = "tsx" if language == "typescript" and path.lower().endswith(".tsx") else language
    tree = _parser(grammar_name).parse(source.encode("utf-8"))
    extractor = _EXTRACTORS[language]()
    extractor.walk(tree.root_node)
    return ParseResult(
        path=path,
        language=language,
        imports=extractor.imports,
        functions=extractor.functions,
        calls=extractor.calls,
        comments=extractor.comments,
        has_errors=tree.root_node.has_error,
        source=source,
        tree=tree,
    )


def parse_file(path: Path, display_path: str | None = None) -> ParseResult:
    language = language_of(str(path))
    if language is None:
        raise ValueError(f"not a Python, JavaScript or TypeScript file: {path}")
    source = path.read_text(encoding="utf-8", errors="replace")
    return parse_source(source, language, display_path or path.as_posix())


__all__ = [
    "Call",
    "Comment",
    "Function",
    "Import",
    "ParseResult",
    "Raise",
    "Return",
    "parse_file",
    "parse_source",
]
