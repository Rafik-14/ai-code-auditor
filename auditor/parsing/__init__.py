"""Parse Python and JavaScript into a language-independent structure.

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

_EXTRACTORS = {"python": PythonExtractor, "javascript": JavaScriptExtractor}


@functools.cache
def _parser(language: str) -> Parser:
    if language == "python":
        import tree_sitter_python as grammar
    elif language == "javascript":
        import tree_sitter_javascript as grammar
    else:
        raise ValueError(f"unsupported language: {language}")
    return Parser(Language(grammar.language()))


def parse_source(source: str, language: str, path: str = "<string>") -> ParseResult:
    tree = _parser(language).parse(source.encode("utf-8"))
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
        raise ValueError(f"not a Python or JavaScript file: {path}")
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
