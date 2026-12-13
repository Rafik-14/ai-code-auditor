"""What the parser extracts from a file. Language-independent, so every AI
check works the same way on Python, JavaScript and TypeScript."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Import:
    module: str  # "os.path", "./utils", "lodash"
    name: str | None  # imported name for `from m import name` / `import {name} from "m"`; "*" for wildcards
    alias: str | None  # local name when renamed (`as x`), or the variable a require() is assigned to
    line: int
    kind: str  # "import", "from", "require", "dynamic"

    @property
    def is_relative(self) -> bool:
        """Imports of the project's own files, which never exist on PyPI/npm."""
        return self.module.startswith(".") or self.module.startswith("/")

    @property
    def top_level_package(self) -> str:
        """The installable package name: "os" for "os.path", "@scope/pkg" for "@scope/pkg/sub"."""
        if self.module.startswith("@"):
            return "/".join(self.module.split("/")[:2])
        return self.module.replace("/", ".").split(".")[0]


@dataclass
class Return:
    line: int
    value: str | None  # source text of the returned expression; None for a bare `return`
    implicit: bool = False  # arrow function with an expression body: `x => x + 1`


@dataclass
class Raise:
    line: int
    value: str | None  # `raise ValueError("x")` -> 'ValueError("x")'; JS `throw` too


@dataclass
class Function:
    name: str
    qualname: str  # includes enclosing classes/functions: "UserService.save"
    line: int
    end_line: int
    params: list[str]
    decorators: list[str]  # without the "@": 'app.route("/x")'
    docstring: str | None  # Python docstring, or the JSDoc comment above a JS function
    is_async: bool
    class_name: str | None
    returns: list[Return] = field(default_factory=list)
    raises: list[Raise] = field(default_factory=list)
    body: str = ""
    node: Any = field(default=None, repr=False, compare=False)  # tree-sitter node, for deeper checks


@dataclass
class Call:
    callee: str  # full text of what is called: "requests.get", "eval", "this.db.query"
    name: str  # last part: "get"
    receiver: str | None  # everything before the last dot: "requests"; None for plain calls
    line: int
    arg_count: int  # positional arguments
    # Python: keyword argument names. JavaScript: keys of object-literal
    # arguments, e.g. fetch(url, {retries: 3}) -> ["retries"].
    keywords: list[str]
    function: str | None  # qualname of the enclosing function; None at module level
    is_new: bool = False  # JS `new Buffer(x)`


@dataclass
class Comment:
    line: int
    text: str


@dataclass
class ParseResult:
    path: str
    language: str
    imports: list[Import]
    functions: list[Function]
    calls: list[Call]
    comments: list[Comment]
    has_errors: bool  # the file has syntax errors; extraction is best-effort
    source: str = field(default="", repr=False)
    tree: Any = field(default=None, repr=False, compare=False)

    def function_at(self, line: int) -> Function | None:
        """The innermost function containing `line`."""
        matches = [f for f in self.functions if f.line <= line <= f.end_line]
        return min(matches, key=lambda f: f.end_line - f.line) if matches else None

    def to_dict(self) -> dict:
        def fn(f: Function) -> dict:
            return {
                "name": f.name,
                "qualname": f.qualname,
                "lines": [f.line, f.end_line],
                "params": f.params,
                "decorators": f.decorators,
                "docstring": f.docstring,
                "is_async": f.is_async,
                "returns": [r.__dict__ for r in f.returns],
                "raises": [r.__dict__ for r in f.raises],
            }

        return {
            "path": self.path,
            "language": self.language,
            "has_errors": self.has_errors,
            "imports": [i.__dict__ for i in self.imports],
            "functions": [fn(f) for f in self.functions],
            "calls": [c.__dict__ for c in self.calls],
            "comments": [c.__dict__ for c in self.comments],
        }
