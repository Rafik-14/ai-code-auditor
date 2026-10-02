"""Tree walking shared by the language extractors."""

from __future__ import annotations

from auditor.parsing.model import Call, Comment, Function, Import


def text(node) -> str:
    return node.text.decode("utf-8", errors="replace") if node is not None else ""


def line(node) -> int:
    return node.start_point[0] + 1


def end_line(node) -> int:
    return node.end_point[0] + 1


class Extractor:
    """Walks the syntax tree once and collects imports, functions, calls and comments.

    Subclasses implement `enter` (return False to skip a node's children) and
    may push scopes with `push_class` / `push_function`; scopes are popped
    automatically when the walk leaves the node that pushed them.
    """

    def __init__(self) -> None:
        self.imports: list[Import] = []
        self.functions: list[Function] = []
        self.calls: list[Call] = []
        self.comments: list[Comment] = []
        # (node id, name, Function or None for classes)
        self._scopes: list[tuple[int, str, Function | None]] = []

    # ---- scopes -----------------------------------------------------------
    def push_class(self, node, name: str) -> None:
        self._scopes.append((node.id, name, None))

    def push_function(self, node, fn: Function) -> None:
        self.functions.append(fn)
        self._scopes.append((node.id, fn.name, fn))

    def current_function(self) -> Function | None:
        for _, _, fn in reversed(self._scopes):
            if fn is not None:
                return fn
        return None

    def current_class(self) -> str | None:
        """The class directly enclosing the current position (methods only, not nested functions)."""
        if self._scopes and self._scopes[-1][2] is None:
            return self._scopes[-1][1]
        return None

    def qualname(self, name: str) -> str:
        return ".".join([s[1] for s in self._scopes] + [name])

    # ---- walking ----------------------------------------------------------
    def walk(self, root) -> None:
        # Iterative, so deeply nested generated code cannot hit Python's recursion limit.
        stack = [(root, False)]
        while stack:
            node, leaving = stack.pop()
            if leaving:
                if self._scopes and self._scopes[-1][0] == node.id:
                    self._scopes.pop()
                continue
            descend = self.enter(node)
            stack.append((node, True))
            if descend is not False:
                stack.extend((child, False) for child in reversed(node.children))

    def enter(self, node) -> bool | None:
        raise NotImplementedError
