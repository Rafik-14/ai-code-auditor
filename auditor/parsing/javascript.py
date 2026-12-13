"""JavaScript and TypeScript extractor (ES modules and CommonJS).

The TypeScript grammar reuses the JavaScript node names, so one extractor serves
both; the TypeScript-only shapes (typed parameters, `import x = require(...)`,
abstract classes, class-body decorators) are handled where they appear.
"""

from __future__ import annotations

from auditor.parsing.base import Extractor, end_line, line, text
from auditor.parsing.model import Call, Comment, Function, Import, Raise, Return

FUNCTION_TYPES = {
    "function_declaration",
    "generator_function_declaration",
    "function_expression",
    "function",  # older grammar versions
    "generator_function",
    "arrow_function",
    "method_definition",
}
# Wrappers between a function and the statement its JSDoc comment sits above.
_DECLARATION_WRAPPERS = {"variable_declarator", "lexical_declaration", "variable_declaration", "export_statement"}


class JavaScriptExtractor(Extractor):
    def enter(self, node):
        # is_named: the `function` keyword token shares its type name with the old function-expression node.
        if node.type in FUNCTION_TYPES and node.is_named:
            self._function(node)
            return None
        handler = getattr(self, f"_on_{node.type}", None)
        return handler(node) if handler else None

    # ---- imports ----------------------------------------------------------
    def _on_import_statement(self, node):
        require_clause = next((c for c in node.named_children if c.type == "import_require_clause"), None)
        if require_clause is not None:  # TypeScript: import fs = require("fs")
            module = _string_value(require_clause.child_by_field_name("source"))
            alias = next((text(c) for c in require_clause.named_children if c.type == "identifier"), None)
            self.imports.append(Import(module, None, alias, line(node), "require"))
            return False
        module = _string_value(node.child_by_field_name("source"))
        clause = next((c for c in node.children if c.type == "import_clause"), None)
        if clause is None:  # side-effect import: import "./polyfill"
            self.imports.append(Import(module, None, None, line(node), "import"))
            return False
        for part in clause.named_children:
            if part.type == "identifier":
                self.imports.append(Import(module, "default", text(part), line(node), "import"))
            elif part.type == "namespace_import":
                alias = next((text(c) for c in part.named_children if c.type == "identifier"), None)
                self.imports.append(Import(module, "*", alias, line(node), "import"))
            elif part.type == "named_imports":
                for spec in part.named_children:
                    if spec.type == "import_specifier":
                        alias = spec.child_by_field_name("alias")
                        name = text(spec.child_by_field_name("name"))
                        self.imports.append(Import(module, name, text(alias) if alias else None, line(node), "import"))
        return False

    def _record_require(self, node, target) -> None:
        """require("x") and import("x") are imports too."""
        args = node.child_by_field_name("arguments")
        first = args.named_children[0] if args is not None and args.named_children else None
        if first is None or first.type != "string":
            return  # require(variable) cannot be resolved statically
        module = _string_value(first)
        kind = "dynamic" if target.type == "import" else "require"
        declarator = node.parent if node.parent is not None and node.parent.type == "variable_declarator" else None
        pattern = declarator.child_by_field_name("name") if declarator else None
        if pattern is not None and pattern.type == "object_pattern":
            # const { readFile, writeFile: write } = require("fs")
            for prop in pattern.named_children:
                if prop.type == "shorthand_property_identifier_pattern":
                    self.imports.append(Import(module, text(prop), None, line(node), kind))
                elif prop.type == "pair_pattern":
                    key, value = prop.child_by_field_name("key"), prop.child_by_field_name("value")
                    self.imports.append(Import(module, text(key), text(value), line(node), kind))
        else:
            alias = text(pattern) if pattern is not None else None
            self.imports.append(Import(module, None, alias, line(node), kind))

    # ---- scopes -----------------------------------------------------------
    def _on_class_declaration(self, node):
        name = node.child_by_field_name("name")
        self.push_class(node, text(name) if name else "<class>")

    _on_class = _on_class_declaration
    _on_abstract_class_declaration = _on_class_declaration  # TypeScript

    def _function(self, node) -> None:
        name = _function_name(node)
        body = node.child_by_field_name("body")
        params_node = node.child_by_field_name("parameters") or node.child_by_field_name("parameter")
        fn = Function(
            name=name,
            qualname=self.qualname(name),
            line=line(node),
            end_line=end_line(node),
            params=_params(params_node),
            decorators=[text(d).lstrip("@").strip() for d in _decorators(node)],
            docstring=_jsdoc(node),
            is_async=any(c.type == "async" for c in node.children),
            class_name=self.current_class() if node.type == "method_definition" else None,
            body=text(body),
            node=node,
        )
        if node.type == "arrow_function" and body is not None and body.type != "statement_block":
            fn.returns.append(Return(line(body), text(body), implicit=True))
        self.push_function(node, fn)

    # ---- inside functions -------------------------------------------------
    def _on_return_statement(self, node):
        fn = self.current_function()
        if fn:
            value = node.named_children[0] if node.named_children else None
            fn.returns.append(Return(line(node), text(value) if value else None))

    def _on_throw_statement(self, node):
        fn = self.current_function()
        if fn:
            value = node.named_children[0] if node.named_children else None
            fn.raises.append(Raise(line(node), text(value) if value else None))

    def _on_call_expression(self, node):
        target = node.child_by_field_name("function")
        if target is not None and (target.type == "import" or text(target) == "require"):
            self._record_require(node, target)
        self._record_call(node, target, node.child_by_field_name("arguments"), is_new=False)

    def _on_new_expression(self, node):
        self._record_call(
            node, node.child_by_field_name("constructor"), node.child_by_field_name("arguments"), is_new=True
        )

    def _record_call(self, node, target, args, is_new: bool) -> None:
        if target is None:
            return
        if target.type == "non_null_expression" and target.named_children:  # TypeScript: obj.method!()
            target = target.named_children[0]
        receiver, name = None, text(target)
        if target.type == "member_expression":
            receiver = text(target.child_by_field_name("object"))
            name = text(target.child_by_field_name("property"))
        positional, keywords = 0, []
        for arg in args.named_children if args is not None else []:
            if arg.type == "comment":
                continue
            positional += 1
            if arg.type == "object":
                keywords += _object_keys(arg)
        fn = self.current_function()
        self.calls.append(
            Call(
                callee=text(target),
                name=name,
                receiver=receiver,
                line=line(node),
                arg_count=positional,
                keywords=keywords,
                function=fn.qualname if fn else None,
                is_new=is_new,
            )
        )

    def _on_comment(self, node):
        self.comments.append(Comment(line(node), text(node)))


def _string_value(node) -> str:
    if node is None:
        return ""
    return "".join(text(c) for c in node.named_children if c.type == "string_fragment")


def _function_name(node) -> str:
    named = node.child_by_field_name("name")
    if named is not None:
        return text(named)
    parent = node.parent
    if parent is None:
        return "<anonymous>"
    if parent.type == "variable_declarator":
        return text(parent.child_by_field_name("name"))
    if parent.type == "assignment_expression":
        return text(parent.child_by_field_name("left"))
    if parent.type == "pair":
        return text(parent.child_by_field_name("key"))
    if parent.type == "arguments" and parent.parent is not None:
        # app.get("/x", (req, res) => {...})  ->  "<callback:app.get>"
        callee = parent.parent.child_by_field_name("function")
        return f"<callback:{text(callee)}>" if callee is not None else "<callback>"
    return "<anonymous>"


def _params(node) -> list[str]:
    if node is None:
        return []
    if node.type == "identifier":  # x => x + 1
        return [text(node)]
    params = []
    for p in node.named_children:
        if p.type in ("required_parameter", "optional_parameter"):
            # TypeScript: `name: Type = default`; keep the name only, like the JavaScript forms below.
            p = p.child_by_field_name("pattern") or p
        if p.type == "identifier":
            params.append(text(p))
        elif p.type == "assignment_pattern":
            params.append(text(p.child_by_field_name("left")))
        elif p.type == "rest_pattern":
            params.append("..." + text(p.named_children[0]) if p.named_children else "...")
        elif p.type != "comment":
            params.append(text(p))  # destructuring patterns, kept as written
    return params


def _decorators(node) -> list:
    """Decorators on the function itself, or (TypeScript) just before it in the class body."""
    found = [d for d in node.children if d.type == "decorator"]
    before = []
    prev = node.prev_named_sibling
    while prev is not None and prev.type == "decorator":
        before.insert(0, prev)
        prev = prev.prev_named_sibling
    return before + found


def _object_keys(obj) -> list[str]:
    keys = []
    for prop in obj.named_children:
        if prop.type == "pair":
            keys.append(text(prop.child_by_field_name("key")).strip("'\""))
        elif prop.type == "shorthand_property_identifier":
            keys.append(text(prop))
    return keys


def _jsdoc(node) -> str | None:
    """The /** ... */ comment directly above the function's statement."""
    statement = node
    while statement.parent is not None and statement.parent.type in _DECLARATION_WRAPPERS:
        statement = statement.parent
    prev = statement.prev_named_sibling
    if prev is None or prev.type != "comment" or not text(prev).startswith("/**"):
        return None
    if prev.end_point[0] < statement.start_point[0] - 1:
        return None  # separated by a blank line: belongs to something else
    body = text(prev)[3:-2]
    cleaned = [ln.strip().lstrip("*").strip() for ln in body.splitlines()]
    return "\n".join(ln for ln in cleaned if ln) or None
