"""Python extractor."""

from __future__ import annotations

from auditor.parsing.base import Extractor, end_line, line, text
from auditor.parsing.model import Call, Comment, Function, Import, Raise, Return


class PythonExtractor(Extractor):
    def enter(self, node):
        handler = getattr(self, f"_on_{node.type}", None)
        if handler:
            return handler(node)
        return None

    # ---- imports ----------------------------------------------------------
    def _on_import_statement(self, node):
        for item in node.children_by_field_name("name"):
            module, alias = _name_and_alias(item)
            self.imports.append(Import(module, None, alias, line(node), "import"))
        return False

    def _on_import_from_statement(self, node):
        module = text(node.child_by_field_name("module_name"))
        names = node.children_by_field_name("name")
        if any(c.type == "wildcard_import" for c in node.children):
            self.imports.append(Import(module, "*", None, line(node), "from"))
        for item in names:
            name, alias = _name_and_alias(item)
            self.imports.append(Import(module, name, alias, line(node), "from"))
        return False

    # ---- scopes -----------------------------------------------------------
    def _on_class_definition(self, node):
        self.push_class(node, text(node.child_by_field_name("name")))

    def _on_function_definition(self, node):
        name = text(node.child_by_field_name("name"))
        decorators = []
        if node.parent is not None and node.parent.type == "decorated_definition":
            decorators = [text(d).lstrip("@").strip() for d in node.parent.children if d.type == "decorator"]
        body = node.child_by_field_name("body")
        fn = Function(
            name=name,
            qualname=self.qualname(name),
            line=line(node.parent if decorators else node),
            end_line=end_line(node),
            params=_params(node.child_by_field_name("parameters")),
            decorators=decorators,
            docstring=_docstring(body),
            is_async=any(c.type == "async" for c in node.children),
            class_name=self.current_class(),
            body=text(body),
            node=node,
        )
        self.push_function(node, fn)

    # ---- inside functions -------------------------------------------------
    def _on_return_statement(self, node):
        fn = self.current_function()
        if fn:
            value = node.named_children[0] if node.named_children else None
            fn.returns.append(Return(line(node), text(value) if value else None))

    def _on_raise_statement(self, node):
        fn = self.current_function()
        if fn:
            value = node.named_children[0] if node.named_children else None
            fn.raises.append(Raise(line(node), text(value) if value else None))

    def _on_call(self, node):
        target = node.child_by_field_name("function")
        args = node.child_by_field_name("arguments")
        receiver, name = None, text(target)
        if target.type == "attribute":
            receiver = text(target.child_by_field_name("object"))
            name = text(target.child_by_field_name("attribute"))
        keywords, positional = [], 0
        if args is not None and args.type == "argument_list":
            for arg in args.named_children:
                if arg.type == "keyword_argument":
                    keywords.append(text(arg.child_by_field_name("name")))
                elif arg.type not in ("comment", "dictionary_splat"):
                    positional += 1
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
            )
        )

    def _on_comment(self, node):
        self.comments.append(Comment(line(node), text(node)))


def _name_and_alias(item) -> tuple[str, str | None]:
    if item.type == "aliased_import":
        return text(item.child_by_field_name("name")), text(item.child_by_field_name("alias"))
    return text(item), None


def _params(node) -> list[str]:
    params = []
    for p in node.named_children if node is not None else []:
        if p.type == "identifier":
            params.append(text(p))
        elif p.type in ("default_parameter", "typed_default_parameter"):
            params.append(text(p.child_by_field_name("name")))
        elif p.type == "typed_parameter":
            inner = p.named_children[0]
            params.append(_splat(inner) if "splat" in inner.type else text(inner))
        elif p.type in ("list_splat_pattern", "dictionary_splat_pattern"):
            params.append(_splat(p))
    return params


def _splat(node) -> str:
    prefix = "**" if node.type == "dictionary_splat_pattern" else "*"
    return prefix + text(node.named_children[0])


def _docstring(body) -> str | None:
    if body is None or not body.named_children:
        return None
    first = body.named_children[0]
    if first.type != "expression_statement" or not first.named_children:
        return None
    string = first.named_children[0]
    if string.type != "string":
        return None
    return "".join(text(c) for c in string.named_children if c.type == "string_content").strip()
