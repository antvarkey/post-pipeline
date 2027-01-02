"""Parse Python, Go and Java into one small tree that `resolve.py` can follow names through.

Needs the `parser` extra (tree-sitter). Without it the scanner falls back to text patterns.
"""
from __future__ import annotations

import functools
import re
from dataclasses import dataclass, field
from pathlib import Path

LANGUAGES = {".py": "python", ".go": "go", ".java": "java"}


@functools.lru_cache(maxsize=None)
def _parser(language: str):
    import importlib

    from tree_sitter import Language, Parser
    return Parser(Language(importlib.import_module(f"tree_sitter_{language}").language()))


def available() -> bool:
    try:
        return all(_parser(name) for name in LANGUAGES.values())
    except ImportError:
        return False


@dataclass(eq=False)
class Node:
    """kind: string, name, member, call, assign, pair, compare, message, function, class, return, type or group.

    `text` is the string's content, the name, or the member after the dot. `target` is what a member is taken
    from or a call is made on. `kids` are arguments, values or statements in source order.
    """
    kind: str
    line: int
    text: str = ""
    target: "Node | None" = None
    kids: list["Node"] = field(default_factory=list)


@dataclass(eq=False)
class Function:
    name: str
    owner: str                                # class, or Go receiver type
    params: dict[str, str]                    # name -> declared type
    body: Node
    parent: "Function | None" = None
    assigned: dict[str, list[Node]] = field(default_factory=dict)
    returns: list[Node] = field(default_factory=list)


@dataclass(eq=False)
class Module:
    path: Path
    language: str
    text: str
    package: str = ""
    imports: dict[str, str] = field(default_factory=dict)      # local name -> full name
    wildcards: list[str] = field(default_factory=list)
    functions: dict[str, list[Function]] = field(default_factory=dict)
    assigned: dict[str, list[Node]] = field(default_factory=dict)   # module and class level
    types: dict[str, str] = field(default_factory=dict)             # declared type of a field or global
    tree: Node | None = None
    broken: bool = False                      # the parser had to skip something


def _text(node) -> str:
    return node.text.decode("utf-8", "replace") if node is not None else ""


STRINGS = {"string", "interpreted_string_literal", "raw_string_literal", "string_literal"}
COMPARES = {"comparison_operator"}
SKIP = {"comment", "line_comment", "block_comment", "import_statement", "import_from_statement", "import_declaration", "package_clause",
        "package_declaration", "type", "type_arguments", "marker_annotation", "future_import_statement"}
TYPES = {"pointer_type", "qualified_type", "type_identifier", "scoped_type_identifier", "generic_type", "array_type", "slice_type",
         "map_type", "struct_type", "interface_type", "function_type", "channel_type", "void_type", "integral_type", "boolean_type",
         "type_parameters", "formal_parameters", "parameter_list", "throws", "superclass", "super_interfaces", "modifiers"}


class _Reader:
    def __init__(self, module: Module):
        self.module = module
        self.scope: Function | None = None
        self.owner = ""

    # --- shared helpers ---

    def read(self, node) -> Node:
        kind = node.type
        handler = getattr(self, "_" + kind, None)
        if handler:
            return handler(node)
        if kind in STRINGS:
            return self._string_value(node)
        if kind in COMPARES:
            return self.group(node, "compare")
        if kind in TYPES:
            return Node("type", self.line(node), _text(node))
        return self.group(node)

    @staticmethod
    def line(node) -> int:
        return node.start_point[0] + 1

    def group(self, node, kind="group", text="") -> Node:
        return Node(kind, self.line(node), text, None, [self.read(c) for c in node.named_children if c.type not in SKIP])

    def _string_value(self, node) -> Node:
        text = _text(node)
        inner = "".join(_text(c) for c in node.children if c.type.endswith(("content", "fragment")))
        found = Node("string", self.line(node), inner or re.sub(r"^[rbfuRBFU]*[\"'`]+|[\"'`]+$", "", text))
        # f-strings hold expressions
        found.kids = [self.read(c) for c in node.named_children if c.type == "interpolation"]
        return found

    def _identifier(self, node) -> Node:
        return Node("name", self.line(node), _text(node))

    _field_identifier = _package_identifier = _identifier

    def member(self, node, target, name) -> Node:
        return Node("member", self.line(name), _text(name), self.read(target))

    def call(self, node, callee: Node, arguments) -> Node:
        kids = [self.read(a) for a in arguments.named_children if a.type not in SKIP] if arguments is not None else []
        return Node("call", callee.line, callee.text, callee, kids)

    def assign(self, line, name: str, value: Node) -> Node:
        # A loop variable, tuple target or field all end up here under their last name.
        (self.scope or self.module).assigned.setdefault(name, []).append(value)
        return Node("assign", line, name, None, [value])

    def function(self, node, name, owner, params, body, defaults=()) -> Node:
        made = Function(name, owner, params, Node("group", self.line(node)), self.scope)
        self.module.functions.setdefault(name, []).append(made)
        outer, self.scope = self.scope, made
        made.body = self.read(body) if body is not None else made.body
        self.scope = outer
        result = Node("function", self.line(node), name, None, [*defaults, made.body])
        result.function = made
        return result

    def klass(self, node, name, body) -> Node:
        outer_scope, outer, self.scope, self.owner = self.scope, self.owner, None, name
        found = self.group(body, "class", name) if body is not None else Node("class", self.line(node), name)
        self.scope, self.owner = outer_scope, outer
        return found

    def _return_statement(self, node) -> Node:
        found = self.group(node, "return")
        if self.scope:
            self.scope.returns += found.kids
        return found

    def binary(self, node) -> Node:
        operator = _text(node.child_by_field_name("operator"))
        return self.group(node, "compare" if operator in {"==", "!="} else "group")

    _binary_expression = binary


class _Python(_Reader):
    def imports(self, node):
        table = self.module.imports
        if node.type == "import_statement":
            for item in node.named_children:
                if item.type == "aliased_import":
                    table[_text(item.child_by_field_name("alias"))] = _text(item.child_by_field_name("name"))
                else:
                    table[_text(item).split(".")[0]] = _text(item).split(".")[0]
            return
        source = _text(node.child_by_field_name("module_name"))
        for item in node.named_children[1:]:
            name = _text(item.child_by_field_name("name")) if item.type == "aliased_import" else _text(item)
            alias = _text(item.child_by_field_name("alias")) if item.type == "aliased_import" else name
            if item.type == "wildcard_import":
                self.module.wildcards.append(source)
            else:
                table[alias] = f"{source}{'' if source.endswith('.') else '.'}{name}"

    def _attribute(self, node):
        return self.member(node, node.child_by_field_name("object"), node.child_by_field_name("attribute"))

    def _call(self, node):
        return self.call(node, self.read(node.child_by_field_name("function")), node.child_by_field_name("arguments"))

    def _keyword_argument(self, node):
        return Node("pair", self.line(node), _text(node.child_by_field_name("name")), None, [self.read(node.child_by_field_name("value"))])

    def _pair(self, node):
        key, value = node.child_by_field_name("key"), node.child_by_field_name("value")
        found = self.read(key)
        return Node("pair", self.line(node), found.text if found.kind in {"string", "name", "member"} else "", found, [self.read(value)])

    def _assignment(self, node):
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        kind = node.child_by_field_name("type")
        name = _text(left).split(".")[-1]
        if kind is not None:
            (self.module.types if not self.scope else self.scope.params).setdefault(name, _text(kind))
        return self.assign(self.line(node), name, self.read(right)) if right is not None else Node("group", self.line(node))

    def _for_statement(self, node):
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        loop = self.assign(self.line(node), _text(left), self.read(right))
        return Node("group", self.line(node), "", None, [loop.kids[0], self.read(node.child_by_field_name("body"))])

    def _subscript(self, node):
        found = self.group(node, "compare")
        return Node("group", found.line, "", None, [found.kids[0], Node("compare", found.line, "", None, found.kids[1:])])

    def _raise_statement(self, node):
        return self.group(node, "message")

    _assert_statement = _raise_statement

    def _case_clause(self, node):
        body = node.child_by_field_name("consequence")
        return self.read(body)

    def _class_definition(self, node):
        return self.klass(node, _text(node.child_by_field_name("name")), node.child_by_field_name("body"))

    def _function_definition(self, node):
        params, defaults = {}, []
        for item in node.child_by_field_name("parameters").named_children:
            name, kind, default = item.child_by_field_name("name"), item.child_by_field_name("type"), item.child_by_field_name("value")
            name = _text(name) if name is not None else _text(item.named_children[0] if item.named_children else item)
            params[name] = _text(kind)
            if default is not None:
                defaults.append(Node("pair", self.line(default), name, None, [self.read(default)]))
        return self.function(node, _text(node.child_by_field_name("name")), self.owner, params, node.child_by_field_name("body"), defaults)

    def _expression_statement(self, node):
        only = node.named_children[0] if node.named_children else None
        return Node("group", self.line(node)) if only is not None and only.type == "string" else self.group(node)   # docstring


class _Go(_Reader):
    def imports(self, node):
        specs = [node] if node.type == "import_spec" else []
        stack = list(node.named_children)
        while stack:
            item = stack.pop()
            specs += [item] if item.type == "import_spec" else []
            stack += item.named_children if item.type == "import_spec_list" else []
        for spec in specs:
            path, name = _text(spec.child_by_field_name("path")).strip('"`'), _text(spec.child_by_field_name("name"))
            last = [p for p in path.split("/") if not re.fullmatch(r"v\d+", p)][-1:]
            self.module.imports[name or re.sub(r"^go-|\.v\d+$", "", last[0] if last else path)] = path

    def _selector_expression(self, node):
        return self.member(node, node.child_by_field_name("operand"), node.child_by_field_name("field"))

    def _call_expression(self, node):
        return self.call(node, self.read(node.child_by_field_name("function")), node.child_by_field_name("arguments"))

    def _assignments(self, node, names, values):
        names = names.named_children if names is not None and names.type == "expression_list" else [names] if names is not None else []
        values = values.named_children if values is not None and values.type in {"expression_list", "literal_value"} else [values] if values is not None else []
        read = [self.read(v) for v in values]
        out = []
        for i, name in enumerate(names):
            value = read[i] if len(read) == len(names) else read[0] if read else None   # key, err := make()
            if value is not None and _text(name) not in {"_", "err"}:
                self.assign(self.line(node), _text(name).split(".")[-1], value)
        for i, value in enumerate(read):
            name = _text(names[i]).split(".")[-1] if len(read) == len(names) else ""
            out.append(Node("assign" if name else "group", self.line(node), name, None, [value]))
        return Node("group", self.line(node), "", None, out)

    def _short_var_declaration(self, node):
        return self._assignments(node, node.child_by_field_name("left"), node.child_by_field_name("right"))

    _assignment_statement = _short_var_declaration

    def _spec(self, node):
        names = node.children_by_field_name("name")
        value, kind = node.child_by_field_name("value"), node.child_by_field_name("type")
        for name in names:
            if kind is not None:
                (self.scope.params if self.scope else self.module.types).setdefault(_text(name), _text(kind))
        if value is None:
            return Node("group", self.line(node))
        read = [self.read(v) for v in value.named_children]
        out = [self.assign(self.line(node), _text(name), v) for name, v in zip(names, read)]
        return Node("group", self.line(node), "", None, out)

    _const_spec = _var_spec = _spec

    def _keyed_element(self, node):
        parts = [c for c in node.named_children if c.type != "comment"]
        key, value = self.read(parts[0]), self.read(parts[-1])
        while key.kind == "group" and len(key.kids) == 1:
            key = key.kids[0]
        return Node("pair", self.line(node), key.text, key, [value])

    def _composite_literal(self, node):
        kind, body = node.child_by_field_name("type"), node.child_by_field_name("body")
        if _text(kind).endswith("ObjectIdentifier"):   # asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
            return Node("string", self.line(node), ".".join(re.findall(r"\d+", _text(body))))
        return Node("call", self.line(node), "literal", Node("type", self.line(node), _text(kind)), [self.read(c) for c in body.named_children if c.type != "comment"])

    def _expression_case(self, node):
        value = node.child_by_field_name("value")
        kids = [self.read(c) for c in node.named_children if c.type != "comment" and (value is None or c.id != value.id)]
        return Node("group", self.line(node), "", None, [*([self.group(value, "compare")] if value is not None else []), *kids])

    def _type_case(self, node):
        types = {c.id for c in node.children_by_field_name("type")}
        return Node("group", self.line(node), "", None, [self.read(c) for c in node.named_children if c.id not in types and c.type != "comment"])

    def _type_declaration(self, node):
        return Node("group", self.line(node))

    def _index_expression(self, node):
        index = self.read(node.child_by_field_name("index"))
        return Node("group", self.line(node), "", None, [self.read(node.child_by_field_name("operand")), Node("compare", index.line, "", None, [index])])

    def _params(self, *lists):
        found = {}
        for group in lists:
            for item in (group.named_children if group is not None else []):
                for name in item.children_by_field_name("name"):
                    found[_text(name)] = _text(item.child_by_field_name("type"))
        return found

    def _function_declaration(self, node):
        receiver = node.child_by_field_name("receiver")
        owner = re.sub(r"^.*?(\w+)\W*$", r"\1", _text(receiver)) if receiver is not None else ""
        return self.function(node, _text(node.child_by_field_name("name")), owner, self._params(receiver, node.child_by_field_name("parameters")),
                             node.child_by_field_name("body"))

    _method_declaration = _function_declaration

    def _func_literal(self, node):
        return self.function(node, "", "", self._params(node.child_by_field_name("parameters")), node.child_by_field_name("body"))


class _Java(_Reader):
    def imports(self, node):
        text = re.sub(r"^import\s+(?:static\s+)?|;\s*$|\s", "", _text(node))
        if text.endswith(".*"):
            self.module.wildcards.append(text[:-2])
        else:
            self.module.imports[text.split(".")[-1]] = text

    def _package_declaration(self, node):
        return Node("group", self.line(node))

    def _method_invocation(self, node):
        target, name = node.child_by_field_name("object"), node.child_by_field_name("name")
        callee = self.member(node, target, name) if target is not None else self._identifier(name)
        return self.call(node, callee, node.child_by_field_name("arguments"))

    def _object_creation_expression(self, node):
        kind = node.child_by_field_name("type")
        name = re.sub(r"<.*", "", _text(kind), flags=re.S)
        found = self.call(node, Node("type", self.line(kind), name), node.child_by_field_name("arguments"))
        found.text = "new"
        found.kids += [self.read(c) for c in node.named_children if c.type == "class_body"]
        return found

    def _field_access(self, node):
        return self.member(node, node.child_by_field_name("object"), node.child_by_field_name("field"))

    def _method_reference(self, node):
        return Node("group", self.line(node))

    def _declaration(self, node):
        kind, out = _text(node.child_by_field_name("type")), []
        for item in node.children_by_field_name("declarator"):
            name, value = _text(item.child_by_field_name("name")), item.child_by_field_name("value")
            (self.scope.params if self.scope else self.module.types).setdefault(name, kind)
            if value is not None:
                out.append(self.assign(self.line(item), name, self.read(value)))
        return Node("group", self.line(node), "", None, out)

    _field_declaration = _local_variable_declaration = _constant_declaration = _declaration

    def _assignment_expression(self, node):
        return self.assign(self.line(node), _text(node.child_by_field_name("left")).split(".")[-1], self.read(node.child_by_field_name("right")))

    def _enhanced_for_statement(self, node):
        loop = self.assign(self.line(node), _text(node.child_by_field_name("name")), self.read(node.child_by_field_name("value")))
        return Node("group", self.line(node), "", None, [loop.kids[0], self.read(node.child_by_field_name("body"))])

    def _switch_label(self, node):
        return self.group(node, "compare")

    def _throw_statement(self, node):
        return self.group(node, "message")

    _assert_statement = _annotation = _throw_statement

    def _instanceof_expression(self, node):
        return self.group(node, "compare")

    def _cast_expression(self, node):
        return self.read(node.child_by_field_name("value"))

    def _enum_constant(self, node):
        found = self.group(node, "assign", _text(node.child_by_field_name("name")))
        found.enum = True
        return found

    def _class(self, node):
        return self.klass(node, _text(node.child_by_field_name("name")), node.child_by_field_name("body"))

    _class_declaration = _interface_declaration = _enum_declaration = _record_declaration = _class

    def _method(self, node):
        params = {_text(p.child_by_field_name("name")): _text(p.child_by_field_name("type"))
                  for p in node.child_by_field_name("parameters").named_children if p.child_by_field_name("name") is not None}
        return self.function(node, _text(node.child_by_field_name("name")), self.owner, params, node.child_by_field_name("body"))

    _method_declaration = _constructor_declaration = _method


READERS = {"python": _Python, "go": _Go, "java": _Java}


def parse(path: Path) -> Module:
    data = path.read_bytes()
    language = LANGUAGES[path.suffix]
    tree = _parser(language).parse(data)
    module = Module(path, language, data.decode("utf-8", "replace"))
    reader = READERS[language](module)
    stack = [tree.root_node]
    while stack:   # imports can sit inside functions, if blocks and try blocks
        node = stack.pop()
        if node.type in {"import_statement", "import_from_statement", "import_declaration"}:
            reader.imports(node)
        elif node.type in {"package_clause", "package_declaration"}:
            module.package = re.sub(r"^package\s+|;\s*$", "", _text(node)).strip()
        else:
            stack += node.named_children
    module.tree = reader.read(tree.root_node)
    module.broken = tree.root_node.has_error
    return module
