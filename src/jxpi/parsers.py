"""Source evidence extraction. Partial parsers never advertise complete analysis."""

from __future__ import annotations

import ast
import importlib.metadata
import json
import re
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Parsed:
    parser: str = "heuristic"
    version: str = "1"
    status: str = "partial"
    confidence: float = 0.45
    errors: list[str] = field(default_factory=list)
    symbols: list[dict] = field(default_factory=list)
    imports: list[dict] = field(default_factory=list)
    exports: list[dict] = field(default_factory=list)
    calls: list[dict] = field(default_factory=list)
    inheritance: list[dict] = field(default_factory=list)
    endpoints: list[dict] = field(default_factory=list)
    models: list[dict] = field(default_factory=list)
    tables: list[dict] = field(default_factory=list)
    configurations: list[dict] = field(default_factory=list)
    dependencies: list[dict] = field(default_factory=list)


def symbol(
    name: str,
    qualified: str,
    kind: str,
    line: int,
    end: int,
    signature: str = "",
    documentation: str = "",
    confidence: float = 1.0,
) -> dict:
    return dict(
        name=name,
        qualified_name=qualified,
        kind=kind,
        start_line=line,
        end_line=end,
        signature=signature[:2000],
        documentation=documentation[:4000],
        confidence=confidence,
    )


# Qualified-name composition caps (run-007 SEC-2). Generic composition
# prepends the full ancestor path at every nesting level, so total
# qualified-name bytes grow O(depth^2) on pathological nesting (10k
# nested Rust mods -> 289MB of names, 50k -> OOM at parse) and the
# resulting long dotted strings feed superlinear redaction cost at scan
# time. The caps keep composition linear: at most 64 ancestor segments
# plus the leaf segment, and at most 1024 characters total. Beyond the
# cap a name loses its outermost scope segments (the leaf segment is
# never dropped; a single segment longer than the length cap is
# truncated to fit). Names with <=64 ancestors and <=1024 characters
# are unchanged. Precedents: the 64-segment namespace classification
# cap in _collect_scopes and the 4096-segment Ruby scope cap.
_MAX_QUALIFIED_ANCESTORS = 64
_MAX_QUALIFIED_LENGTH = 1024


def _cap_qualified_name(qualified: str) -> str:
    if len(qualified) <= _MAX_QUALIFIED_LENGTH and qualified.count(".") <= _MAX_QUALIFIED_ANCESTORS:
        return qualified
    segments = qualified.split(".")
    if len(segments) > _MAX_QUALIFIED_ANCESTORS + 1:
        segments = segments[-(_MAX_QUALIFIED_ANCESTORS + 1) :]
    while len(segments) > 1 and sum(len(seg) for seg in segments) + len(segments) - 1 > (
        _MAX_QUALIFIED_LENGTH
    ):
        segments.pop(0)
    capped = ".".join(segments)
    if len(capped) > _MAX_QUALIFIED_LENGTH:
        capped = capped[:_MAX_QUALIFIED_LENGTH]
    return capped


def parser_revision(language: str) -> str:
    try:
        pack = importlib.metadata.version("tree-sitter-language-pack")
    except importlib.metadata.PackageNotFoundError:
        pack = "absent"
    return f"jxpi-4;python-{sys.version_info.major}.{sys.version_info.minor};treesitter-{pack}"


def _name(node: ast.AST) -> str:
    try:
        return ast.unparse(node)
    except (ValueError, RecursionError):
        return "<unknown>"


def _constant_names(target: ast.AST) -> list[str]:
    names: list[str] = []
    stack: list[ast.AST] = [target]
    while stack:
        cur = stack.pop()
        if isinstance(cur, ast.Name):
            if cur.id.isupper():
                names.append(cur.id)
        elif isinstance(cur, (ast.Tuple, ast.List)):
            stack.extend(reversed(cur.elts))
        elif isinstance(cur, ast.Starred):
            stack.append(cur.value)
    return names


class PythonVisitor(ast.NodeVisitor):
    def __init__(self, result: Parsed):
        self.result = result
        self.scope: list[str] = []
        self.kinds: list[str] = []

    def definition(self, node: ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        kind = (
            "class"
            if isinstance(node, ast.ClassDef)
            else ("method" if self.kinds and self.kinds[-1] == "class" else "function")
        )
        qualified = _cap_qualified_name(".".join([*self.scope, node.name]))
        signature = (
            "class " + node.name
            if kind == "class"
            else f"{node.name}({ast.unparse(node.args)})"
            + (" -> " + _name(node.returns) if node.returns else "")
        )
        decorators = [_name(d) for d in node.decorator_list]
        if decorators:
            signature = "\n".join("@" + d for d in decorators) + "\n" + signature
        self.result.symbols.append(
            symbol(
                node.name,
                qualified,
                kind,
                node.lineno,
                node.end_lineno or node.lineno,
                signature,
                ast.get_docstring(node) or "",
            )
        )
        for decorator in node.decorator_list:
            if isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute):
                method = decorator.func.attr.lower()
                if (
                    method
                    in {
                        "get",
                        "post",
                        "put",
                        "delete",
                        "patch",
                        "options",
                        "head",
                        "route",
                        "api_route",
                    }
                    and decorator.args
                    and isinstance(decorator.args[0], ast.Constant)
                    and isinstance(decorator.args[0].value, str)
                ):
                    keywords = {k.arg: _name(k.value) for k in decorator.keywords if k.arg}
                    methods = [method.upper()]
                    for keyword in decorator.keywords:
                        if keyword.arg == "methods" and isinstance(
                            keyword.value, (ast.List, ast.Tuple)
                        ):
                            methods = [
                                str(item.value).upper()
                                for item in keyword.value.elts
                                if isinstance(item, ast.Constant)
                            ]
                    if method in {"route", "api_route"} and methods == [method.upper()]:
                        methods = ["UNSPECIFIED"]
                    for verb in methods:
                        self.result.endpoints.append(
                            dict(
                                method=verb,
                                path=decorator.args[0].value,
                                handler=qualified,
                                line=decorator.lineno,
                                details={
                                    "decorator": _name(decorator.func),
                                    "request_signature": signature,
                                    "decorator_arguments": keywords,
                                    "authentication": "unknown; inspect middleware and dependencies",
                                },
                                confidence=0.95,
                            )
                        )
        if kind == "class":
            for base in node.bases:
                self.result.inheritance.append(
                    dict(child=qualified, parent=_name(base), line=node.lineno, confidence=0.9)
                )
            table_name = None
            columns = []
            for child in node.body:
                if isinstance(child, ast.Assign):
                    for target in child.targets:
                        if (
                            isinstance(target, ast.Name)
                            and target.id == "__tablename__"
                            and isinstance(child.value, ast.Constant)
                        ):
                            table_name = str(child.value.value)
                        if (
                            isinstance(target, ast.Name)
                            and isinstance(child.value, ast.Call)
                            and any(
                                w in _name(child.value.func).lower() for w in ("column", "field")
                            )
                        ):
                            columns.append(
                                dict(
                                    name=target.id,
                                    data_type=_name(child.value.func),
                                    constraints=_name(child.value),
                                    line=child.lineno,
                                )
                            )
                elif (
                    isinstance(child, ast.AnnAssign)
                    and isinstance(child.target, ast.Name)
                    and child.value
                    and isinstance(child.value, ast.Call)
                    and any(w in _name(child.value.func).lower() for w in ("column", "field"))
                ):
                    columns.append(
                        dict(
                            name=child.target.id,
                            data_type=_name(child.annotation),
                            constraints=_name(child.value),
                            line=child.lineno,
                        )
                    )
            if table_name or any(
                w in _name(base)
                for base in node.bases
                for w in ("models.Model", "SQLModel", "DeclarativeBase")
            ):
                self.result.models.append(
                    dict(
                        name=qualified,
                        table_name=table_name or node.name.lower(),
                        line=node.lineno,
                        details={
                            "inferred_table_name": table_name is None,
                            "bases": [_name(b) for b in node.bases],
                        },
                    )
                )
                self.result.tables.append(
                    dict(
                        name=table_name or node.name.lower(),
                        line=node.lineno,
                        details={
                            "origin": "ORM declaration",
                            "constraints": "See column expressions; migrations remain source of truth",
                        },
                        columns=columns,
                    )
                )
        self.scope.append(node.name)
        self.kinds.append(kind)
        self.generic_visit(node)
        self.scope.pop()
        self.kinds.pop()

    visit_ClassDef = definition
    visit_FunctionDef = definition
    visit_AsyncFunctionDef = definition

    def visit_Import(self, node: ast.Import) -> None:
        for item in node.names:
            self.result.imports.append(
                dict(module=item.name, name="", alias=item.asname or "", line=node.lineno)
            )

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for item in node.names:
            self.result.imports.append(
                dict(
                    module="." * node.level + (node.module or ""),
                    name=item.name,
                    alias=item.asname or "",
                    line=node.lineno,
                )
            )

    def visit_Call(self, node: ast.Call) -> None:
        callee = _name(node.func)
        if callee.startswith(("self.", "cls.")) and len(self.scope) >= 2:
            callee = ".".join([*self.scope[:-1], callee.split(".", 1)[1]])
        self.result.calls.append(
            dict(
                caller=".".join(self.scope) or "<module>",
                callee=callee,
                line=node.lineno,
                confidence=0.9 if "(" not in callee else 0.4,
            )
        )
        if (
            callee in {"os.getenv", "os.environ.get", "environ.get", "getenv"}
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            self.result.configurations.append(
                dict(name=node.args[0].value, kind="environment_name", line=node.lineno)
            )
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        if (
            _name(node.value) in {"os.environ", "environ"}
            and isinstance(node.slice, ast.Constant)
            and isinstance(node.slice.value, str)
        ):
            self.result.configurations.append(
                dict(name=node.slice.value, kind="environment_name", line=node.lineno)
            )
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            for name in _constant_names(target):
                self.result.symbols.append(
                    symbol(
                        name,
                        _cap_qualified_name(".".join([*self.scope, name])),
                        "constant",
                        node.lineno,
                        node.end_lineno or node.lineno,
                    )
                )
            if (
                isinstance(target, ast.Name)
                and target.id == "__all__"
                and isinstance(node.value, (ast.List, ast.Tuple))
            ):
                self.result.exports.extend(
                    dict(name=str(item.value), line=node.lineno)
                    for item in node.value.elts
                    if isinstance(item, ast.Constant)
                )
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        target = node.target
        if isinstance(target, ast.Name) and target.id.isupper():
            self.result.symbols.append(
                symbol(
                    target.id,
                    _cap_qualified_name(".".join([*self.scope, target.id])),
                    "constant",
                    node.lineno,
                    node.end_lineno or node.lineno,
                )
            )
        self.generic_visit(node)


NODE_KINDS = {
    "function_declaration": "function",
    "function_definition": "function",
    "function_item": "function",
    "function_signature_item": "function",
    "method_definition": "method",
    "method_declaration": "method",
    "method": "method",
    "singleton_method": "method",
    "abstract_method_signature": "method",
    "method_signature": "method",
    "class_declaration": "class",
    "abstract_class_declaration": "class",
    "class_definition": "class",
    "class": "class",
    "class_specifier": "class",
    "struct_item": "class",
    "struct_specifier": "class",
    "union_specifier": "class",
    "interface_declaration": "interface",
    "trait_item": "interface",
    "enum_declaration": "enum",
    "enum_item": "enum",
    "enum_specifier": "enum",
    "module": "module",
    "mod_item": "module",
    "type_alias_declaration": "type",
    "type_spec": "type",
}

_FUNCTION_VALUE_TYPES = {"arrow_function", "function_expression", "generator_function"}
_LEAF_TYPES = {
    "identifier",
    "field_identifier",
    "destructor_name",
    "operator_name",
    "qualified_identifier",
    "operator_cast",
    "template_function",
}
_SIGNATURE_NAME_GATES = {"abstract_method_signature", "method_signature"}


def _node_text(node, data: bytes) -> str:
    return data[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _collapsed(node, data: bytes) -> str:
    return " ".join(_node_text(node, data).split())


def _scope_text(node, data: bytes) -> str:
    if node.type == "template_type":
        name_node = node.child_by_field_name("name")
        if name_node is not None:
            return _node_text(name_node, data)
    return _node_text(node, data).replace("::", ".")


def _operator_cast_name(node, data: bytes) -> str:
    abstract = node.child_by_field_name("declarator")
    for _ in range(32):
        if abstract is None or abstract.type == "abstract_function_declarator":
            break
        next_node = abstract.child_by_field_name("declarator")
        if next_node is None:
            next_node = next(
                (c for c in abstract.named_children if c.type.endswith("_declarator")), None
            )
        abstract = next_node
    if abstract is not None:
        params = abstract.child_by_field_name("parameters")
        if params is not None:
            return " ".join(
                data[node.start_byte : params.start_byte].decode("utf-8", errors="replace").split()
            )
    type_node = node.child_by_field_name("type")
    if type_node is not None:
        return "operator " + _collapsed(type_node, data)
    return "operator " + _node_text(node, data).split("(", 1)[0].removeprefix("operator").strip()


def _template_args(node, data: bytes) -> str:
    args = node.child_by_field_name("arguments")
    return _collapsed(args, data) if args is not None else ""


def _resolve_leaf(leaf, data: bytes, depth: int = 0):
    """Return (name, override, is_global, template_args, cast_node) or None."""
    if leaf.type in {"identifier", "field_identifier", "destructor_name", "operator_name"}:
        name = _node_text(leaf, data)
        return (name, "", False, "", None) if name else None
    if leaf.type == "operator_cast":
        return (_operator_cast_name(leaf, data), "", False, "", leaf)
    if leaf.type == "template_function":
        name_node = leaf.child_by_field_name("name")
        if name_node is None:
            return None
        name = _node_text(name_node, data)
        return (name, "", False, _template_args(leaf, data), None) if name else None
    if leaf.type == "qualified_identifier":
        is_global = leaf.child_by_field_name("scope") is None
        scopes: list[str] = []
        node = leaf
        for _ in range(32):
            scope_node = node.child_by_field_name("scope")
            name_node = node.child_by_field_name("name")
            if scope_node is not None:
                if scope_node.type == "qualified_identifier":
                    inner = _resolve_leaf(scope_node, data, depth + 1) if depth < 32 else None
                    if inner is not None:
                        scopes.extend(seg for seg in inner[1].split(".") if seg)
                else:
                    seg = _scope_text(scope_node, data)
                    if seg:
                        scopes.append(seg)
            if name_node is None:
                return None
            if name_node.type == "qualified_identifier":
                node = name_node
                continue
            resolved = _resolve_leaf(name_node, data, depth + 1)
            if resolved is None:
                return None
            name, _ov, _g, args, cast_node = resolved
            if not name:
                return None
            override = ".".join([*scopes, name]) if scopes else ""
            return (name, override, is_global, args, cast_node)
        return None
    return None


def _chain_to_leaf(declarator, data: bytes) -> list:
    chain = []
    current = declarator
    for _ in range(32):
        if current is None:
            break
        chain.append(current)
        if current.type in _LEAF_TYPES:
            break
        next_node = current.child_by_field_name("declarator")
        if next_node is None and current.type in {
            "parenthesized_declarator",
            "reference_declarator",
        }:
            for child in current.named_children:
                if child.type.endswith("_declarator") or child.type in _LEAF_TYPES:
                    next_node = child
                    break
        current = next_node
    return chain


@dataclass
class _Declarator:
    name: str
    override: str
    is_global: bool
    template_args: str
    innermost_fd: object
    cast_node: object


def _declarator_name(node, data: bytes) -> _Declarator | None:
    """Resolve a C-family function name from its declarator chain."""
    declarator = node.child_by_field_name("declarator")
    if declarator is None:
        return None
    chain = _chain_to_leaf(declarator, data)
    if not chain or chain[-1].type not in _LEAF_TYPES:
        return None
    resolved = _resolve_leaf(chain[-1], data)
    if resolved is None:
        return None
    name, override, is_global, args, cast_node = resolved
    if not name:
        return None
    innermost_fd = None
    for item in chain:
        if item.type == "function_declarator":
            innermost_fd = item
    return _Declarator(name, override, is_global, args, innermost_fd, cast_node)


def _prototype_resolve(declarator, data: bytes) -> _Declarator | None:
    """Resolve a prototype declarator via the innermost-FD rule (F5)."""
    chain = _chain_to_leaf(declarator, data)
    if not chain or chain[-1].type not in _LEAF_TYPES:
        return None
    leaf = chain[-1]
    if leaf.type == "operator_cast":
        resolved = _resolve_leaf(leaf, data)
        if resolved is None:
            return None
        name, override, is_global, args, cast_node = resolved
        return _Declarator(name, override, is_global, args, None, cast_node)
    innermost_fd = None
    innermost_index = -1
    for index, item in enumerate(chain):
        if item.type == "function_declarator":
            innermost_fd = item
            innermost_index = index
    if innermost_fd is None:
        return None
    between = chain[innermost_index + 1 : -1]
    if any(item.type != "parenthesized_declarator" for item in between):
        return None
    resolved = _resolve_leaf(leaf, data)
    if resolved is None:
        return None
    name, override, is_global, args, cast_node = resolved
    if not name:
        return None
    return _Declarator(name, override, is_global, args, innermost_fd, cast_node)


class _TooDeepError(ValueError):
    pass


def _skeleton(node, data: bytes, depth: int = 0) -> str:
    if depth > 32:
        raise _TooDeepError("declarator nesting beyond dedup-key bound")
    if node is None:
        return ""
    kind = node.type
    if kind in {"identifier", "field_identifier"}:
        return ""
    if kind == "pointer_declarator":
        return "*" + _skeleton(node.child_by_field_name("declarator"), data, depth + 1)
    if kind == "reference_declarator":
        token = "&&" if _node_text(node, data).startswith("&&") else "&"
        child = next(
            (
                c
                for c in node.named_children
                if c.type.endswith("_declarator") or c.type in _LEAF_TYPES
            ),
            None,
        )
        return token + _skeleton(child, data, depth + 1)
    if kind == "array_declarator":
        return _skeleton(node.child_by_field_name("declarator"), data, depth + 1) + "[]"
    if kind == "function_declarator":
        return (
            _skeleton(node.child_by_field_name("declarator"), data, depth + 1)
            + "("
            + _normalised_params(node.child_by_field_name("parameters"), data, depth + 1)
            + ")"
        )
    if kind == "parenthesized_declarator":
        child = node.named_children[0] if node.named_children else None
        return "(" + _skeleton(child, data, depth + 1) + ")"
    if kind == "init_declarator":
        return _skeleton(node.child_by_field_name("declarator"), data, depth + 1)
    if kind == "abstract_pointer_declarator":
        return "*" + _skeleton(node.child_by_field_name("declarator"), data, depth + 1)
    if kind == "abstract_function_declarator":
        return (
            _skeleton(node.child_by_field_name("declarator"), data, depth + 1)
            + "("
            + _normalised_params(node.child_by_field_name("parameters"), data, depth + 1)
            + ")"
        )
    if kind == "abstract_array_declarator":
        return _skeleton(node.child_by_field_name("declarator"), data, depth + 1) + "[]"
    if kind == "abstract_parenthesized_declarator":
        child = node.named_children[0] if node.named_children else None
        return "(" + _skeleton(child, data, depth + 1) + ")"
    return _collapsed(node, data)


def _normalised_params(params_node, data: bytes, depth: int = 0) -> str:
    if params_node is None:
        return ""
    parts = []
    for param in params_node.named_children:
        if param.type == "variadic_parameter":
            parts.append("...")
            continue
        if param.type not in {"parameter_declaration", "optional_parameter_declaration"}:
            parts.append(_collapsed(param, data))
            continue
        quals = [_node_text(c, data) for c in param.named_children if c.type == "type_qualifier"]
        type_node = param.child_by_field_name("type")
        type_text = _collapsed(type_node, data) if type_node is not None else ""
        skeleton = _skeleton(param.child_by_field_name("declarator"), data, depth + 1)
        parts.append(" ".join([*quals, type_text]).strip() + skeleton)
    if parts == ["void"]:
        return ""
    return ",".join(parts)


def _trailing_qualifiers(fd_node, data: bytes) -> str:
    if fd_node is None:
        return ""
    parts = []
    seen_params = False
    for child in fd_node.named_children:
        if child.type == "parameter_list":
            seen_params = True
            continue
        if not seen_params:
            continue
        if child.type in {"type_qualifier", "ref_qualifier", "noexcept", "exception_specification"}:
            parts.append(_collapsed(child, data))
    return " ".join(parts)


def _cast_abstract_function(cast_node):
    current = cast_node.child_by_field_name("declarator")
    for _ in range(32):
        if current is None or current.type == "abstract_function_declarator":
            return current
        next_node = current.child_by_field_name("declarator")
        if next_node is None:
            next_node = next(
                (c for c in current.named_children if c.type.endswith("_declarator")), None
            )
        current = next_node
    return None


def _dedup_key(resolved: _Declarator, qualified: str, kind: str, data: bytes):
    try:
        if resolved.cast_node is not None:
            abstract = _cast_abstract_function(resolved.cast_node)
            if abstract is None:
                return None
            params = _normalised_params(abstract.child_by_field_name("parameters"), data)
            trailing = _trailing_qualifiers(abstract, data)
        elif resolved.innermost_fd is not None:
            params = _normalised_params(
                resolved.innermost_fd.child_by_field_name("parameters"), data
            )
            trailing = _trailing_qualifiers(resolved.innermost_fd, data)
        else:
            return None
    except _TooDeepError:
        return None  # fail-safe: no dedup for pathological declarators
    return (qualified, kind, params, trailing, resolved.template_args)


def _apply_prototype_dedup(pending: list) -> list:
    definition_keys = {
        key for _sym, key, is_proto, _spec in pending if key is not None and not is_proto
    }
    seen_prototype_keys = set()
    kept = []
    for entry in pending:
        _sym, key, is_proto, _spec = entry
        if key is not None and is_proto:
            if key in definition_keys:
                continue
            if key in seen_prototype_keys:
                continue
            seen_prototype_keys.add(key)
        kept.append(entry)
    return kept


def _apply_specifier_dedup(pending: list) -> list:
    groups: dict = {}
    for index, (sym, _key, _is_proto, spec_info) in enumerate(pending):
        if spec_info is None:
            continue
        groups.setdefault((sym["qualified_name"], sym["kind"]), []).append((index, spec_info[0]))
    drop: set = set()
    for entries in groups.values():
        if any(has_body for _index, has_body in entries):
            drop.update(index for index, has_body in entries if not has_body)
        else:
            drop.update(index for index, _has_body in entries[1:])
    return [sym for index, (sym, _k, _p, _s) in enumerate(pending) if index not in drop]


def _collapse_duplicate_symbols(symbols: list) -> list:
    """Collapse duplicate (qualified_name, start_line) symbols, first wins.

    The symbols table enforces UNIQUE(file_id, qualified_name,
    start_line); same-line overloads, field+pair bindings, or reopened
    modules would otherwise crash Indexer.scan with IntegrityError.
    """
    seen = set()
    kept = []
    for sym in symbols:
        key = (sym["qualified_name"], sym["start_line"])
        if key in seen:
            continue
        seen.add(key)
        kept.append(sym)
    return kept


def _specifier_is_declaration(node, parent_node) -> bool:
    if node.child_by_field_name("body") is not None:
        return True
    if parent_node is None:
        return True
    if parent_node.type in {
        "translation_unit",
        "declaration_list",
        "field_declaration_list",
        "template_declaration",
        "linkage_specification",
    }:
        return True
    if parent_node.type in {"declaration", "field_declaration"}:
        real = [d for d in parent_node.children_by_field_name("declarator") if not d.is_missing]
        if not real:
            return True
    return False


def _specifier_name(node, data: bytes) -> str | None:
    name_node = node.child_by_field_name("name")
    if name_node is None:
        return None
    if name_node.type == "template_type":
        inner = name_node.child_by_field_name("name")
        return _node_text(inner, data) if inner is not None else None
    return _node_text(name_node, data)


def _namespace_segments(node, data: bytes) -> list[str]:
    name_node = node.child_by_field_name("name")
    if name_node is None:
        return []
    if name_node.type == "namespace_identifier":
        return [seg for seg in [_node_text(name_node, data)] if seg]
    if name_node.type == "nested_namespace_specifier":
        segments: list[str] = []
        stack = list(reversed(name_node.named_children))
        while stack:
            current = stack.pop()
            if current.type == "namespace_identifier":
                text = _node_text(current, data)
                if text:
                    segments.append(text)
            elif current.type == "nested_namespace_specifier":
                stack.extend(reversed(current.named_children))
        return segments
    return []


def _collect_scopes(root, data: bytes):
    namespace_paths: set[str] = set()
    class_paths: set[str] = set()
    ns_list: list[str] = []
    # Stack frames: (node, parent_node, class_prefix, ns_pop_count).
    # ns_pop_count >= 0 marks an exit frame that pops that many segments.
    stack = [(root, None, "", -1)]
    while stack:
        node, parent_node, class_prefix, ns_pop = stack.pop()
        if ns_pop >= 0:
            if ns_pop:
                del ns_list[len(ns_list) - ns_pop :]
            continue
        pushed = 0
        if node.type == "namespace_definition":
            segments = _namespace_segments(node, data)
            old_depth = len(ns_list)
            ns_list.extend(segments)
            pushed = len(segments)
            # Only prefixes this node newly completes; capped depth
            # keeps pathological nesting linear.
            for index in range(old_depth + 1, min(len(ns_list), 64) + 1):
                namespace_paths.add(".".join(ns_list[:index]))
        elif node.type == "namespace_alias_definition":
            name_node = node.child_by_field_name("name")
            if name_node is not None and len(ns_list) < 64:
                namespace_paths.add(".".join([*ns_list, _node_text(name_node, data)]))
        elif node.type in {"class_specifier", "struct_specifier", "union_specifier"}:
            if _specifier_is_declaration(node, parent_node):
                name = _specifier_name(node, data)
                if name:
                    dotted = name.replace("::", ".")
                    # Join only the innermost namespace segments: paths
                    # past the 64-segment classification cap are never
                    # stored, and an unbounded join per specifier would
                    # make deep namespace nesting quadratic (SEC-2).
                    prefix = class_prefix or ".".join(ns_list[-(_MAX_QUALIFIED_ANCESTORS + 1) :])
                    if prefix and (dotted == prefix or dotted.startswith(prefix + ".")):
                        path = dotted
                    elif prefix:
                        path = prefix + "." + dotted
                    else:
                        path = dotted
                    if path.count(".") < 64:
                        class_paths.add(path)
                    class_prefix = _cap_qualified_name(path)
        if pushed:
            stack.append((node, parent_node, class_prefix, pushed))
        if node.type == "function_definition":
            continue
        stack.extend((child, node, class_prefix, -1) for child in reversed(node.named_children))
    return namespace_paths, class_paths


def _compose_and_classify(
    namespace_parent, override, is_global, name, namespace_paths, class_paths
):
    if is_global:
        composed = override or name
        candidates = [composed]
    else:
        ns = namespace_parent.split(".") if namespace_parent else []
        ov = override.split(".") if override else [name]
        overlap = ns + ov
        for k in range(min(len(ns), len(ov) - 1), 0, -1):
            if ns[-k:] == ov[:k]:
                overlap = ns + ov[k:]
                break
        candidates = [".".join(overlap), ".".join(ns + ov), override]
    chosen = candidates[0]
    for cand in candidates:
        scope = cand.rsplit(".", 1)[0] if "." in cand else ""
        if scope in class_paths or scope in namespace_paths:
            chosen = cand
            break
    scope = chosen.rsplit(".", 1)[0] if "." in chosen else ""
    if scope in class_paths:
        kind = "method"
    elif scope in namespace_paths:
        kind = "function"
    elif not override:
        kind = "function"
    else:
        kind = "method"
    return chosen, kind


def _rust_associated_gate(parent_type, grandparent_type) -> bool:
    # Parent/grandparent types are carried in the walk stack (SEC-3):
    # py-tree-sitter node.parent walks from the root, so per-node parent
    # hops cost O(depth) each and make deep nesting quadratic.
    return parent_type == "declaration_list" and grandparent_type in {
        "trait_item",
        "impl_item",
    }


def _rust_impl_type_name(node, data: bytes):
    for _ in range(32):
        if node is None:
            return None
        if node.type in {"type_identifier", "primitive_type"}:
            return _node_text(node, data)
        if node.type == "scoped_type_identifier":
            return _node_text(node, data).replace("::", ".")
        if node.type in {"generic_type", "reference_type"}:
            node = node.child_by_field_name("type")
            continue
        return None
    return None


def _ruby_scope_segments(node, data: bytes) -> list[str]:
    segments: list[str] = []
    current = node
    for _ in range(4096):
        if current is None:
            break
        if current.type == "constant":
            segments.append(_node_text(current, data))
            break
        if current.type != "scope_resolution":
            break
        name_node = current.child_by_field_name("name")
        if name_node is not None:
            segments.append(_node_text(name_node, data))
        current = current.child_by_field_name("scope")
    segments.reverse()
    return [seg for seg in segments if seg]


def _ruby_receiver_base(parent: str, receiver_path: str) -> str:
    if not parent:
        return receiver_path
    if receiver_path == parent or receiver_path.startswith(parent + "."):
        return receiver_path
    if "." not in receiver_path and parent.endswith("." + receiver_path):
        return parent
    return parent + "." + receiver_path


def _singleton_qualified(node, parent: str, name: str, data: bytes) -> str:
    receiver = node.child_by_field_name("object")
    if receiver is None:
        return parent + "." + name if parent else name
    if receiver.type == "self":
        base = parent
    elif receiver.type == "constant":
        base = _ruby_receiver_base(parent, _node_text(receiver, data))
    elif receiver.type == "scope_resolution":
        base = _ruby_receiver_base(parent, ".".join(_ruby_scope_segments(receiver, data)))
    elif receiver.type == "identifier":
        base = _node_text(receiver, data)
    else:
        base = parent
    return base + "." + name if base else name


def _function_value(node):
    current = node
    for _ in range(32):
        if current is None:
            return None
        if current.type in _FUNCTION_VALUE_TYPES:
            return current
        if current.type == "parenthesized_expression" and current.named_children:
            current = current.named_children[0]
            continue
        return None
    return None


def _binding_symbol(node, data: bytes):
    value = _function_value(node.child_by_field_name("value"))
    if value is None:
        return None
    if node.type == "variable_declarator":
        name_node = node.child_by_field_name("name")
        if name_node is not None and name_node.type == "identifier":
            return ("function", _node_text(name_node, data))
        return None
    if node.type == "field_definition":
        name_node = node.child_by_field_name("property")
        if name_node is not None and name_node.type in {
            "property_identifier",
            "private_property_identifier",
        }:
            return ("method", _node_text(name_node, data))
        return None
    if node.type == "public_field_definition":
        name_node = node.child_by_field_name("name")
        if name_node is not None and name_node.type in {
            "property_identifier",
            "private_property_identifier",
        }:
            return ("method", _node_text(name_node, data))
        return None
    if node.type == "pair":
        name_node = node.child_by_field_name("key")
        if name_node is not None and name_node.type == "property_identifier":
            return ("method", _node_text(name_node, data))
        return None
    return None


def _go_receiver_name(node, data: bytes) -> str | None:
    receiver = node.child_by_field_name("receiver")
    if receiver is None:
        return None
    params = [c for c in receiver.named_children if c.type == "parameter_declaration"]
    if not params:
        return None
    current = params[0].child_by_field_name("type")
    for _ in range(32):
        if current is None:
            return None
        if current.type == "type_identifier":
            return _node_text(current, data) or None
        if current.type == "pointer_type":
            named = current.named_children
            current = named[0] if named else None
            continue
        if current.type == "generic_type":
            current = current.child_by_field_name("type")
            continue
        if current.type == "qualified_type":
            name_node = current.child_by_field_name("name")
            return _node_text(name_node, data) if name_node else None
        return None
    return None


def _field_symbol(node, data: bytes, parent_type):
    # parent_type is carried in the walk stack (SEC-5): a node.parent
    # hop per property_signature costs O(depth), and nested object
    # types nest property_signatures arbitrarily deep.
    if node.type == "field_definition":
        name_node = node.child_by_field_name("property")
        if name_node is not None and name_node.type in {
            "property_identifier",
            "private_property_identifier",
        }:
            return _node_text(name_node, data)
        return None
    if node.type == "public_field_definition":
        name_node = node.child_by_field_name("name")
        if name_node is not None and name_node.type in {
            "property_identifier",
            "private_property_identifier",
        }:
            return _node_text(name_node, data)
        return None
    if node.type == "property_signature":
        if parent_type != "interface_body":
            return None
        name_node = node.child_by_field_name("name")
        if name_node is not None and name_node.type == "property_identifier":
            return _node_text(name_node, data)
        return None
    return None


def _parameter_property_name(node, data: bytes, in_constructor_params: bool):
    # in_constructor_params is computed once per formal_parameters node
    # at stack-push time (SEC-5): the two node.parent hops it replaces
    # cost O(depth) per parameter, and nested constructors nest
    # parameters arbitrarily deep.
    if not any(c.type in {"accessibility_modifier", "readonly"} for c in node.children):
        return None
    pattern = node.child_by_field_name("pattern")
    if pattern is None or pattern.type != "identifier":
        return None
    if not in_constructor_params:
        return None
    return _node_text(pattern, data)


def _commonjs_export(node, data: bytes, parent_type, grandparent_type):
    # Parent/grandparent types are carried in the walk stack (SEC-4):
    # node.parent hops per assignment_expression cost O(depth) each,
    # and assignment chains nest assignment_expressions arbitrarily
    # deep. The gate admits only a program-child expression_statement.
    if parent_type != "expression_statement" or grandparent_type != "program":
        return None
    left = node.child_by_field_name("left")
    right = node.child_by_field_name("right")
    if left is None or right is None or _function_value(right) is None:
        return None
    props: list[str] = []
    current = left
    root = None
    for _ in range(8):
        if current is None:
            return None
        if current.type == "member_expression":
            prop = current.child_by_field_name("property")
            if prop is None or prop.type != "property_identifier":
                return None
            props.append(_node_text(prop, data))
            current = current.child_by_field_name("object")
            continue
        if current.type == "identifier":
            root = _node_text(current, data)
            break
        return None
    if root is None:
        return None
    chain = [root, *reversed(props)]
    if chain == ["module", "exports"]:
        return ("exports", "module.exports")
    if len(chain) == 2 and chain[0] == "exports":
        return (chain[1], chain[1])
    if len(chain) == 3 and chain[:2] == ["module", "exports"]:
        return (chain[2], chain[2])
    return None


def _signature_text(node, data: bytes) -> str:
    return (
        data[node.start_byte : min(node.end_byte, node.start_byte + 300)]
        .decode("utf-8", errors="replace")
        .split("\n")[0]
    )


def tree_sitter_parse(text: str, language: str, result: Parsed) -> bool:
    try:
        from tree_sitter_language_pack import get_parser
    except ImportError:
        result.errors.append("Tree-sitter not installed; heuristic extraction only")
        return False
    try:
        candidates = {"csharp": ("csharp", "c_sharp")}.get(language, (language,))
        parser = None
        last_error: Exception | None = None
        for grammar in candidates:
            try:
                parser = get_parser(grammar)
                break
            except (LookupError, ValueError) as exc:
                last_error = exc
        if parser is None:
            raise last_error or LookupError(language)
        data = text.encode("utf-8")
        root = parser.parse(data).root_node
        result.parser = "tree-sitter"
        result.version = importlib.metadata.version("tree-sitter-language-pack")
        result.status = "partial"  # Syntax tree success does not imply full semantic coverage.
        result.confidence = 0.75 if not root.has_error else 0.4
        if root.has_error:
            result.errors.append("Syntax tree contains ERROR or missing nodes")
        if language in {"c", "cpp"}:
            namespace_paths, class_paths = _collect_scopes(root, data)
        else:
            namespace_paths, class_paths = set(), set()
        pending: list = []
        # Stack frames carry the parent node, the grandparent node
        # type, and a constructor-parameters flag so per-node gates
        # never walk node.parent (SEC-3/4/5).
        stack = [(root, "", "", None, None, "", "", False)]
        while stack:
            (
                node,
                parent,
                parent_kind,
                parent_node,
                grandparent_type,
                namespace_parent,
                scope_kind,
                in_constructor_params,
            ) = stack.pop()
            kind = NODE_KINDS.get(node.type)
            name_node = node.child_by_field_name("name")
            name = _node_text(name_node, data) if name_node else None
            override = ""
            is_global = False
            ruby_override = None
            spec_override = None
            go_qualified = None
            param_qualified = None
            cjs_qualified = None
            suppress_parent = False
            resolved = None
            binding_locked = False
            skip_generic = False
            if node.type in {"class_specifier", "struct_specifier", "union_specifier"}:
                stripped = _specifier_name(node, data)
                if stripped:
                    name = stripped
                    if "::" in stripped:
                        spec_override = stripped.replace("::", ".")
                        name = spec_override.rsplit(".", 1)[-1]
            if language == "ruby" and node.type in {"class", "module"} and name_node is not None:
                if name_node.type == "scope_resolution":
                    segments = _ruby_scope_segments(name_node, data)
                    if segments:
                        name = segments[-1]
                        ruby_override = ".".join(segments)
            if node.type in {
                "class_specifier",
                "struct_specifier",
                "enum_specifier",
                "union_specifier",
            } and not _specifier_is_declaration(node, parent_node):
                kind = None
            if node.type in {"associated_type", "type_item", "const_item"} and (
                _rust_associated_gate(
                    parent_node.type if parent_node is not None else None, grandparent_type
                )
            ):
                kind = "constant" if node.type == "const_item" else "type"
            if node.type in _SIGNATURE_NAME_GATES:
                if name_node is None or name_node.type != "property_identifier":
                    kind = None
            if node.type == "function_definition" and name is None:
                resolved = _declarator_name(node, data)
                if resolved is not None:
                    name = resolved.name
                    override = resolved.override
                    is_global = resolved.is_global
                    kind = "function"
            elif node.type in {"declaration", "field_declaration"} and language in {"c", "cpp"}:
                for declarator in node.children_by_field_name("declarator"):
                    proto = _prototype_resolve(declarator, data)
                    if proto is None:
                        continue
                    emit_parent, emit_parent_kind = parent, parent_kind
                    if node.type == "declaration" and parent_kind in {"function", "method"}:
                        emit_parent = namespace_parent
                        emit_parent_kind = "namespace" if namespace_parent else ""
                    if proto.override or proto.is_global:
                        qualified, proto_kind = _compose_and_classify(
                            namespace_parent,
                            proto.override,
                            proto.is_global,
                            proto.name,
                            namespace_paths,
                            class_paths,
                        )
                    else:
                        qualified = emit_parent + "." + proto.name if emit_parent else proto.name
                        proto_kind = "method" if emit_parent_kind == "class" else "function"
                    qualified = _cap_qualified_name(qualified)
                    key = _dedup_key(proto, qualified, proto_kind, data)
                    pending.append(
                        (
                            symbol(
                                proto.name,
                                qualified,
                                proto_kind,
                                node.start_point.row + 1,
                                node.end_point.row + 1,
                                _signature_text(node, data),
                                confidence=result.confidence,
                            ),
                            key,
                            True,
                            None,
                        )
                    )
                skip_generic = True
            elif node.type in {
                "variable_declarator",
                "field_definition",
                "public_field_definition",
                "pair",
                "property_signature",
            }:
                binding = _binding_symbol(node, data)
                if binding is not None:
                    kind, name = binding
                    binding_locked = True
                else:
                    field_name = _field_symbol(
                        node, data, parent_node.type if parent_node is not None else None
                    )
                    if field_name is not None:
                        kind, name = "field", field_name
                        binding_locked = True
            elif node.type in {"required_parameter", "optional_parameter"}:
                prop_name = _parameter_property_name(node, data, in_constructor_params)
                if prop_name is not None:
                    kind, name = "field", prop_name
                    binding_locked = True
                    suppress_parent = True
                    if parent_kind == "method" and parent.endswith(".constructor"):
                        class_qualified = parent.rsplit(".", 1)[0]
                        param_qualified = class_qualified + "." + prop_name
                    else:
                        param_qualified = prop_name
            elif node.type == "method_declaration" and name:
                receiver_name = _go_receiver_name(node, data)
                if receiver_name:
                    go_qualified = receiver_name + "." + name
            elif node.type == "assignment_expression" and language in {
                "javascript",
                "typescript",
                "tsx",
            }:
                cjs = _commonjs_export(
                    node,
                    data,
                    parent_node.type if parent_node is not None else None,
                    grandparent_type,
                )
                if cjs is not None:
                    name, cjs_qualified = cjs
                    kind = "function"
                    binding_locked = True
            elif node.type == "singleton_method" and name:
                ruby_override = _singleton_qualified(node, parent, name, data)
            emitted_qualified = None
            if not skip_generic and kind and name:
                if node.type == "singleton_method" and ruby_override:
                    qualified = ruby_override
                elif ruby_override:
                    if parent and (
                        ruby_override == parent or ruby_override.startswith(parent + ".")
                    ):
                        qualified = ruby_override
                    elif parent:
                        qualified = parent + "." + ruby_override
                    else:
                        qualified = ruby_override
                elif spec_override:
                    if parent and (
                        spec_override == parent or spec_override.startswith(parent + ".")
                    ):
                        qualified = spec_override
                    elif parent:
                        qualified = parent + "." + spec_override
                    else:
                        qualified = spec_override
                elif go_qualified:
                    qualified = go_qualified
                elif param_qualified is not None:
                    qualified = param_qualified
                elif cjs_qualified:
                    qualified = cjs_qualified
                elif override or is_global:
                    qualified, kind = _compose_and_classify(
                        namespace_parent, override, is_global, name, namespace_paths, class_paths
                    )
                else:
                    qualified = parent + "." + name if parent else name
                    if (
                        not binding_locked
                        and kind == "function"
                        and parent_kind in {"class", "interface"}
                    ):
                        kind = "method"
                # Bound every composed qualified name (SEC-2): the capped
                # value is also what children inherit as their parent, so
                # composition stays linear at any nesting depth.
                qualified = _cap_qualified_name(qualified)
                key = _dedup_key(resolved, qualified, kind, data) if resolved is not None else None
                spec_info = None
                if node.type in {
                    "class_specifier",
                    "struct_specifier",
                    "enum_specifier",
                    "union_specifier",
                }:
                    spec_info = (node.child_by_field_name("body") is not None,)
                pending.append(
                    (
                        symbol(
                            name,
                            qualified,
                            kind,
                            node.start_point.row + 1,
                            node.end_point.row + 1,
                            _signature_text(node, data),
                            confidence=result.confidence,
                        ),
                        key,
                        False,
                        spec_info,
                    )
                )
                emitted_qualified = None if suppress_parent else qualified
            child_parent, child_parent_kind = parent, parent_kind
            child_ns, child_scope = namespace_parent, scope_kind
            if emitted_qualified is not None:
                child_parent = emitted_qualified
                child_parent_kind = kind
            elif node.type == "namespace_definition":
                segments = _namespace_segments(node, data)
                child_ns = _cap_qualified_name(
                    ".".join([seg for seg in [namespace_parent, *segments] if seg])
                )
                child_parent = child_ns
                child_parent_kind = "namespace" if child_ns else ""
                child_scope = "namespace"
            elif node.type == "impl_item":
                base = _rust_impl_type_name(node.child_by_field_name("type"), data)
                if base:
                    if parent and (base == parent or base.startswith(parent + ".")):
                        child_parent = base
                    elif parent:
                        child_parent = parent + "." + base
                    else:
                        child_parent = base
                    child_parent = _cap_qualified_name(child_parent)
                    child_parent_kind = "class"
                    child_scope = "impl"
            elif node.type == "foreign_mod_item":
                child_scope = "foreign"
            elif node.type == "friend_declaration":
                child_parent = namespace_parent
                child_parent_kind = "namespace" if namespace_parent else ""
                child_scope = "friend"
            child_grandparent_type = parent_node.type if parent_node is not None else None
            # SEC-5: parameters of a constructor's formal_parameters are
            # the only nodes the parameter-property gate admits; resolve
            # that once here from stack-carried nodes, not per parameter.
            child_in_constructor_params = False
            if (
                node.type == "formal_parameters"
                and parent_node is not None
                and parent_node.type == "method_definition"
            ):
                method_name_node = parent_node.child_by_field_name("name")
                child_in_constructor_params = (
                    method_name_node is not None
                    and _node_text(method_name_node, data) == "constructor"
                )
            stack.extend(
                (
                    child,
                    child_parent,
                    child_parent_kind,
                    node,
                    child_grandparent_type,
                    child_ns,
                    child_scope,
                    child_in_constructor_params,
                )
                for child in reversed(node.named_children)
            )
        result.symbols = _collapse_duplicate_symbols(
            _apply_specifier_dedup(_apply_prototype_dedup(pending))
        )
        return True
    except (LookupError, ValueError, RuntimeError, OSError, MemoryError) as exc:
        result.errors.append(f"Tree-sitter unavailable for {language}: {type(exc).__name__}")
        return False


def heuristic(text: str, language: str, result: Parsed) -> None:
    if not result.symbols:
        declarations = re.compile(
            r"^\s*(?:(?:export|public|private|protected|static|async|abstract|final|open|pub)\s+)*(class|interface|enum|struct|trait|type|function|func|fn|fun|def)\s+(\w+)",
            re.M,
        )
        for match in declarations.finditer(text):
            kind = {
                "func": "function",
                "fn": "function",
                "fun": "function",
                "def": "function",
                "struct": "class",
                "trait": "interface",
            }.get(match[1], match[1])
            line = text.count("\n", 0, match.start()) + 1
            result.symbols.append(
                symbol(match[2], match[2], kind, line, line, match[0].strip(), confidence=0.45)
            )
    for number, line in enumerate(text.splitlines(), 1):
        import_match = re.search(
            r"\b(?:import\s+.*?\s+from\s+|require\s*\(|import\s*|use\s+)[\"']([^\"']+)[\"']", line
        )
        if import_match:
            result.imports.append(dict(module=import_match[1], name="", alias="", line=number))
        else:
            match = re.match(r"\s*(?:import|using|use|require)\s+([\w.:/]+)", line)
            if match:
                result.imports.append(
                    dict(module=match[1].rstrip(";"), name="", alias="", line=number)
                )
        route = re.search(
            r"\b(\w+)\.(get|post|put|patch|delete|options|head)\s*\(\s*[\"']([^\"']+)[\"']",
            line,
            re.I,
        )
        if route:
            result.endpoints.append(
                dict(
                    method=route[2].upper(),
                    path=route[3],
                    handler="<unresolved>",
                    line=number,
                    details={
                        "origin": "route expression heuristic",
                        "schemas": "unknown",
                        "authentication": "unknown",
                    },
                    confidence=0.55,
                )
            )
        for config in re.finditer(r"(?:process\.env\.|\$env:)([A-Za-z_][\w]*)", line):
            result.configurations.append(dict(name=config[1], kind="environment_name", line=number))
        for export in re.finditer(
            r"\bexport\s+(?:default\s+)?(?:class|function|const|interface|type)\s+(\w+)", line
        ):
            result.exports.append(dict(name=export[1], line=number))


def sql_tables(text: str, result: Parsed) -> None:
    # Balanced parentheses preserve nested type arguments and REFERENCES clauses.
    for match in re.finditer(
        r'(?i)\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?["`\[]?([\w.]+)["`\]]?\s*\(', text
    ):
        depth, cursor, start = 1, match.end(), match.end()
        while cursor < len(text) and depth:
            depth += (text[cursor] == "(") - (text[cursor] == ")")
            cursor += 1
        if depth:
            result.errors.append("Unbalanced CREATE TABLE declaration")
            continue
        body = text[start : cursor - 1]
        fields, field_start, nesting = [], 0, 0
        for pos, char in enumerate(body):
            nesting += (char == "(") - (char == ")")
            if char == "," and nesting == 0:
                fields.append((field_start, body[field_start:pos]))
                field_start = pos + 1
        fields.append((field_start, body[field_start:]))
        columns, constraints = [], []
        for offset, definition in fields:
            column = re.match(
                r'\s*["`\[]?(\w+)["`\]]?\s+([\w]+(?:\([^)]*\))?)(.*)', definition, re.S
            )
            if not column:
                continue
            if column[1].upper() in {"CONSTRAINT", "PRIMARY", "FOREIGN", "UNIQUE", "CHECK"}:
                constraints.append(definition.strip())
            else:
                columns.append(
                    dict(
                        name=column[1],
                        data_type=column[2],
                        constraints=column[3].strip(),
                        line=text.count("\n", 0, start + offset) + 1,
                    )
                )
        result.tables.append(
            dict(
                name=match[1],
                line=text.count("\n", 0, match.start()) + 1,
                details={"origin": "SQL DDL heuristic", "constraints": constraints},
                columns=columns,
            )
        )


def manifests(path: Path, text: str, result: Parsed) -> None:
    if path.name == "package.json":
        data = json.loads(text)
        for kind in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
            for name, version in data.get(kind, {}).items():
                result.dependencies.append(
                    dict(
                        name=name,
                        version=str(version),
                        kind=kind,
                        line=next(
                            (
                                i
                                for i, source_line in enumerate(text.splitlines(), 1)
                                if f'"{name}"' in source_line
                            ),
                            1,
                        ),
                    )
                )
    elif path.name == "pyproject.toml":
        data = tomllib.loads(text)
        for entry in data.get("project", {}).get("dependencies", []):
            match = re.match(r"([\w.-]+)(.*)", entry)
            if match:
                result.dependencies.append(
                    dict(
                        name=match[1],
                        version=match[2],
                        kind="runtime",
                        line=next(
                            (
                                i
                                for i, source_line in enumerate(text.splitlines(), 1)
                                if entry in source_line
                            ),
                            1,
                        ),
                    )
                )
        for name, version in data.get("tool", {}).get("poetry", {}).get("dependencies", {}).items():
            result.dependencies.append(
                dict(name=name, version=str(version), kind="runtime", line=1)
            )
    elif path.name.startswith("requirements") and path.suffix == ".txt":
        for number, line in enumerate(text.splitlines(), 1):
            match = re.match(r"([\w.-]+)([^#]*)", line)
            if match:
                result.dependencies.append(
                    dict(name=match[1], version=match[2].strip(), kind="runtime", line=number)
                )


def parse(path: Path, text: str, language: str) -> Parsed:
    result = Parsed()
    try:
        if language == "python":
            result.parser, result.version = "python-ast", "3.11+;jxpi-1"
            tree = ast.parse(text)
            PythonVisitor(result).visit(tree)
            result.status, result.confidence = "parsed", 0.95
        elif language in {"markdown", "text", "ini", "build", "dockerfile"}:
            result.parser, result.status, result.confidence = "text", "text", 1.0
        elif language in {"json", "toml"}:
            (json.loads if language == "json" else tomllib.loads)(text)
            result.parser, result.status, result.confidence = language, "parsed", 1.0
        else:
            if not tree_sitter_parse(text, language, result):
                result.parser, result.status = (
                    "heuristic",
                    "partial" if language != "unknown" else "unsupported",
                )
            heuristic(text, language, result)
        if language == "sql":
            sql_tables(text, result)
        manifests(path, text, result)
    except (SyntaxError, ValueError, TypeError, RecursionError) as exc:
        result.status, result.confidence = "failed", 0.0
        # SyntaxError strings can contain source/secret values; store only location/type.
        result.errors.append(f"{type(exc).__name__} at line {getattr(exc, 'lineno', 'unknown')}")
    result.symbols = _collapse_duplicate_symbols(result.symbols)
    return result
