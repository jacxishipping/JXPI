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


def parser_revision(language: str) -> str:
    try:
        pack = importlib.metadata.version("tree-sitter-language-pack")
    except importlib.metadata.PackageNotFoundError:
        pack = "absent"
    return f"jxpi-2;python-{sys.version_info.major}.{sys.version_info.minor};treesitter-{pack}"


def _name(node: ast.AST) -> str:
    try:
        return ast.unparse(node)
    except (ValueError, RecursionError):
        return "<unknown>"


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
        qualified = ".".join([*self.scope, node.name])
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
            if isinstance(target, ast.Name) and target.id.isupper():
                self.result.symbols.append(
                    symbol(
                        target.id,
                        ".".join([*self.scope, target.id]),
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


NODE_KINDS = {
    "function_declaration": "function",
    "function_definition": "function",
    "function_item": "function",
    "method_definition": "method",
    "method_declaration": "method",
    "method": "method",
    "class_declaration": "class",
    "class_definition": "class",
    "class": "class",
    "class_specifier": "class",
    "struct_item": "class",
    "struct_specifier": "class",
    "interface_declaration": "interface",
    "trait_item": "interface",
    "enum_declaration": "enum",
    "enum_item": "enum",
    "type_alias_declaration": "type",
    "type_spec": "type",
}


def _declarator_name(node, data: bytes) -> tuple[str, str] | None:
    """Resolve a C-family function name from its declarator chain.

    C/C++ ``function_definition`` nodes have no ``name`` field; the
    identifier sits inside nested declarators (function, pointer,
    parenthesized, array, reference). Unwrap via the ``declarator``
    field, bounded to 8 layers, to an identifier leaf. A
    ``qualified_identifier`` leaf (``User::login``) yields the final
    identifier plus its scope-qualified name. Returns
    ``(name, qualified_override)`` where the override is ``""`` unless
    a scope was found, or ``None`` when no identifier leaf is reached
    (degrades to the pre-fix behaviour: no symbol).
    """
    current = node.child_by_field_name("declarator")
    for _ in range(8):
        if current is None:
            return None
        if current.type in {"identifier", "field_identifier", "destructor_name"}:
            return data[current.start_byte : current.end_byte].decode("utf-8"), ""
        if current.type == "qualified_identifier":
            # The grammar nests qualified_identifier on the name side
            # (A::B::f -> scope A, name qualified B::f); walk the chain
            # so the leaf identifier is the name and every scope joins.
            scopes = []
            qualified_node = current
            name = None
            for _ in range(8):
                scope_node = qualified_node.child_by_field_name("scope")
                name_node = qualified_node.child_by_field_name("name")
                if scope_node is not None:
                    scopes.append(data[scope_node.start_byte : scope_node.end_byte].decode("utf-8"))
                if name_node is None:
                    return None
                if name_node.type == "qualified_identifier":
                    qualified_node = name_node
                    continue
                name = data[name_node.start_byte : name_node.end_byte].decode("utf-8")
                break
            if name is None:
                return None
            if not scopes:
                # Bare global scope (``::f``): the grammar gives the
                # qualified_identifier no scope field. It is a plain
                # free function, not a method with a ".f" name.
                return name, ""
            qualified = ".".join(s.replace("::", ".") for s in scopes) + "." + name
            return name, qualified
        next_node = current.child_by_field_name("declarator")
        if next_node is None and current.type in {
            "parenthesized_declarator",
            "reference_declarator",
        }:
            # These declarators carry no "declarator" field; the inner
            # declarator is their single declarator/identifier child.
            for child in current.named_children:
                if child.type.endswith("_declarator") or child.type in {
                    "identifier",
                    "field_identifier",
                    "qualified_identifier",
                    "destructor_name",
                }:
                    next_node = child
                    break
        current = next_node
    return None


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
        stack = [(root, "", "")]
        while stack:
            node, parent, parent_kind = stack.pop()
            kind = NODE_KINDS.get(node.type)
            name_node = node.child_by_field_name("name")
            name = (
                data[name_node.start_byte : name_node.end_byte].decode("utf-8")
                if name_node
                else None
            )
            qualified_override = ""
            if kind and name is None and node.type == "function_definition":
                resolved = _declarator_name(node, data)
                if resolved is not None:
                    name, qualified_override = resolved
                    if qualified_override or parent_kind == "class":
                        kind = "method"
            if kind and name:
                qualified = qualified_override or (parent + "." + name if parent else name)
                signature = (
                    data[node.start_byte : min(node.end_byte, node.start_byte + 300)]
                    .decode("utf-8", errors="replace")
                    .split("\n")[0]
                )
                result.symbols.append(
                    symbol(
                        name,
                        qualified,
                        kind,
                        node.start_point.row + 1,
                        node.end_point.row + 1,
                        signature,
                        confidence=result.confidence,
                    )
                )
                parent = qualified
                parent_kind = kind
            stack.extend((child, parent, parent_kind) for child in reversed(node.named_children))
        return True
    except (LookupError, ValueError, RuntimeError, OSError) as exc:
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
    return result
