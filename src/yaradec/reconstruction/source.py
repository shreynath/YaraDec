"""Print recovered IR as YARA source.

The printer is precedence-aware. Integer 0 and 1 are rendered as false and
true only in a boolean context, because that is how those literals are compiled.
"""

from __future__ import annotations

import re

from yaradec.analysis.expressions import Expr
from yaradec.binary.structures import MetaRecord, RuleRecord, StringRecord
from yaradec.errors import UnsupportedConstruct

_PRIMARY = 100
_PRECEDENCE = {
    "or": 1,
    "and": 2,
    "not": 3,
    "defined": 3,
    "eq": 4,
    "ne": 4,
    "contains": 4,
    "icontains": 4,
    "startswith": 4,
    "istartswith": 4,
    "endswith": 4,
    "iendswith": 4,
    "iequals": 4,
    "matches": 4,
    "lt": 5,
    "gt": 5,
    "le": 5,
    "ge": 5,
    "bitor": 6,
    "bitxor": 7,
    "bitand": 8,
    "shl": 9,
    "shr": 9,
    "add": 10,
    "sub": 10,
    "mul": 11,
    "div": 11,
    "mod": 11,
    "neg": 12,
    "bitnot": 12,
}
_INFIX = {
    "eq": "==",
    "ne": "!=",
    "lt": "<",
    "gt": ">",
    "le": "<=",
    "ge": ">=",
    "and": "and",
    "or": "or",
    "add": "+",
    "sub": "-",
    "mul": "*",
    "mod": "%",
    "shl": "<<",
    "shr": ">>",
    "bitand": "&",
    "bitor": "|",
    "bitxor": "^",
    "contains": "contains",
    "icontains": "icontains",
    "startswith": "startswith",
    "istartswith": "istartswith",
    "endswith": "endswith",
    "iendswith": "iendswith",
    "iequals": "iequals",
    "matches": "matches",
}
_READS = {
    "int8": "int8",
    "int16": "int16",
    "int32": "int32",
    "uint8": "uint8",
    "uint16": "uint16",
    "uint32": "uint32",
    "int8be": "int8be",
    "int16be": "int16be",
    "int32be": "int32be",
    "uint8be": "uint8be",
    "uint16be": "uint16be",
    "uint32be": "uint32be",
}
_RULE_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_STRING_NAME = re.compile(r"^\$(?:[A-Za-z0-9_]*)?$")
_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def render_rules(imports: list[str], rules: list[tuple[RuleRecord, Expr]]) -> str:
    return render_rules_with_condition_text(
        imports,
        [(rule, render_expression(condition, boolean=True)) for rule, condition in rules],
    )


def render_rules_with_condition_text(
    imports: list[str],
    rules: list[tuple[RuleRecord, str]],
) -> str:
    chunks: list[str] = []
    for name in imports:
        _require_ident(name, "module")
        chunks.append(f'import "{_escape(name.encode())}"')
    if imports:
        chunks.append("")
    for rule, condition_text in rules:
        chunks.append(render_rule_with_condition_text(rule, condition_text))
        chunks.append("")
    return "\n".join(chunks).rstrip() + "\n"


def render_rule(rule: RuleRecord, condition: Expr) -> str:
    return render_rule_with_condition_text(
        rule,
        render_expression(condition, boolean=True),
    )


def render_rule_with_condition_text(rule: RuleRecord, condition_text: str) -> str:
    if not condition_text or any(char in condition_text for char in "\r\n"):
        raise UnsupportedConstruct("condition must be one nonempty line")
    if rule.namespace != "default":
        raise UnsupportedConstruct(
            f"namespace {rule.namespace!r} has no source syntax in a single compiled file"
        )
    if not _RULE_NAME.match(rule.identifier):
        raise UnsupportedConstruct(f"rule identifier {rule.identifier!r} cannot be reprinted")
    for tag in rule.tags:
        _require_ident(tag, "tag")
    for string in rule.strings:
        if string.internal_fragment:
            continue
        if not string.supported:
            raise UnsupportedConstruct(
                f"{string.identifier} cannot be reconstructed: {string.unsupported_reason}"
            )
        if not _STRING_NAME.match(string.identifier):
            raise UnsupportedConstruct(
                f"string identifier {string.identifier!r} cannot be reprinted"
            )
    header = []
    if rule.private:
        header.append("private")
    if rule.global_rule:
        header.append("global")
    header.append("rule")
    header.append(rule.identifier)
    if rule.tags:
        header.append(":")
        header.extend(rule.tags)
    lines = [" ".join(header), "{"]
    if rule.metas:
        lines.append("    meta:")
        for meta in rule.metas:
            lines.append(f"        {_meta_line(meta)}")
    visible_strings = [string for string in rule.strings if not string.internal_fragment]
    if visible_strings:
        lines.append("    strings:")
        for string in visible_strings:
            lines.append(f"        {_string_line(string)}")
    lines.append("    condition:")
    lines.append(f"        {condition_text}")
    lines.append("}")
    return "\n".join(lines)


def render_expression(node: Expr, *, boolean: bool = False) -> str:
    if boolean and node.kind == "int" and node.value in {0, 1}:
        return "true" if node.value == 1 else "false"
    if node.kind == "int" and isinstance(node.value, int):
        return str(node.value)
    if node.kind == "float" and isinstance(node.value, float):
        return _float_literal(node.value)
    if node.kind == "float_cast" and len(node.args) == 1:
        # YARA inserts OP_INT_TO_DBL for an integer used by a double operation.
        # Reprint the integer spelling so recompilation preserves that opcode.
        return render_expression(node.args[0])
    if node.kind == "bytes" and isinstance(node.value, bytes):
        return f'"{_escape(node.value)}"'
    if node.kind == "regexp" and isinstance(node.value, str):
        return node.value
    if node.kind == "string_bool" and len(node.args) == 1:
        return render_expression(node.args[0])
    if node.kind == "filesize":
        return "filesize"
    if node.kind == "entrypoint":
        return "entrypoint"
    if node.kind == "string" and isinstance(node.value, str):
        return node.value
    if node.kind == "rule" and isinstance(node.value, str):
        _require_ident(node.value, "rule reference")
        return node.value
    if node.kind == "loop_var" and isinstance(node.value, str):
        _require_ident(node.value, "loop variable")
        return node.value
    if node.kind == "object" and isinstance(node.value, str):
        for part in node.value.split("."):
            _require_ident(part, "object")
        return node.value
    if node.kind == "object_field" and isinstance(node.value, str) and len(node.args) == 1:
        _require_ident(node.value, "object field")
        return f"{render_expression(node.args[0])}.{node.value}"
    if node.kind == "object_index" and len(node.args) == 2:
        return f"{render_expression(node.args[0])}[{render_expression(node.args[1])}]"
    if node.kind == "object_call" and node.args:
        function = render_expression(node.args[0])
        arguments = ", ".join(render_expression(item) for item in node.args[1:])
        return f"{function}({arguments})"
    if node.kind == "field" and isinstance(node.value, str):
        for part in node.value.split("."):
            _require_ident(part, "field")
        return node.value
    if node.kind == "read" and isinstance(node.value, str) and node.value in _READS:
        offset = render_expression(node.args[0])
        return f"{_READS[node.value]}({offset})"
    if node.kind == "found":
        return _string_name(node.args[0])
    if node.kind == "found_at":
        return f"{_string_name(node.args[0])} at {render_expression(node.args[1])}"
    if node.kind == "found_in":
        return (
            f"{_string_name(node.args[0])} in "
            f"({render_expression(node.args[1])}..{render_expression(node.args[2])})"
        )
    if node.kind == "count":
        return _sigil(_string_name(node.args[0]), "#")
    if node.kind == "count_in":
        return (
            f"{_sigil(_string_name(node.args[0]), '#')} in "
            f"({render_expression(node.args[1])}..{render_expression(node.args[2])})"
        )
    if node.kind == "offset":
        return _indexed_sigil(node, "@")
    if node.kind == "length":
        return _indexed_sigil(node, "!")
    if node.kind in {"of", "of_percent"}:
        return _quantified(node)
    if node.kind in {"of_found_in", "of_found_at"}:
        return _quantified_location(node)
    if node.kind == "for":
        return _for_expression(node)
    if node.kind == "not":
        return _prefix("not", node)
    if node.kind == "defined":
        return _prefix("defined", node)
    if node.kind == "neg":
        return _prefix("-", node, tight=True)
    if node.kind == "bitnot":
        return _prefix("~", node, tight=True)
    if node.kind in _INFIX or node.kind == "div":
        return _infix(node)
    raise UnsupportedConstruct(f"cannot print expression kind {node.kind}")


def _infix(node: Expr) -> str:
    symbol = "\\" if node.kind == "div" and not _is_float(node) else _INFIX.get(node.kind, "/")
    if node.kind == "div" and _is_float(node):
        symbol = "/"
    precedence = _PRECEDENCE[node.kind]
    boolean = node.kind in {"and", "or"}
    # Compiler output commonly forms a deeply left-associated chain. Render
    # that spine iteratively so valid large conditions do not depend on
    # Python's recursion limit. Right operands retain the printer's existing
    # parenthesization rules, so non-associative expressions keep their tree.
    right_operands: list[Expr] = []
    cursor = node
    while cursor.kind == node.kind and len(cursor.args) == 2:
        right_operands.append(cursor.args[1])
        cursor = cursor.args[0]
    rendered = [_child(cursor, precedence, right=False, boolean=boolean)]
    rendered.extend(
        _child(item, precedence, right=True, boolean=boolean)
        for item in reversed(right_operands)
    )
    return f" {symbol} ".join(rendered)


def _prefix(word: str, node: Expr, *, tight: bool = False) -> str:
    precedence = _PRECEDENCE[node.kind]
    child = render_expression(node.args[0], boolean=node.kind in {"not", "defined"})
    child_prec = _prec(node.args[0])
    if child_prec < precedence:
        child = f"({child})"
    if tight:
        return f"{word}{child}"
    return f"{word} {child}"


def _child(node: Expr, parent: int, *, right: bool, boolean: bool) -> str:
    rendered = render_expression(node, boolean=boolean)
    child = _prec(node)
    if child < parent or (right and child == parent):
        return f"({rendered})"
    return rendered


def _quantified(node: Expr) -> str:
    quantifier = node.args[0]
    members = node.args[1:]
    head = _quantifier_text(quantifier)
    if node.kind == "of_percent" and quantifier.kind == "int":
        head = f"{quantifier.value}%"
    if node.value == "strings" and members and all(
        member.kind == "string" and member.value == "$" for member in members
    ):
        return f"{head} of them"
    if node.value == "strings":
        collapsed: list[Expr] = []
        anonymous_seen = False
        for member in members:
            if member.kind == "string" and member.value == "$":
                if anonymous_seen:
                    continue
                anonymous_seen = True
            collapsed.append(member)
        members = tuple(collapsed)
    rendered = []
    for member in members:
        if node.value == "rules":
            rendered.append(render_expression(member))
        else:
            rendered.append(_string_name(member))
    return f"{head} of ({', '.join(rendered)})"


def _quantified_location(node: Expr) -> str:
    if not isinstance(node.value, int) or node.value < 0:
        raise UnsupportedConstruct("located string set has an invalid member count")
    member_count = node.value
    expected_tail = 2 if node.kind == "of_found_in" else 1
    if len(node.args) != 1 + member_count + expected_tail:
        raise UnsupportedConstruct("located string set has an invalid shape")
    quantifier = node.args[0]
    members = node.args[1 : 1 + member_count]
    head = _quantifier_text(quantifier)
    rendered = ", ".join(_string_name(member) for member in members)
    if node.kind == "of_found_in":
        start, end = node.args[-2:]
        location = f"in ({render_expression(start)}..{render_expression(end)})"
    else:
        location = f"at {render_expression(node.args[-1])}"
    return f"{head} of ({rendered}) {location}"


def _for_expression(node: Expr) -> str:
    if len(node.args) != 3:
        raise UnsupportedConstruct("for expression has an invalid shape")
    quantifier, iterable, body = node.args
    head = _quantifier_text(quantifier)
    rendered_body = render_expression(body, boolean=True)
    if iterable.kind == "string_set":
        members = ", ".join(_string_name(member) for member in iterable.args)
        return f"for {head} of ({members}) : ({rendered_body})"
    if isinstance(node.value, tuple) and len(node.value) == 2:
        for name in node.value:
            _require_ident(name, "loop variable")
        variable_text = f"{node.value[0]}, {node.value[1]}"
    elif isinstance(node.value, str):
        _require_ident(node.value, "loop variable")
        variable_text = node.value
    else:
        raise UnsupportedConstruct("value iteration has no loop variable")
    if iterable.kind == "range" and len(iterable.args) == 2:
        values = (
            f"{render_expression(iterable.args[0])}.."
            f"{render_expression(iterable.args[1])}"
        )
    elif iterable.kind == "enumeration":
        values = ", ".join(render_expression(member) for member in iterable.args)
    elif iterable.kind == "object_iterable" and len(iterable.args) == 1:
        values = render_expression(iterable.args[0])
        return f"for {head} {variable_text} in {values} : ({rendered_body})"
    else:
        raise UnsupportedConstruct(f"cannot print iteration source {iterable.kind}")
    return f"for {head} {variable_text} in ({values}) : ({rendered_body})"


def _quantifier_text(node: Expr) -> str:
    if node.kind == "undefined":
        return "all"
    if node.kind == "int" and node.value == 1:
        return "any"
    if node.kind == "int" and node.value == 0:
        return "none"
    return render_expression(node)


def _indexed_sigil(node: Expr, sigil: str) -> str:
    name = _sigil(_string_name(node.args[0]), sigil)
    index = node.args[1]
    if index.kind == "int" and index.value == 1:
        return name
    return f"{name}[{render_expression(index)}]"


def _string_name(node: Expr) -> str:
    if node.kind != "string" or not isinstance(node.value, str):
        raise UnsupportedConstruct("expected a string identifier")
    if not _STRING_NAME.match(node.value):
        raise UnsupportedConstruct(f"string identifier {node.value!r} cannot be reprinted")
    return node.value


def _sigil(identifier: str, sigil: str) -> str:
    if not identifier.startswith("$"):
        raise UnsupportedConstruct(f"string identifier {identifier!r} has no '$' prefix")
    return sigil + identifier[1:]


def _prec(node: Expr) -> int:
    return _PRECEDENCE.get(node.kind, _PRIMARY)


def _is_float(node: Expr) -> bool:
    return any(arg.kind in {"float", "float_cast"} for arg in node.args)


def _float_literal(number: float) -> str:
    if number != number or number in {float("inf"), float("-inf")}:
        raise UnsupportedConstruct("non-finite float cannot be reprinted")
    text = format(number, ".16g")
    if "e" not in text and "." not in text:
        text += ".0"
    return text


def _meta_line(meta: MetaRecord) -> str:
    _require_ident(meta.identifier, "meta")
    if meta.boolean is not None:
        value = "true" if meta.boolean else "false"
    elif meta.integer is not None:
        value = str(meta.integer)
    elif meta.text is not None:
        value = f'"{_escape(meta.text.encode())}"'
    else:
        raise UnsupportedConstruct(f"meta {meta.identifier} has no value")
    return f"{meta.identifier} = {value}"


def _string_line(string: StringRecord) -> str:
    preserve_ascii = any(
        item in string.modifiers for item in ("wide", "base64", "base64wide")
    )
    modifiers = [
        item for item in string.modifiers if item != "ascii" or preserve_ascii
    ]
    suffix = (" " + " ".join(modifiers)) if modifiers else ""
    if string.source_pattern is not None:
        return f"{string.identifier} = {string.source_pattern}{suffix}"
    return f"{string.identifier} = \"{_escape(string.payload)}\"{suffix}"


def _escape(payload: bytes) -> str:
    pieces: list[str] = []
    for byte in payload:
        if byte == 0x5C:
            pieces.append("\\\\")
        elif byte == 0x22:
            pieces.append('\\"')
        elif byte == 0x0A:
            pieces.append("\\n")
        elif byte == 0x0D:
            pieces.append("\\r")
        elif byte == 0x09:
            pieces.append("\\t")
        elif 32 <= byte < 127:
            pieces.append(chr(byte))
        else:
            pieces.append(f"\\x{byte:02x}")
    return "".join(pieces)


def _require_ident(name: str, what: str) -> None:
    if not _IDENT.match(name):
        raise UnsupportedConstruct(f"{what} {name!r} cannot be reprinted")
