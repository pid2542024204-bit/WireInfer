"""Static and expression validation for :mod:`wireinfer.spec`.

No expression in a ProtocolSpec is ever passed to ``eval``.  The small grammar
below is parsed with :mod:`ast`, checked node-by-node, and interpreted by an
explicit evaluator.
"""

from __future__ import annotations

import ast
import operator
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final

from wireinfer.errors import SpecValidationError
from wireinfer.inference.checksums import ALGORITHMS
from wireinfer.models import (
    CURRENT_SCHEMA_VERSION,
    ByteOrder,
    FieldRole,
    FieldSpec,
    MessageTypeSpec,
    ProtocolSpec,
    ValidationRule,
)

_MAX_POSITION_EXPRESSION_LENGTH: Final = 256
_MAX_RULE_EXPRESSION_LENGTH: Final = 1024
_MAX_EXPRESSION_NODES: Final = 128
_MAX_EXPRESSION_INTEGER: Final = (1 << 128) - 1
_POSITION_SPECIAL_NAMES: Final = frozenset({"message_length", "checksum_start"})
_RULE_SPECIAL_NAMES: Final = frozenset({"message", "message_length", "checksum_start"})
_CHECKSUM_WIDTHS: Final = {algorithm.name: algorithm.width for algorithm in ALGORITHMS}
_SUPPORTED_LENGTH_SEMANTICS: Final = {
    "frame_length",
    "payload",
    "payload_length",
    "remaining",
    "remaining_after_field",
    "remaining_length",
    "total",
    "total_frame_length",
    "total_length",
    "value_plus_constant",
}
_NUMERIC_ROLES: Final = {
    FieldRole.MESSAGE_TYPE,
    FieldRole.ENUM,
    FieldRole.FLAGS,
    FieldRole.LENGTH,
    FieldRole.COUNTER,
    FieldRole.INTEGER,
    FieldRole.TIMESTAMP,
    FieldRole.CHECKSUM,
}
_INTEGER_WIDTHS: Final = {
    "u1": 1,
    "u2": 2,
    "u4": 4,
    "u8": 8,
    "s1": 1,
    "s2": 2,
    "s4": 4,
    "s8": 8,
    "uint8": 1,
    "uint16": 2,
    "uint32": 4,
    "uint64": 8,
    "int8": 1,
    "int16": 2,
    "int32": 4,
    "int64": 8,
}
_RAW_DATA_TYPES: Final = {"bytes", "raw", "bytearray"}


class _ExpressionError(ValueError):
    """An unsupported or unresolved ProtocolSpec expression."""


@dataclass(frozen=True, slots=True, order=True)
class SpecIssue:
    """One actionable static ProtocolSpec diagnostic."""

    path: str
    code: str
    message: str
    severity: str = "error"

    def to_dict(self) -> dict[str, str]:
        return {
            "path": self.path,
            "code": self.code,
            "message": self.message,
            "severity": self.severity,
        }


def _parse_expression(expression: str, *, maximum_length: int) -> ast.expr:
    if len(expression) > maximum_length:
        raise _ExpressionError(f"expression exceeds the {maximum_length}-character limit")
    try:
        parsed = ast.parse(expression, mode="eval")
    except SyntaxError as exc:
        raise _ExpressionError(f"invalid expression syntax: {exc.msg}") from exc
    except ValueError as exc:
        raise _ExpressionError(f"invalid expression syntax: {exc}") from exc
    if sum(1 for _ in ast.walk(parsed)) > _MAX_EXPRESSION_NODES:
        raise _ExpressionError(
            f"expression exceeds the {_MAX_EXPRESSION_NODES}-node complexity limit"
        )
    return parsed.body


def _integer_literal(node: ast.AST) -> int | None:
    if (
        isinstance(node, ast.Constant)
        and isinstance(node.value, int)
        and not isinstance(node.value, bool)
    ):
        return node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        inner = _integer_literal(node.operand)
        if inner is not None:
            return inner if isinstance(node.op, ast.UAdd) else -inner
    return None


def _check_position_node(node: ast.AST, allowed_names: set[str]) -> None:
    literal = _integer_literal(node)
    if literal is not None:
        if abs(literal) > _MAX_EXPRESSION_INTEGER:
            raise _ExpressionError("integer literal exceeds the 128-bit expression limit")
        return
    if isinstance(node, ast.Name):
        if node.id not in allowed_names | set(_POSITION_SPECIAL_NAMES):
            raise _ExpressionError(f"unknown field or position name {node.id!r}")
        return
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        _check_position_node(node.operand, allowed_names)
        return
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub, ast.Mult)):
        if (
            isinstance(node.op, ast.Mult)
            and _integer_literal(node.left) is None
            and _integer_literal(node.right) is None
        ):
            raise _ExpressionError("multiplication requires an integer literal operand")
        _check_position_node(node.left, allowed_names)
        _check_position_node(node.right, allowed_names)
        return
    raise _ExpressionError(
        "unsupported position expression; use integers, field names, message_length, "
        "checksum_start, +, -, or multiplication by an integer constant"
    )


def _position_tree(expression: str, allowed_names: set[str]) -> ast.expr:
    tree = _parse_expression(expression, maximum_length=_MAX_POSITION_EXPRESSION_LENGTH)
    _check_position_node(tree, allowed_names)
    return tree


def _evaluate_integer_node(node: ast.AST, values: Mapping[str, Any]) -> int:
    literal = _integer_literal(node)
    if literal is not None:
        return literal
    if isinstance(node, ast.Name):
        if node.id not in values:
            raise _ExpressionError(f"expression value {node.id!r} is unavailable")
        value = values[node.id]
        if isinstance(value, bool) or not isinstance(value, int):
            raise _ExpressionError(f"expression value {node.id!r} is not an integer")
        return value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        value = _evaluate_integer_node(node.operand, values)
        return value if isinstance(node.op, ast.UAdd) else -value
    if isinstance(node, ast.BinOp):
        left = _evaluate_integer_node(node.left, values)
        right = _evaluate_integer_node(node.right, values)
        if isinstance(node.op, ast.Add):
            result = left + right
        elif isinstance(node.op, ast.Sub):
            result = left - right
        elif isinstance(node.op, ast.Mult):
            result = left * right
        else:
            raise _ExpressionError("unsupported integer expression operator")
        if abs(result) > _MAX_EXPRESSION_INTEGER:
            raise _ExpressionError("integer result exceeds the 128-bit expression limit")
        return result
    raise _ExpressionError("unsupported integer expression node")


def _evaluate_position(expression: int | str, values: Mapping[str, Any]) -> int:
    if isinstance(expression, bool):
        raise _ExpressionError("boolean values are not positions")
    if isinstance(expression, int):
        return expression
    tree = _position_tree(expression, set(values))
    return _evaluate_integer_node(tree, values)


def _rule_names(node: ast.AST) -> set[str]:
    return {
        item.id for item in ast.walk(node) if isinstance(item, ast.Name) and item.id not in {"len"}
    }


def _normalized_checksum_algorithm(value: str) -> str:
    return value.strip().lower().replace("-", "_")


def _numeric_width(field: FieldSpec) -> int | None:
    normalized = field.data_type.lower().replace("-", "").replace("_", "")
    if normalized in _RAW_DATA_TYPES and not isinstance(field.constant, int):
        return None
    declared = _INTEGER_WIDTHS.get(normalized)
    if declared is not None:
        return declared
    if (
        (field.role in _NUMERIC_ROLES or isinstance(field.constant, int))
        and isinstance(field.size, int)
        and field.size in {1, 2, 4, 8}
    ):
        return field.size
    return None


def _check_rule_node(node: ast.AST, allowed_names: set[str]) -> None:
    if isinstance(node, ast.Constant):
        if isinstance(node.value, (bool, int, str, bytes)) or node.value is None:
            if isinstance(node.value, int) and abs(node.value) > _MAX_EXPRESSION_INTEGER:
                raise _ExpressionError("integer literal exceeds the 128-bit expression limit")
            return
        raise _ExpressionError("rule constants must be bool, int, str, bytes, or null")
    if isinstance(node, ast.Name):
        if node.id not in allowed_names | set(_RULE_SPECIAL_NAMES):
            raise _ExpressionError(f"unknown field or rule name {node.id!r}")
        return
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        if len(node.elts) > 64:
            raise _ExpressionError("rule literal contains more than 64 entries")
        for element in node.elts:
            _check_rule_node(element, allowed_names)
        return
    if isinstance(node, ast.Call):
        if (
            not isinstance(node.func, ast.Name)
            or node.func.id != "len"
            or len(node.args) != 1
            or node.keywords
            or not isinstance(node.args[0], ast.Name)
            or node.args[0].id != "message"
        ):
            raise _ExpressionError("the only supported rule call is len(message)")
        return
    if isinstance(node, ast.UnaryOp) and isinstance(
        node.op, (ast.Not, ast.UAdd, ast.USub, ast.Invert)
    ):
        _check_rule_node(node.operand, allowed_names)
        return
    if isinstance(node, ast.BoolOp) and isinstance(node.op, (ast.And, ast.Or)):
        for value in node.values:
            _check_rule_node(value, allowed_names)
        return
    if isinstance(node, ast.BinOp) and isinstance(
        node.op,
        (
            ast.Add,
            ast.Sub,
            ast.Mult,
            ast.Mod,
            ast.BitAnd,
            ast.BitOr,
            ast.BitXor,
            ast.LShift,
            ast.RShift,
        ),
    ):
        if (
            isinstance(node.op, ast.Mult)
            and _integer_literal(node.left) is None
            and _integer_literal(node.right) is None
        ):
            raise _ExpressionError("multiplication requires an integer literal operand")
        _check_rule_node(node.left, allowed_names)
        _check_rule_node(node.right, allowed_names)
        return
    if isinstance(node, ast.Compare):
        if not all(
            isinstance(
                comparison,
                (ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.In, ast.NotIn),
            )
            for comparison in node.ops
        ):
            raise _ExpressionError("unsupported comparison operator")
        _check_rule_node(node.left, allowed_names)
        for comparator in node.comparators:
            _check_rule_node(comparator, allowed_names)
        return
    raise _ExpressionError(
        f"unsupported rule syntax {type(node).__name__}; attributes, subscripts, "
        "comprehensions, and arbitrary calls are forbidden"
    )


def _rule_tree(expression: str, allowed_names: set[str]) -> ast.expr:
    tree = _parse_expression(expression, maximum_length=_MAX_RULE_EXPRESSION_LENGTH)
    _check_rule_node(tree, allowed_names)
    return tree


_BINARY_OPERATORS: dict[type[ast.operator], Any] = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Mod: operator.mod,
    ast.BitAnd: operator.and_,
    ast.BitOr: operator.or_,
    ast.BitXor: operator.xor,
    ast.LShift: operator.lshift,
    ast.RShift: operator.rshift,
}
_COMPARISON_OPERATORS: dict[type[ast.cmpop], Any] = {
    ast.Eq: operator.eq,
    ast.NotEq: operator.ne,
    ast.Lt: operator.lt,
    ast.LtE: operator.le,
    ast.Gt: operator.gt,
    ast.GtE: operator.ge,
    ast.In: lambda left, right: left in right,
    ast.NotIn: lambda left, right: left not in right,
}


def _evaluate_rule_node(node: ast.AST, values: Mapping[str, Any]) -> Any:
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        if node.id not in values:
            raise _ExpressionError(f"rule value {node.id!r} is unavailable")
        return values[node.id]
    if isinstance(node, ast.List):
        return [_evaluate_rule_node(item, values) for item in node.elts]
    if isinstance(node, ast.Tuple):
        return tuple(_evaluate_rule_node(item, values) for item in node.elts)
    if isinstance(node, ast.Set):
        return {_evaluate_rule_node(item, values) for item in node.elts}
    if isinstance(node, ast.Call):
        message = values.get("message")
        if not isinstance(message, bytes):
            raise _ExpressionError("message bytes are unavailable")
        return len(message)
    if isinstance(node, ast.UnaryOp):
        value = _evaluate_rule_node(node.operand, values)
        if isinstance(node.op, ast.Not):
            return not value
        if isinstance(value, bool) or not isinstance(value, int):
            raise _ExpressionError("arithmetic rule operands must be integers")
        if isinstance(node.op, ast.UAdd):
            result = +value
        elif isinstance(node.op, ast.USub):
            result = -value
        elif isinstance(node.op, ast.Invert):
            result = ~value
        else:
            raise _ExpressionError("unsupported unary operator")
        if abs(result) > _MAX_EXPRESSION_INTEGER:
            raise _ExpressionError("integer result exceeds the 128-bit expression limit")
        return result
    if isinstance(node, ast.BoolOp):
        if isinstance(node.op, ast.And):
            return all(bool(_evaluate_rule_node(item, values)) for item in node.values)
        return any(bool(_evaluate_rule_node(item, values)) for item in node.values)
    if isinstance(node, ast.BinOp):
        function = _BINARY_OPERATORS.get(type(node.op))
        if function is None:
            raise _ExpressionError("unsupported binary operator")
        left = _evaluate_rule_node(node.left, values)
        right = _evaluate_rule_node(node.right, values)
        if (
            isinstance(left, bool)
            or not isinstance(left, int)
            or isinstance(right, bool)
            or not isinstance(right, int)
        ):
            raise _ExpressionError("arithmetic rule operands must be integers")
        if isinstance(node.op, (ast.LShift, ast.RShift)) and not 0 <= right <= 128:
            raise _ExpressionError("shift count must be between 0 and 128")
        result = function(left, right)
        if not isinstance(result, int) or abs(result) > _MAX_EXPRESSION_INTEGER:
            raise _ExpressionError("integer result exceeds the 128-bit expression limit")
        return result
    if isinstance(node, ast.Compare):
        left = _evaluate_rule_node(node.left, values)
        for comparison, right_node in zip(node.ops, node.comparators, strict=True):
            right = _evaluate_rule_node(right_node, values)
            function = _COMPARISON_OPERATORS.get(type(comparison))
            if function is None or not function(left, right):
                return False
            left = right
        return True
    raise _ExpressionError("unsupported rule expression node")


def _evaluate_rule(expression: str, values: Mapping[str, Any]) -> bool:
    tree = _rule_tree(expression, set(values))
    try:
        result = _evaluate_rule_node(tree, values)
    except (ArithmeticError, TypeError, ValueError) as exc:
        if isinstance(exc, _ExpressionError):
            raise
        raise _ExpressionError(f"rule evaluation failed: {exc}") from exc
    if not isinstance(result, bool):
        raise _ExpressionError("validation rule must evaluate to a boolean")
    return result


def _split_covered_range(expression: str) -> tuple[str, str]:
    stripped = expression.strip()
    if stripped.startswith("[") and stripped.endswith("]"):
        stripped = stripped[1:-1].strip()
    if stripped.count(":") != 1:
        raise _ExpressionError("covered_range must have the form '[start:end]' or 'start:end'")
    start, end = (part.strip() for part in stripped.split(":", 1))
    if not start or not end:
        raise _ExpressionError("covered_range endpoints cannot be empty")
    return start, end


def _evaluate_covered_range(expression: str, values: Mapping[str, Any]) -> tuple[int, int]:
    start_expression, end_expression = _split_covered_range(expression)
    return (
        _evaluate_position(start_expression, values),
        _evaluate_position(end_expression, values),
    )


def _add_expression_issue(
    issues: list[SpecIssue],
    *,
    path: str,
    expression: str,
    allowed_names: set[str],
    rule: bool,
) -> set[str] | None:
    try:
        if rule:
            tree = _rule_tree(expression, allowed_names)
        else:
            tree = _position_tree(expression, allowed_names)
    except _ExpressionError as exc:
        issues.append(SpecIssue(path, "invalid_expression", str(exc)))
        return None
    return _rule_names(tree)


def _check_rules(
    issues: list[SpecIssue],
    rules: tuple[ValidationRule, ...],
    *,
    path: str,
    allowed_names: set[str],
    checksum_available: bool,
) -> None:
    for index, rule in enumerate(rules):
        expression_path = f"{path}[{index}].expression"
        names = _add_expression_issue(
            issues,
            path=expression_path,
            expression=rule.expression,
            allowed_names=allowed_names,
            rule=True,
        )
        if names is not None and "checksum_start" in names and not checksum_available:
            issues.append(
                SpecIssue(
                    expression_path,
                    "missing_checksum_start",
                    "rule references checksum_start but no applicable checksum field exists",
                )
            )


def _known_extent(spec: ProtocolSpec, message_type: MessageTypeSpec) -> int | None:
    if message_type.fixed_size is not None:
        return message_type.fixed_size
    if spec.framing.fixed_size is not None:
        return spec.framing.fixed_size
    return None


def _check_static_layout(
    issues: list[SpecIssue], spec: ProtocolSpec, message_type: MessageTypeSpec, path: str
) -> None:
    if not all(
        isinstance(field.offset, int) and isinstance(field.size, int)
        for field in message_type.fields
    ):
        return
    ordered = sorted(message_type.fields, key=lambda field: int(field.offset))
    cursor = 0
    for field in ordered:
        assert isinstance(field.offset, int)
        assert isinstance(field.size, int)
        if field.offset != cursor:
            relation = "overlap" if field.offset < cursor else "gap"
            issues.append(
                SpecIssue(
                    f"{path}.fields",
                    f"field_{relation}",
                    f"static layout has a {relation} before field {field.name!r}; "
                    "represent every unresolved byte with an explicit unknown field",
                )
            )
        cursor = max(cursor, field.offset + field.size)
    extent = _known_extent(spec, message_type)
    if extent is not None and cursor != extent:
        issues.append(
            SpecIssue(
                f"{path}.fields",
                "incomplete_field_coverage",
                f"static fields cover {cursor} bytes but the declared message size is {extent}",
            )
        )


def _check_field_representation(
    issues: list[SpecIssue], spec: ProtocolSpec, field: FieldSpec, path: str
) -> None:
    width = _numeric_width(field)
    normalized_type = field.data_type.lower().replace("-", "").replace("_", "")
    declared_width = _INTEGER_WIDTHS.get(normalized_type)
    if declared_width is not None and isinstance(field.size, int) and field.size != declared_width:
        issues.append(
            SpecIssue(
                f"{path}.data_type",
                "numeric_width_mismatch",
                f"data_type {field.data_type!r} requires {declared_width} byte(s), but "
                f"field size is {field.size}",
            )
        )
    effective_order = field.byte_order
    if effective_order in {None, ByteOrder.UNKNOWN}:
        effective_order = spec.byte_order
    if width is not None and width > 1 and effective_order is ByteOrder.UNKNOWN:
        issues.append(
            SpecIssue(
                f"{path}.byte_order",
                "unknown_numeric_byte_order",
                "multi-byte numeric fields require a known field or protocol byte order",
                severity="warning",
            )
        )
    if field.role in {FieldRole.CONSTANT, FieldRole.MAGIC} and field.constant is None:
        issues.append(
            SpecIssue(
                f"{path}.constant",
                "missing_constant",
                "constant and magic fields require an expected constant value",
            )
        )
    if field.constant is None or not isinstance(field.size, int):
        return
    encoded_size: int | None = None
    if isinstance(field.constant, bytes):
        encoded_size = len(field.constant)
    elif isinstance(field.constant, str):
        encoding = "ascii" if normalized_type == "ascii" else "utf-8"
        try:
            encoded_size = len(field.constant.encode(encoding))
        except UnicodeEncodeError:
            encoded_size = None
    elif isinstance(field.constant, (list, tuple)) and all(
        isinstance(item, int) and not isinstance(item, bool) and 0 <= item <= 255
        for item in field.constant
    ):
        encoded_size = len(field.constant)
    elif isinstance(field.constant, int) and not isinstance(field.constant, bool):
        signed = field.signed if field.signed is not None else field.constant < 0
        try:
            field.constant.to_bytes(field.size, "big", signed=signed)
        except OverflowError:
            issues.append(
                SpecIssue(
                    f"{path}.constant",
                    "constant_overflow",
                    f"integer constant does not fit in {field.size} byte(s)",
                )
            )
    if encoded_size is not None and encoded_size != field.size:
        issues.append(
            SpecIssue(
                f"{path}.constant",
                "constant_size_mismatch",
                f"encoded constant contains {encoded_size} bytes but field size is {field.size}",
            )
        )


def _check_evidence_refs(
    issues: list[SpecIssue], refs: tuple[str, ...], known: set[str], path: str
) -> None:
    for index, reference in enumerate(refs):
        if reference not in known:
            issues.append(
                SpecIssue(
                    f"{path}[{index}]",
                    "unknown_evidence_reference",
                    f"evidence reference {reference!r} is not defined in evidence_references",
                )
            )


def _check_checksum_parameters(
    issues: list[SpecIssue], algorithm: str, parameters: Mapping[str, Any], path: str
) -> None:
    normalized_algorithm = _normalized_checksum_algorithm(algorithm)
    crc_keys = {"polynomial", "poly", "init", "xorout", "reflect_input", "refin"}
    simple_keys = {"initial"}
    allowed = crc_keys if normalized_algorithm.startswith("crc") else simple_keys
    unknown = sorted(set(parameters) - allowed)
    if unknown:
        issues.append(
            SpecIssue(
                path,
                "unsupported_checksum_parameter",
                f"unsupported {algorithm} parameter(s): {', '.join(unknown)}",
            )
        )
    for canonical, alias in (("polynomial", "poly"), ("reflect_input", "refin")):
        if (
            canonical in parameters
            and alias in parameters
            and parameters[canonical] != parameters[alias]
        ):
            issues.append(
                SpecIssue(
                    path,
                    "conflicting_checksum_parameters",
                    f"checksum parameters {canonical!r} and {alias!r} conflict",
                )
            )
    for name, value in parameters.items():
        if name in {"reflect_input", "refin"}:
            valid = isinstance(value, bool)
        else:
            valid = isinstance(value, int) and not isinstance(value, bool) and value >= 0
        if not valid:
            issues.append(
                SpecIssue(
                    f"{path}.{name}",
                    "invalid_checksum_parameter",
                    f"checksum parameter {name!r} has an invalid value",
                )
            )
            continue
        width = _CHECKSUM_WIDTHS.get(normalized_algorithm)
        if (
            width is not None
            and isinstance(value, int)
            and not isinstance(value, bool)
            and value > (1 << (width * 8)) - 1
        ):
            issues.append(
                SpecIssue(
                    f"{path}.{name}",
                    "checksum_parameter_out_of_range",
                    f"checksum parameter {name!r} does not fit in {width * 8} bits",
                )
            )


def inspect_protocol_spec(spec: ProtocolSpec) -> tuple[SpecIssue, ...]:
    """Return deterministic static diagnostics without parsing sample data."""

    if not isinstance(spec, ProtocolSpec):
        raise TypeError("spec must be a ProtocolSpec")
    issues: list[SpecIssue] = []
    if spec.schema_version != CURRENT_SCHEMA_VERSION:
        issues.append(
            SpecIssue(
                "$.schema_version",
                "unsupported_schema_version",
                f"unsupported schema_version {spec.schema_version!r}",
            )
        )

    evidence = set(spec.evidence_references)
    _check_evidence_refs(issues, spec.framing.evidence_refs, evidence, "$.framing.evidence_refs")
    checksum_definitions = {definition.name: definition for definition in spec.checksum_definitions}
    checksum_fields: dict[str, list[tuple[str, Any]]] = {
        definition.name: [] for definition in spec.checksum_definitions
    }
    all_field_sets = [{field.name for field in message.fields} for message in spec.message_types]
    common_fields = set.intersection(*all_field_sets) if all_field_sets else set()
    every_message_has_checksum = all(
        any(field.role is FieldRole.CHECKSUM for field in message.fields)
        for message in spec.message_types
    )
    _check_rules(
        issues,
        spec.validation_rules,
        path="$.validation_rules",
        allowed_names=common_fields,
        checksum_available=every_message_has_checksum,
    )

    for message_index, message in enumerate(spec.message_types):
        message_path = f"$.message_types[{message_index}]"
        field_names = {field.name for field in message.fields}
        numeric_field_names = {
            field.name for field in message.fields if _numeric_width(field) is not None
        }
        message_checksum_fields = [
            field for field in message.fields if field.role is FieldRole.CHECKSUM
        ]
        _check_evidence_refs(
            issues, message.evidence_refs, evidence, f"{message_path}.evidence_refs"
        )
        _check_static_layout(issues, spec, message, message_path)
        extent = _known_extent(spec, message)
        for rule_index, match_rule in enumerate(message.match_rules):
            if extent is not None and match_rule.offset + len(match_rule.value) > extent:
                issues.append(
                    SpecIssue(
                        f"{message_path}.match_rules[{rule_index}]",
                        "match_rule_out_of_bounds",
                        "match rule extends beyond the declared message size",
                    )
                )
        available_fields: set[str] = set()
        for field_index, field in enumerate(message.fields):
            field_path = f"{message_path}.fields[{field_index}]"
            for attribute, expression in (("offset", field.offset), ("size", field.size)):
                if isinstance(expression, str):
                    names = _add_expression_issue(
                        issues,
                        path=f"{field_path}.{attribute}",
                        expression=expression,
                        allowed_names=available_fields,
                        rule=False,
                    )
                    if names is not None and "checksum_start" in names:
                        if not message_checksum_fields:
                            issues.append(
                                SpecIssue(
                                    f"{field_path}.{attribute}",
                                    "missing_checksum_start",
                                    "expression references checksum_start but this message "
                                    "has no checksum field",
                                )
                            )
                        elif field.role is FieldRole.CHECKSUM and attribute == "offset":
                            issues.append(
                                SpecIssue(
                                    f"{field_path}.offset",
                                    "circular_checksum_start",
                                    "a checksum field offset cannot reference checksum_start",
                                )
                            )
            _check_rules(
                issues,
                field.validation_rules,
                path=f"{field_path}.validation_rules",
                allowed_names=field_names | {"value"},
                checksum_available=bool(message_checksum_fields),
            )
            _check_evidence_refs(
                issues, field.evidence_refs, evidence, f"{field_path}.evidence_refs"
            )
            _check_field_representation(issues, spec, field, field_path)
            if field.checksum_ref is not None:
                definition = checksum_definitions.get(field.checksum_ref)
                if definition is None:
                    issues.append(
                        SpecIssue(
                            f"{field_path}.checksum_ref",
                            "unknown_checksum_reference",
                            f"checksum definition {field.checksum_ref!r} does not exist",
                        )
                    )
                else:
                    checksum_fields[field.checksum_ref].append((message.name, field))
                    if definition.field_name != field.name:
                        issues.append(
                            SpecIssue(
                                f"{field_path}.checksum_ref",
                                "checksum_field_mismatch",
                                f"definition {definition.name!r} names field "
                                f"{definition.field_name!r}, not {field.name!r}",
                            )
                        )
                    if field.role is not FieldRole.CHECKSUM:
                        issues.append(
                            SpecIssue(
                                f"{field_path}.role",
                                "checksum_role_mismatch",
                                "a field with checksum_ref must use the checksum role",
                            )
                        )
            if _numeric_width(field) is not None:
                available_fields.add(field.name)
        if message.size_expression is not None:
            names = _add_expression_issue(
                issues,
                path=f"{message_path}.size_expression",
                expression=message.size_expression,
                allowed_names=numeric_field_names,
                rule=False,
            )
            if names is not None and "checksum_start" in names and not message_checksum_fields:
                issues.append(
                    SpecIssue(
                        f"{message_path}.size_expression",
                        "missing_checksum_start",
                        "size expression references checksum_start but this message has no "
                        "checksum field",
                    )
                )

    for definition_index, definition in enumerate(spec.checksum_definitions):
        path = f"$.checksum_definitions[{definition_index}]"
        normalized_algorithm = _normalized_checksum_algorithm(definition.algorithm)
        if normalized_algorithm not in _CHECKSUM_WIDTHS:
            issues.append(
                SpecIssue(
                    f"{path}.algorithm",
                    "unsupported_checksum_algorithm",
                    f"checksum algorithm {definition.algorithm!r} is not supported",
                )
            )
        _check_checksum_parameters(
            issues, definition.algorithm, definition.parameters, f"{path}.parameters"
        )
        referenced_fields = checksum_fields.get(definition.name, [])
        if not referenced_fields:
            issues.append(
                SpecIssue(
                    f"{path}.field_name",
                    "unreferenced_checksum_definition",
                    f"no checksum field references definition {definition.name!r}",
                )
            )
        expected_width = _CHECKSUM_WIDTHS.get(normalized_algorithm)
        for message_name, field in referenced_fields:
            if (
                expected_width is not None
                and isinstance(field.size, int)
                and field.size != expected_width
            ):
                issues.append(
                    SpecIssue(
                        f"{path}.algorithm",
                        "checksum_width_mismatch",
                        f"{definition.algorithm} produces {expected_width} byte(s), but "
                        f"{message_name}.{field.name} has size {field.size}",
                    )
                )
        relevant_messages = [
            message
            for message in spec.message_types
            if any(
                field.name == definition.field_name and field.checksum_ref == definition.name
                for field in message.fields
            )
        ]
        try:
            start_expression, end_expression = _split_covered_range(definition.covered_range)
        except _ExpressionError as exc:
            issues.append(SpecIssue(f"{path}.covered_range", "invalid_covered_range", str(exc)))
        else:
            if not relevant_messages:
                issues.append(
                    SpecIssue(
                        f"{path}.field_name",
                        "unknown_checksum_field",
                        f"checksum field {definition.field_name!r} is not declared",
                    )
                )
            for message in relevant_messages:
                allowed = {
                    field.name for field in message.fields if _numeric_width(field) is not None
                }
                for expression in (start_expression, end_expression):
                    _add_expression_issue(
                        issues,
                        path=f"{path}.covered_range",
                        expression=expression,
                        allowed_names=allowed,
                        rule=False,
                    )
        if (
            expected_width is not None
            and expected_width > 1
            and definition.stored_endian is ByteOrder.UNKNOWN
        ):
            issues.append(
                SpecIssue(
                    f"{path}.stored_endian",
                    "unknown_checksum_byte_order",
                    "multi-byte stored checksums require a known byte order",
                    severity="warning",
                )
            )

    framing = spec.framing
    if (
        framing.length_semantics is not None
        and framing.length_semantics.lower() not in _SUPPORTED_LENGTH_SEMANTICS
    ):
        issues.append(
            SpecIssue(
                "$.framing.length_semantics",
                "unsupported_length_semantics",
                f"length semantics {framing.length_semantics!r} are not supported",
            )
        )
    if (
        framing.length_field_offset is not None
        and framing.length_field_size is not None
        and framing.maximum_size is not None
        and framing.length_field_offset + framing.length_field_size > framing.maximum_size
    ):
        issues.append(
            SpecIssue(
                "$.framing.length_field_offset",
                "length_field_out_of_bounds",
                "framing length field extends beyond maximum_size",
            )
        )
    if framing.byte_order is ByteOrder.UNKNOWN and (framing.length_field_size or 1) > 1:
        issues.append(
            SpecIssue(
                "$.framing.byte_order",
                "unknown_length_byte_order",
                "multi-byte framing length fields require a known byte order",
            )
        )
    return tuple(sorted(set(issues)))


def assert_valid_protocol_spec(spec: ProtocolSpec) -> ProtocolSpec:
    """Raise :class:`SpecValidationError` if cross-field validation fails."""

    issues = tuple(issue for issue in inspect_protocol_spec(spec) if issue.severity == "error")
    if issues:
        details = "; ".join(f"{issue.path}: {issue.message}" for issue in issues)
        raise SpecValidationError(
            f"ProtocolSpec failed static validation with {len(issues)} error(s): {details}"
        )
    return spec


def validate_protocol_spec(spec: ProtocolSpec) -> ProtocolSpec:
    """Validate and return ``spec`` for convenient composition."""

    return assert_valid_protocol_spec(spec)


def validate_spec(spec: ProtocolSpec) -> ProtocolSpec:
    """Short public alias for :func:`validate_protocol_spec`."""

    return validate_protocol_spec(spec)


__all__ = [
    "SpecIssue",
    "assert_valid_protocol_spec",
    "inspect_protocol_spec",
    "validate_protocol_spec",
    "validate_spec",
]
