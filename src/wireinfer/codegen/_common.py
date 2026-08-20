"""Shared, non-executing helpers for parser generators.

ProtocolSpec expressions are parsed once while generating an artifact.  Only a
small integer-arithmetic grammar is accepted, and the resulting syntax tree is
rendered directly for the target language.  User expressions are never passed
to ``eval`` or copied verbatim into generated source.
"""

from __future__ import annotations

import ast
import keyword
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Literal

from wireinfer.errors import GenerationError
from wireinfer.models import ByteOrder, FieldRole, FieldSpec, ProtocolSpec


class GenerationTarget(StrEnum):
    """Names accepted by the public code-generation API."""

    PYTHON = "python"
    KAITAI = "kaitai"
    WIRESHARK = "wireshark"


@dataclass(frozen=True, slots=True)
class CapabilityIssue:
    """One actionable limitation found before an artifact is written."""

    code: str
    message: str
    fatal: bool = True
    message_type: str | None = None
    field: str | None = None

    def format(self) -> str:
        location = ""
        if self.message_type is not None:
            location = f" message type {self.message_type!r}"
        if self.field is not None:
            location += f" field {self.field!r}"
        return f"[{self.code}]{location}: {self.message}"


@dataclass(frozen=True, slots=True)
class CapabilityReport:
    """Truthful support decision for one target and one ProtocolSpec."""

    target: GenerationTarget
    issues: tuple[CapabilityIssue, ...] = ()

    @property
    def supported(self) -> bool:
        return not any(issue.fatal for issue in self.issues)

    @property
    def errors(self) -> tuple[str, ...]:
        return tuple(issue.format() for issue in self.issues if issue.fatal)

    @property
    def warnings(self) -> tuple[str, ...]:
        return tuple(issue.format() for issue in self.issues if not issue.fatal)

    def require_supported(self) -> None:
        if self.supported:
            return
        details = "\n".join(f"- {message}" for message in self.errors)
        raise GenerationError(
            f"cannot generate {self.target.value} for this ProtocolSpec:\n{details}"
        )


@dataclass(frozen=True, slots=True)
class GeneratedArtifact:
    """A generated file plus the limitations embedded alongside it."""

    target: GenerationTarget
    path: Path
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class NumericType:
    width: int
    signed: bool


@dataclass(frozen=True, slots=True)
class ParsedExpression:
    """An accepted arithmetic expression and the names it references."""

    source: str
    body: ast.expr
    names: frozenset[str]


_NON_IDENTIFIER = re.compile(r"[^0-9A-Za-z_]+")
_INTEGER_TYPES: dict[str, NumericType] = {
    "u1": NumericType(1, False),
    "u2": NumericType(2, False),
    "u4": NumericType(4, False),
    "u8": NumericType(8, False),
    "s1": NumericType(1, True),
    "s2": NumericType(2, True),
    "s4": NumericType(4, True),
    "s8": NumericType(8, True),
    "uint8": NumericType(1, False),
    "uint16": NumericType(2, False),
    "uint32": NumericType(4, False),
    "uint64": NumericType(8, False),
    "int8": NumericType(1, True),
    "int16": NumericType(2, True),
    "int32": NumericType(4, True),
    "int64": NumericType(8, True),
}
_NUMERIC_ROLES = {
    FieldRole.MESSAGE_TYPE,
    FieldRole.ENUM,
    FieldRole.FLAGS,
    FieldRole.LENGTH,
    FieldRole.COUNTER,
    FieldRole.INTEGER,
    FieldRole.TIMESTAMP,
    FieldRole.CHECKSUM,
}

# Width, polynomial, init, xorout, reflected input.  ``None`` polynomial marks
# the simple arithmetic algorithms implemented separately by generated code.
CHECKSUM_ALGORITHMS: dict[str, tuple[int, int | None, int | None, int | None, bool | None]] = {
    "sum8": (1, None, None, None, None),
    "xor8": (1, None, None, None, None),
    "twos_complement_sum8": (1, None, None, None, None),
    "twos-complement-sum8": (1, None, None, None, None),
    "fletcher16": (2, None, None, None, None),
    "crc8": (1, 0x07, 0x00, 0x00, False),
    "crc8_maxim": (1, 0x31, 0x00, 0x00, True),
    "crc8_sae_j1850": (1, 0x1D, 0xFF, 0xFF, False),
    "crc8_autosar": (1, 0x2F, 0xFF, 0xFF, False),
    "crc16_ccitt_false": (2, 0x1021, 0xFFFF, 0x0000, False),
    "crc16_ibm": (2, 0x8005, 0x0000, 0x0000, True),
    "crc16_modbus": (2, 0x8005, 0xFFFF, 0x0000, True),
}


def safe_identifier(value: str, *, prefix: str = "item") -> str:
    """Return a deterministic ASCII identifier suitable for all targets."""

    candidate = _NON_IDENTIFIER.sub("_", value).strip("_").lower()
    if not candidate:
        candidate = prefix
    if candidate[0].isdigit():
        candidate = f"{prefix}_{candidate}"
    if keyword.iskeyword(candidate) or candidate in {
        "and",
        "break",
        "do",
        "else",
        "elseif",
        "end",
        "false",
        "for",
        "function",
        "goto",
        "if",
        "in",
        "local",
        "nil",
        "not",
        "or",
        "repeat",
        "return",
        "then",
        "true",
        "until",
        "while",
    }:
        candidate = f"{candidate}_field"
    return candidate


def class_identifier(value: str, *, prefix: str = "Message") -> str:
    pieces = [piece for piece in _NON_IDENTIFIER.split(value) if piece]
    candidate = "".join(piece[:1].upper() + piece[1:] for piece in pieces)
    if not candidate:
        candidate = prefix
    if candidate[0].isdigit():
        candidate = f"{prefix}{candidate}"
    if keyword.iskeyword(candidate.lower()):
        candidate += prefix
    return candidate


def unique_identifiers(values: tuple[str, ...], *, prefix: str) -> dict[str, str]:
    """Sanitize names without allowing two user values to collide."""

    result: dict[str, str] = {}
    used: set[str] = set()
    for value in values:
        base = safe_identifier(value, prefix=prefix)
        candidate = base
        suffix = 2
        while candidate in used:
            candidate = f"{base}_{suffix}"
            suffix += 1
        result[value] = candidate
        used.add(candidate)
    return result


def numeric_type(field: FieldSpec) -> NumericType | None:
    """Resolve the concrete integer representation used by generators."""

    if field.role in {FieldRole.UNKNOWN, FieldRole.PAYLOAD, FieldRole.PADDING}:
        return None
    normalized_data_type = field.data_type.lower().replace("_", "")
    if normalized_data_type in {"bytes", "raw", "bytearray"}:
        return None
    declared = _INTEGER_TYPES.get(normalized_data_type)
    if declared is not None:
        return NumericType(
            declared.width, field.signed if field.signed is not None else declared.signed
        )
    if field.role not in _NUMERIC_ROLES or not isinstance(field.size, int):
        return None
    if field.size not in {1, 2, 4, 8}:
        return None
    return NumericType(field.size, bool(field.signed))


def is_raw_data_type(field: FieldSpec) -> bool:
    """Return whether a hypothesis explicitly requests byte preservation."""

    return field.data_type.lower().replace("_", "") in {"bytes", "raw", "bytearray"}


def parser_numeric_type(spec: ProtocolSpec, field: FieldSpec) -> NumericType | None:
    """Resolve integers required for parsing, including stored checksums.

    Inference may deliberately leave a checksum field's generic ``data_type``
    as bytes. A linked checksum definition still supplies exact width and wire
    byte order, so generated parsers can decode it without guessing. Other raw
    numeric hypotheses remain bytes.
    """

    resolved = numeric_type(field)
    if resolved is not None:
        return resolved
    if field.role is not FieldRole.CHECKSUM or not isinstance(field.size, int):
        return None
    for definition in spec.checksum_definitions:
        if definition.field_name != field.name:
            continue
        if field.checksum_ref not in {None, definition.name}:
            continue
        if field.size in {1, 2, 4, 8}:
            return NumericType(field.size, False)
    return None


def string_encoding(field: FieldSpec) -> str | None:
    data_type = field.data_type.lower().replace("-", "").replace("_", "")
    if field.role is not FieldRole.STRING and data_type not in {
        "ascii",
        "utf8",
        "string",
        "str",
    }:
        return None
    return "ascii" if data_type == "ascii" else "utf-8"


def resolved_byte_order(spec: ProtocolSpec, field: FieldSpec) -> ByteOrder:
    if field.byte_order not in {None, ByteOrder.UNKNOWN}:
        assert field.byte_order is not None
        return field.byte_order
    if spec.byte_order is not ByteOrder.UNKNOWN:
        return spec.byte_order
    if field.role is FieldRole.LENGTH and spec.framing.byte_order is not ByteOrder.UNKNOWN:
        return spec.framing.byte_order
    return ByteOrder.UNKNOWN


def resolved_storage_byte_order(spec: ProtocolSpec, field: FieldSpec) -> ByteOrder:
    """Resolve stored order, honoring checksum-definition wire encoding.

    A checksum's byte order describes how the calculated integer is stored and
    therefore intentionally overrides the protocol default for that field.
    """

    if field.role is FieldRole.CHECKSUM or field.checksum_ref is not None:
        for definition in spec.checksum_definitions:
            if definition.field_name != field.name:
                continue
            if field.checksum_ref not in {None, definition.name}:
                continue
            return definition.stored_endian
    return resolved_byte_order(spec, field)


def parse_expression(value: int | str) -> ParsedExpression:
    """Parse the documented bounded arithmetic grammar without evaluating it."""

    if isinstance(value, bool):
        raise ValueError("boolean values are not valid integer expressions")
    source = str(value) if isinstance(value, int) else value.strip()
    try:
        parsed = ast.parse(source, mode="eval")
    except SyntaxError as exc:
        raise ValueError(f"invalid expression {source!r}") from exc
    names: set[str] = set()

    def visit(node: ast.AST) -> None:
        if isinstance(node, ast.Constant):
            if isinstance(node.value, bool) or not isinstance(node.value, int):
                raise ValueError("only integer literals are allowed")
            return
        if isinstance(node, ast.Name):
            names.add(node.id)
            return
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub)):
            visit(node.left)
            visit(node.right)
            return
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
            if not (_is_integer_literal(node.left) or _is_integer_literal(node.right)):
                raise ValueError("multiplication requires an integer literal operand")
            visit(node.left)
            visit(node.right)
            return
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
            visit(node.operand)
            return
        raise ValueError(
            "only integers, names, parentheses, +, -, and multiplication by an integer "
            "literal are allowed"
        )

    visit(parsed.body)
    return ParsedExpression(source=source, body=parsed.body, names=frozenset(names))


def _is_integer_literal(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return isinstance(node.value, int) and not isinstance(node.value, bool)
    return (
        isinstance(node, ast.UnaryOp)
        and isinstance(node.op, (ast.UAdd, ast.USub))
        and _is_integer_literal(node.operand)
    )


def render_expression(
    expression: ParsedExpression,
    names: Mapping[str, str],
    *,
    language: str,
) -> str:
    """Render a validated tree with target-owned identifier substitutions."""

    def render(node: ast.AST) -> str:
        if isinstance(node, ast.Constant):
            assert isinstance(node.value, int) and not isinstance(node.value, bool)
            return str(node.value)
        if isinstance(node, ast.Name):
            if node.id not in names:
                raise ValueError(f"expression references unsupported name {node.id!r}")
            return names[node.id]
        if isinstance(node, ast.UnaryOp):
            operator = "+" if isinstance(node.op, ast.UAdd) else "-"
            return f"({operator}{render(node.operand)})"
        if isinstance(node, ast.BinOp):
            if isinstance(node.op, ast.Add):
                operator = "+"
            elif isinstance(node.op, ast.Sub):
                operator = "-"
            elif isinstance(node.op, ast.Mult):
                operator = "*"
            else:  # pragma: no cover - parse_expression guarantees this invariant
                raise AssertionError("unexpected expression operator")
            return f"({render(node.left)} {operator} {render(node.right)})"
        raise AssertionError("unexpected validated expression node")  # pragma: no cover

    if language not in {"python", "kaitai", "lua"}:
        raise ValueError(f"unknown expression language {language!r}")
    return render(expression.body)


def parse_covered_range(value: str) -> tuple[ParsedExpression, ParsedExpression]:
    """Parse ``[start:end]`` or ``start:end`` checksum range notation."""

    source = value.strip()
    if source.startswith("message[") and source.endswith("]"):
        source = source[8:-1].strip()
    elif source.startswith("[") and source.endswith("]"):
        source = source[1:-1].strip()
    if source.count(":") != 1:
        raise ValueError("checksum covered_range must use [start:end] or start:end")
    start, end = (part.strip() for part in source.split(":", 1))
    return parse_expression(start or 0), parse_expression(end or "message_length")


def expression_linear_form(expression: ParsedExpression) -> tuple[dict[str, int], int]:
    """Return coefficients for the accepted affine grammar.

    This is used only to prove that Kaitai ``seq`` fields are contiguous.  It
    does not evaluate sample-controlled values.
    """

    def combine(
        left: tuple[dict[str, int], int],
        right: tuple[dict[str, int], int],
        multiplier: int,
    ) -> tuple[dict[str, int], int]:
        coefficients = dict(left[0])
        for name, coefficient in right[0].items():
            coefficients[name] = coefficients.get(name, 0) + multiplier * coefficient
            if coefficients[name] == 0:
                del coefficients[name]
        return coefficients, left[1] + multiplier * right[1]

    def convert(node: ast.AST) -> tuple[dict[str, int], int]:
        if isinstance(node, ast.Constant):
            assert isinstance(node.value, int) and not isinstance(node.value, bool)
            return {}, node.value
        if isinstance(node, ast.Name):
            return {node.id: 1}, 0
        if isinstance(node, ast.UnaryOp):
            output = convert(node.operand)
            if isinstance(node.op, ast.UAdd):
                return output
            return ({name: -value for name, value in output[0].items()}, -output[1])
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub)):
            return combine(
                convert(node.left), convert(node.right), -1 if isinstance(node.op, ast.Sub) else 1
            )
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
            if _is_integer_literal(node.left):
                factor_form = convert(node.left)
                value_form = convert(node.right)
            else:
                factor_form = convert(node.right)
                value_form = convert(node.left)
            if factor_form[0]:  # pragma: no cover - guarded by parser
                raise ValueError("non-constant multiplication")
            factor = factor_form[1]
            return (
                {name: factor * value for name, value in value_form[0].items()},
                factor * value_form[1],
            )
        raise AssertionError("unexpected validated expression node")  # pragma: no cover

    return convert(expression.body)


def constant_bytes(spec: ProtocolSpec, field: FieldSpec) -> bytes:
    """Encode a field constant exactly as it appears on the wire."""

    if not isinstance(field.size, int):
        raise ValueError("constant fields require a fixed integer size")
    value = field.constant
    if isinstance(value, bytes):
        encoded = value
    elif isinstance(value, int) and not isinstance(value, bool):
        order = resolved_byte_order(spec, field)
        if field.size > 1 and order is ByteOrder.UNKNOWN:
            raise ValueError("multi-byte integer constants require a known byte order")
        endian: Literal["big", "little"] = "little" if order is ByteOrder.LITTLE else "big"
        try:
            encoded = value.to_bytes(
                field.size,
                endian,
                signed=value < 0 or bool(field.signed),
            )
        except OverflowError as exc:
            raise ValueError("integer constant does not fit its field") from exc
    elif isinstance(value, str):
        encoding = string_encoding(field) or "utf-8"
        encoded = value.encode(encoding)
    elif isinstance(value, (list, tuple)) and all(
        isinstance(item, int) and not isinstance(item, bool) and 0 <= item <= 255 for item in value
    ):
        encoded = bytes(value)
    else:
        raise ValueError(
            "constant must be bytes, an integer, a string, or a sequence of byte values"
        )
    if len(encoded) != field.size:
        raise ValueError(
            f"encoded constant is {len(encoded)} bytes but the field size is {field.size}"
        )
    return encoded


def write_artifact(target_dir: str | Path, filename: str, source: str) -> Path:
    """Create a bounded target directory and write one UTF-8 text artifact."""

    directory = Path(target_dir)
    if directory.exists() and not directory.is_dir():
        raise GenerationError(f"generation target {directory} exists and is not a directory")
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / filename
    path.write_text(source, encoding="utf-8", newline="\n")
    return path
