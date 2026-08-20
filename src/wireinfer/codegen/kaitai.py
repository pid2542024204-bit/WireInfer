"""Generate an honest Kaitai Struct YAML subset."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Literal

from wireinfer.models import ByteOrder, FieldRole, FieldSpec, MessageTypeSpec, ProtocolSpec

from ._common import (
    GeneratedArtifact,
    GenerationTarget,
    constant_bytes,
    expression_linear_form,
    parse_expression,
    parser_numeric_type,
    render_expression,
    resolved_storage_byte_order,
    safe_identifier,
    string_encoding,
    write_artifact,
)
from .capabilities import check_kaitai_capabilities, find_dispatch_rule


def generate_kaitai(spec: ProtocolSpec, target_dir: str | Path) -> GeneratedArtifact:
    """Generate one ``.ksy`` file for the checked declarative subset."""

    report = check_kaitai_capabilities(spec)
    report.require_supported()
    source = _build_kaitai_source(spec, report.warnings)
    filename = f"{safe_identifier(spec.protocol_name, prefix='protocol')}.ksy"
    path = write_artifact(target_dir, filename, source)
    return GeneratedArtifact(GenerationTarget.KAITAI, path, report.warnings)


def _yaml_string(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _comment(value: str) -> str:
    return " ".join(value.splitlines())


def _field_names(message: MessageTypeSpec) -> dict[str, str]:
    result: dict[str, str] = {}
    used: set[str] = set()
    for field in message.fields:
        base = safe_identifier(field.name, prefix="field")
        candidate = base
        suffix = 2
        while candidate in used:
            candidate = f"{base}_{suffix}"
            suffix += 1
        result[field.name] = candidate
        used.add(candidate)
    return result


def _type_names(spec: ProtocolSpec) -> dict[str, str]:
    result: dict[str, str] = {}
    used: set[str] = set()
    for message in spec.message_types:
        base = safe_identifier(message.name, prefix="message")
        candidate = base
        suffix = 2
        while candidate in used:
            candidate = f"{base}_{suffix}"
            suffix += 1
        result[message.name] = candidate
        used.add(candidate)
    return result


def _build_kaitai_source(spec: ProtocolSpec, warnings: tuple[str, ...]) -> str:
    protocol_id = safe_identifier(spec.protocol_name, prefix="protocol")
    type_names = _type_names(spec)
    fields = {message.name: _field_names(message) for message in spec.message_types}
    lines = [
        f"# Generated from ProtocolSpec {spec.schema_version}; do not hand-edit inferred facts.",
        "# Supported subset: sequential fields, fixed constants, safe length expressions,",
        "# and a common one-byte discriminator for multi-message specifications.",
    ]
    lines.extend(f"# WARNING: {_comment(warning)}" for warning in warnings)
    lines.extend(
        [
            "meta:",
            f"  id: {protocol_id}",
            f"  title: {_yaml_string(spec.protocol_name)}",
            "  ks-version: 0.10",
        ]
    )
    endian = _meta_endian(spec)
    if endian is not None:
        lines.append(f"  endian: {endian}")
    dispatch = find_dispatch_rule(spec)
    if dispatch is None:
        message = spec.message_types[0]
        lines.extend(_sequence_lines(spec, message, fields[message.name], indent=""))
    else:
        lines.extend(
            [
                "instances:",
                "  message_type:",
                f"    pos: {dispatch.offset}",
                "    type: u1",
                "  body:",
                "    pos: 0",
                "    type:",
                "      switch-on: message_type",
                "      cases:",
            ]
        )
        for name, value in dispatch.values:
            lines.append(f"        {value}: {type_names[name]}")
        lines.append("types:")
        for message in spec.message_types:
            lines.append(f"  {type_names[message.name]}:")
            lines.extend(
                _sequence_lines(
                    spec,
                    message,
                    fields[message.name],
                    indent="    ",
                )
            )
    enum_lines = _enum_lines(spec, fields, type_names)
    if enum_lines:
        lines.extend(enum_lines)
    lines.append("")
    return "\n".join(lines)


def _meta_endian(spec: ProtocolSpec) -> str | None:
    if spec.byte_order is ByteOrder.BIG:
        return "be"
    if spec.byte_order is ByteOrder.LITTLE:
        return "le"
    if spec.framing.byte_order is ByteOrder.BIG:
        return "be"
    if spec.framing.byte_order is ByteOrder.LITTLE:
        return "le"
    return None


def _checksum_start(
    message: MessageTypeSpec,
    names: Mapping[str, str],
) -> str | None:
    checksum = next((field for field in message.fields if field.role is FieldRole.CHECKSUM), None)
    if checksum is None:
        return None
    substitutions = {"message_length": "_io.size", **names}
    return render_expression(parse_expression(checksum.offset), substitutions, language="kaitai")


def _render_size(
    value: int | str,
    message: MessageTypeSpec,
    names: Mapping[str, str],
) -> str:
    parsed = parse_expression(value)
    substitutions = {"message_length": "_io.size", **names}
    if "checksum_start" in parsed.names:
        checksum_start = _checksum_start(message, names)
        assert checksum_start is not None
        substitutions["checksum_start"] = checksum_start
    return render_expression(parsed, substitutions, language="kaitai")


def _sequence_lines(
    spec: ProtocolSpec,
    message: MessageTypeSpec,
    names: Mapping[str, str],
    *,
    indent: str,
) -> list[str]:
    lines = [f"{indent}seq:"]
    for index, field in enumerate(message.fields):
        lines.extend(
            _field_lines(
                spec,
                message,
                field,
                names,
                indent=f"{indent}  ",
                is_last=index == len(message.fields) - 1,
            )
        )
    return lines


def _kaitai_numeric_type(spec: ProtocolSpec, field: FieldSpec) -> str:
    numeric = parser_numeric_type(spec, field)
    assert numeric is not None
    prefix = "s" if numeric.signed else "u"
    if numeric.width == 1:
        return f"{prefix}1"
    order = resolved_storage_byte_order(spec, field)
    suffix = "le" if order is ByteOrder.LITTLE else "be"
    return f"{prefix}{numeric.width}{suffix}"


def _field_reaches_eof(field: FieldSpec) -> bool:
    try:
        offset = expression_linear_form(parse_expression(field.offset))
        size = expression_linear_form(parse_expression(field.size))
    except ValueError:
        return False
    coefficients = dict(offset[0])
    for name, value in size[0].items():
        coefficients[name] = coefficients.get(name, 0) + value
        if coefficients[name] == 0:
            del coefficients[name]
    end = (coefficients, offset[1] + size[1])
    return end == ({"message_length": 1}, 0)


def _field_lines(
    spec: ProtocolSpec,
    message: MessageTypeSpec,
    field: FieldSpec,
    names: Mapping[str, str],
    *,
    indent: str,
    is_last: bool,
) -> list[str]:
    field_id = names[field.name]
    lines = [f"{indent}- id: {field_id}"]
    numeric = parser_numeric_type(spec, field)
    match_value = next(
        (
            rule.value
            for rule in message.match_rules
            if rule.mask is None and rule.offset == field.offset and len(rule.value) == field.size
        ),
        None,
    )
    if numeric is not None:
        lines.append(f"{indent}  type: {_kaitai_numeric_type(spec, field)}")
        fixed_value = constant_bytes(spec, field) if field.constant is not None else match_value
        if fixed_value is not None:
            endian: Literal["big", "little"] = (
                "little" if resolved_storage_byte_order(spec, field) is ByteOrder.LITTLE else "big"
            )
            expected = int.from_bytes(
                fixed_value,
                endian,
                signed=numeric.signed,
            )
            lines.append(f"{indent}  valid: {expected}")
        enum_id = _enum_id(message, field)
        if _numeric_enum(field):
            lines.append(f"{indent}  enum: {enum_id}")
    elif field.constant is not None or match_value is not None:
        encoded = constant_bytes(spec, field) if field.constant is not None else match_value
        assert encoded is not None
        contents = ", ".join(f"0x{byte:02x}" for byte in encoded)
        lines.append(f"{indent}  contents: [{contents}]")
    else:
        encoding = string_encoding(field)
        if encoding is not None:
            lines.extend(
                [
                    f"{indent}  type: str",
                    f"{indent}  encoding: {'ASCII' if encoding == 'ascii' else 'UTF-8'}",
                ]
            )
        if is_last and _field_reaches_eof(field):
            lines.append(f"{indent}  size-eos: true")
        else:
            lines.append(f"{indent}  size: {_render_size(field.size, message, names)}")
    documentation = field.description
    if field.role is FieldRole.UNKNOWN:
        preservation = "Unresolved bytes preserved verbatim by WireInfer."
        documentation = f"{documentation} {preservation}" if documentation else preservation
    if documentation:
        lines.append(f"{indent}  doc: {_yaml_string(documentation)}")
    return lines


def _numeric_enum(field: FieldSpec) -> dict[int, str]:
    output: dict[int, str] = {}
    for value, label in field.enum_values.items():
        try:
            parsed = int(value, 0)
        except ValueError:
            continue
        output[parsed] = label
    return output


def _enum_id(message: MessageTypeSpec, field: FieldSpec) -> str:
    return safe_identifier(f"{message.name}_{field.name}_values", prefix="values")


def _enum_lines(
    spec: ProtocolSpec,
    fields: Mapping[str, Mapping[str, str]],
    type_names: Mapping[str, str],
) -> list[str]:
    del type_names  # Reserved for scoped-enum support in a future schema version.
    groups: list[tuple[str, dict[int, str]]] = []
    for message in spec.message_types:
        for field in message.fields:
            values = _numeric_enum(field)
            if values:
                groups.append((_enum_id(message, field), values))
    if not groups:
        return []
    del fields
    lines = ["enums:"]
    for enum_id, values in groups:
        lines.append(f"  {enum_id}:")
        used: set[str] = set()
        for value, label in sorted(values.items()):
            base = safe_identifier(label, prefix="value")
            identifier = base
            suffix = 2
            while identifier in used:
                identifier = f"{base}_{suffix}"
                suffix += 1
            used.add(identifier)
            lines.append(f"    {value}: {identifier}")
    return lines
