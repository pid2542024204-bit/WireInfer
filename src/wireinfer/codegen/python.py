"""Generate a self-contained, standard-library Python frame parser."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from wireinfer.models import FieldRole, FieldSpec, MessageTypeSpec, ProtocolSpec

from ._common import (
    CHECKSUM_ALGORITHMS,
    GeneratedArtifact,
    GenerationTarget,
    class_identifier,
    constant_bytes,
    parse_covered_range,
    parse_expression,
    parser_numeric_type,
    render_expression,
    resolved_storage_byte_order,
    safe_identifier,
    string_encoding,
    write_artifact,
)
from .capabilities import check_python_capabilities


def generate_python(spec: ProtocolSpec, target_dir: str | Path) -> GeneratedArtifact:
    """Generate ``parser.py`` after proving the Python subset is supported.

    Supported layouts use fixed offsets or the restricted integer expression
    grammar accepted by the ProtocolSpec validator.  The generated module uses
    no third-party package and no WireInfer runtime import.
    """

    report = check_python_capabilities(spec)
    report.require_supported()
    source = _build_python_source(spec, report.warnings)
    path = write_artifact(target_dir, "parser.py", source)
    return GeneratedArtifact(GenerationTarget.PYTHON, path, report.warnings)


def _build_python_source(spec: ProtocolSpec, warnings: tuple[str, ...]) -> str:
    class_names = _class_names(spec)
    field_names = {message.name: _field_names(message) for message in spec.message_types}
    lines: list[str] = [
        '"""Generated binary frame parser.',
        "",
        f"Source protocol: {spec.protocol_name!r}",
        f"ProtocolSpec schema: {spec.schema_version}",
        "",
        "Minimal use::",
        "",
        "    from parser import parse_message",
        '    decoded = parse_message(bytes.fromhex("aa5504ff"))',
        '"""',
        "",
        "from __future__ import annotations",
        "",
        "from dataclasses import dataclass",
        "from typing import Final",
        "",
        f"PROTOCOL_NAME: Final = {spec.protocol_name!r}",
        f"PROTOCOL_SPEC_VERSION: Final = {spec.schema_version!r}",
        f"GENERATOR_WARNINGS: Final = {warnings!r}",
        "",
    ]
    for warning in warnings:
        lines.append(f"# WARNING: {_comment(warning)}")
    if warnings:
        lines.append("")
    lines.extend(_python_exceptions())
    lines.extend(_python_helpers())
    lines.extend(_python_checksum_helpers())
    for message in spec.message_types:
        lines.extend(
            _python_dataclass(
                spec,
                message,
                class_names[message.name],
                field_names[message.name],
            )
        )
    for message in spec.message_types:
        lines.extend(_python_matcher(message, class_names[message.name]))
        lines.extend(
            _python_message_parser(
                spec,
                message,
                class_names[message.name],
                field_names[message.name],
            )
        )
    lines.extend(_python_dispatch(spec, class_names))
    exported_classes = ", ".join(repr(class_names[item.name]) for item in spec.message_types)
    lines.extend(
        [
            "",
            "__all__ = [",
            '    "parse_message",',
            '    "ParseError",',
            '    "TruncatedMessageError",',
            '    "MagicMismatchError",',
            '    "LengthMismatchError",',
            '    "ChecksumMismatchError",',
            f"    {exported_classes}," if exported_classes else "",
            "]",
            "",
        ]
    )
    return "\n".join(line for line in lines if line is not None)


def _comment(value: str) -> str:
    return " ".join(value.splitlines())


def _class_names(spec: ProtocolSpec) -> dict[str, str]:
    result: dict[str, str] = {}
    used: set[str] = set()
    for message in spec.message_types:
        base = class_identifier(message.name)
        candidate = base
        suffix = 2
        while candidate in used:
            candidate = f"{base}{suffix}"
            suffix += 1
        result[message.name] = candidate
        used.add(candidate)
    return result


def _field_names(message: MessageTypeSpec) -> dict[str, str]:
    result: dict[str, str] = {}
    used = {"raw"}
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


def _python_exceptions() -> list[str]:
    return [
        "class ParseError(ValueError):",
        '    """Base class for a rejected frame."""',
        "",
        "",
        "class TruncatedMessageError(ParseError):",
        '    """The frame ends before a required byte."""',
        "",
        "",
        "class MagicMismatchError(ParseError):",
        '    """A fixed frame marker or constant is incorrect."""',
        "",
        "",
        "class ConstantMismatchError(ParseError):",
        '    """A non-magic fixed field is incorrect."""',
        "",
        "",
        "class LengthMismatchError(ParseError):",
        '    """A declared length disagrees with the supplied frame."""',
        "",
        "",
        "class ChecksumMismatchError(ParseError):",
        '    """A stored checksum does not match its covered bytes."""',
        "",
        "",
        "class UnknownMessageTypeError(ParseError):",
        '    """No message match rule accepts the frame."""',
        "",
        "",
        "class AmbiguousMessageTypeError(ParseError):",
        '    """More than one message match rule accepts the frame."""',
        "",
        "",
    ]


def _python_helpers() -> list[str]:
    return [
        "def _coerce_bytes(data: bytes | bytearray | memoryview) -> bytes:",
        "    if not isinstance(data, (bytes, bytearray, memoryview)):",
        '        raise TypeError("data must be bytes-like")',
        "    return bytes(data)",
        "",
        "",
        "def _require_slice(data: bytes, start: int, size: int, name: str) -> bytes:",
        "    if not isinstance(start, int) or not isinstance(size, int):",
        '        raise ParseError(f"field {name!r} has a non-integer boundary")',
        "    if start < 0 or size <= 0:",
        '        raise ParseError(f"field {name!r} has invalid range [{start}:{start + size}]")',
        "    end = start + size",
        "    if end > len(data):",
        "        raise TruncatedMessageError(",
        '            f"field {name!r} needs bytes [{start}:{end}], frame has {len(data)} bytes"',
        "        )",
        "    return data[start:end]",
        "",
        "",
        "def _require_range(data: bytes, start: int, end: int, name: str) -> bytes:",
        "    if not isinstance(start, int) or not isinstance(end, int):",
        '        raise ParseError(f"range {name!r} has a non-integer boundary")',
        "    if start < 0 or end < start or end > len(data):",
        '        raise ParseError(f"range {name!r} is invalid: [{start}:{end}]")',
        "    return data[start:end]",
        "",
        "",
        "def _validate_coverage(ranges: list[tuple[int, int, str]], size: int) -> None:",
        "    cursor = 0",
        "    for start, end, name in sorted(ranges):",
        "        if start != cursor:",
        '            relation = "overlap" if start < cursor else "gap"',
        "            raise ParseError(",
        '                f"dynamic layout has a {relation} before {name!r}: "',
        '                f"expected {cursor}, got {start}"',
        "            )",
        "        cursor = end",
        "    if cursor != size:",
        '        raise ParseError(f"dynamic layout covers {cursor} of {size} frame bytes")',
        "",
        "",
        "def _validate_exact_length(actual: int, expected: int, context: str) -> None:",
        "    if not isinstance(expected, int) or expected <= 0:",
        '        raise LengthMismatchError(f"{context} produced invalid length {expected!r}")',
        "    if actual < expected:",
        "        raise TruncatedMessageError(",
        '            f"{context} requires {expected} bytes, frame has {actual}"',
        "        )",
        "    if actual > expected:",
        "        raise LengthMismatchError(",
        '            f"{context} declares {expected} bytes, frame has {actual}"',
        "        )",
        "",
        "",
        "def _masked_equal(actual: bytes, expected: bytes, mask: bytes | None) -> bool:",
        "    if len(actual) != len(expected):",
        "        return False",
        "    if mask is None:",
        "        return actual == expected",
        "    return all(",
        "        (left & selected) == (right & selected)",
        "        for left, right, selected in zip(actual, expected, mask, strict=True)",
        "    )",
        "",
        "",
    ]


def _python_checksum_helpers() -> list[str]:
    defaults = {name: values for name, values in sorted(CHECKSUM_ALGORITHMS.items())}
    lines = ["_CHECKSUM_DEFAULTS: Final = {"]
    lines.extend(f"    {name!r}: {values!r}," for name, values in defaults.items())
    lines.extend(
        [
            "}",
            "",
            "",
            "def _reflect(value: int, width: int) -> int:",
            "    output = 0",
            "    for _ in range(width):",
            "        output = (output << 1) | (value & 1)",
            "        value >>= 1",
            "    return output",
            "",
            "",
            "def _crc(",
            "    data: bytes,",
            "    width: int,",
            "    polynomial: int,",
            "    init: int,",
            "    xorout: int,",
            "    reflected: bool,",
            ") -> int:",
            "    mask = (1 << width) - 1",
            "    register = init & mask",
            "    if reflected:",
            "        reflected_polynomial = _reflect(polynomial, width)",
            "        for byte in data:",
            "            register ^= byte",
            "            for _ in range(8):",
            "                register = (",
            "                    (register >> 1) ^ reflected_polynomial",
            "                    if register & 1",
            "                    else register >> 1",
            "                )",
            "    else:",
            "        high_bit = 1 << (width - 1)",
            "        for byte in data:",
            "            register ^= byte << (width - 8)",
            "            for _ in range(8):",
            "                register = (",
            "                    ((register << 1) ^ polynomial) & mask",
            "                    if register & high_bit",
            "                    else (register << 1) & mask",
            "                )",
            "    return (register ^ xorout) & mask",
            "",
            "",
            "def _calculate_checksum(",
            "    algorithm: str, data: bytes, parameters: dict[str, int | bool]",
            ") -> int:",
            "    normalized = algorithm.lower()",
            '    initial = int(parameters.get("initial", 0))',
            '    if normalized == "sum8":',
            "        return (initial + sum(data)) & 0xFF",
            '    if normalized == "xor8":',
            "        value = initial & 0xFF",
            "        for byte in data:",
            "            value ^= byte",
            "        return value",
            '    if normalized in {"twos_complement_sum8", "twos-complement-sum8"}:',
            "        return (-initial - sum(data)) & 0xFF",
            '    if normalized == "fletcher16":',
            "        first = initial % 255",
            '        second = int(parameters.get("second_initial", 0)) % 255',
            "        for byte in data:",
            "            first = (first + byte) % 255",
            "            second = (second + first) % 255",
            "        return (second << 8) | first",
            "    defaults = _CHECKSUM_DEFAULTS[normalized]",
            "    (",
            "        width_bytes,",
            "        default_poly,",
            "        default_init,",
            "        default_xorout,",
            "        default_reflected,",
            "    ) = defaults",
            "    polynomial = int(",
            '        parameters.get("polynomial", parameters.get("poly", default_poly))',
            "    )",
            '    init = int(parameters.get("init", default_init))',
            '    xorout = int(parameters.get("xorout", default_xorout))',
            "    reflected = bool(",
            '        parameters.get("reflect_input", parameters.get("refin", default_reflected))',
            "    )",
            "    return _crc(data, width_bytes * 8, polynomial, init, xorout, reflected)",
            "",
            "",
        ]
    )
    return lines


def _python_dataclass(
    spec: ProtocolSpec,
    message: MessageTypeSpec,
    class_name: str,
    names: Mapping[str, str],
) -> list[str]:
    lines = ["@dataclass(frozen=True, slots=True)", f"class {class_name}:"]
    for field in message.fields:
        annotation = (
            "int"
            if parser_numeric_type(spec, field) is not None
            else ("str" if string_encoding(field) is not None else "bytes")
        )
        lines.append(f"    {names[field.name]}: {annotation}")
    lines.extend(["    raw: bytes", "", ""])
    return lines


def _python_matcher(message: MessageTypeSpec, class_name: str) -> list[str]:
    lines = [f"def _matches_{class_name}(data: bytes) -> bool:"]
    if not message.match_rules:
        lines.extend(["    return True", "", ""])
        return lines
    for rule in message.match_rules:
        end = rule.offset + len(rule.value)
        lines.extend(
            [
                f"    if len(data) < {end}:",
                "        return False",
                "    if not _masked_equal(",
                f"        data[{rule.offset}:{end}], {rule.value!r}, {rule.mask!r}",
                "    ):",
                "        return False",
            ]
        )
    lines.extend(["    return True", "", ""])
    return lines


def _checksum_start_render(
    message: MessageTypeSpec,
    names: Mapping[str, str],
    *,
    language: str,
) -> str | None:
    checksum = next((field for field in message.fields if field.role is FieldRole.CHECKSUM), None)
    if checksum is None:
        return None
    expression = parse_expression(checksum.offset)
    substitutions = {"message_length": "message_length"}
    substitutions.update(names)
    return render_expression(expression, substitutions, language=language)


def _render_python_expression(
    value: int | str,
    message: MessageTypeSpec,
    numeric_names: Mapping[str, str],
) -> str:
    substitutions = {"message_length": "message_length", **numeric_names}
    parsed = parse_expression(value)
    if "checksum_start" in parsed.names:
        checksum_start = _checksum_start_render(message, substitutions, language="python")
        assert checksum_start is not None
        substitutions["checksum_start"] = checksum_start
    return render_expression(parsed, substitutions, language="python")


def _python_field_value(
    spec: ProtocolSpec,
    field: FieldSpec,
    chunk_name: str,
    value_name: str,
) -> list[str]:
    numeric = parser_numeric_type(spec, field)
    if numeric is not None:
        order = resolved_storage_byte_order(spec, field)
        endian = "big" if numeric.width == 1 and order.value == "unknown" else order.value
        return [
            f"    {value_name} = int.from_bytes(",
            f"        {chunk_name}, {endian!r}, signed={numeric.signed!r}",
            "    )",
        ]
    encoding = string_encoding(field)
    if encoding is not None:
        return [
            "    try:",
            f'        {value_name} = {chunk_name}.rstrip(b"\\x00").decode({encoding!r})',
            "    except UnicodeDecodeError as exc:",
            f'        raise ParseError("field {field.name!r} is not valid {encoding}") from exc',
        ]
    return [f"    {value_name} = {chunk_name}"]


def _python_message_parser(
    spec: ProtocolSpec,
    message: MessageTypeSpec,
    class_name: str,
    attributes: Mapping[str, str],
) -> list[str]:
    lines = [
        f"def _parse_{class_name}(raw: bytes, verify_checksum: bool) -> {class_name}:",
        "    message_length = len(raw)",
    ]
    if message.match_rules:
        lines.extend(
            [
                f"    if not _matches_{class_name}(raw):",
                f'        raise UnknownMessageTypeError("frame does not match {message.name!r}")',
            ]
        )
    numeric_names: dict[str, str] = {}
    value_names: dict[str, str] = {}
    start_names: dict[str, str] = {}
    lines.append("    ranges: list[tuple[int, int, str]] = []")
    for field in message.fields:
        identifier = attributes[field.name]
        start_name = f"_start_{identifier}"
        size_name = f"_size_{identifier}"
        chunk_name = f"_chunk_{identifier}"
        value_name = f"_value_{identifier}"
        start_names[field.name] = start_name
        value_names[field.name] = value_name
        start_expression = _render_python_expression(field.offset, message, numeric_names)
        size_expression = _render_python_expression(field.size, message, numeric_names)
        lines.extend(
            [
                f"    {start_name} = {start_expression}",
                f"    {size_name} = {size_expression}",
                f"    {chunk_name} = _require_slice(",
                f"        raw, {start_name}, {size_name}, {field.name!r}",
                "    )",
                f"    ranges.append(({start_name}, {start_name} + {size_name}, {field.name!r}))",
            ]
        )
        lines.extend(_python_field_value(spec, field, chunk_name, value_name))
        if field.constant is not None:
            exception = (
                "MagicMismatchError" if field.role is FieldRole.MAGIC else "ConstantMismatchError"
            )
            expected = constant_bytes(spec, field)
            lines.extend(
                [
                    f"    if {chunk_name} != {expected!r}:",
                    f'        raise {exception}("field {field.name!r} has invalid fixed bytes")',
                ]
            )
        if parser_numeric_type(spec, field) is not None:
            numeric_names[field.name] = value_name
    expected_length_expression = (
        str(message.fixed_size)
        if message.fixed_size is not None
        else _render_python_expression(
            message.size_expression or "message_length", message, numeric_names
        )
    )
    lines.extend(
        [
            f"    expected_length = {expected_length_expression}",
            f"    _validate_exact_length(message_length, expected_length, {message.name!r})",
            "    _validate_coverage(ranges, expected_length)",
        ]
    )
    for definition in spec.checksum_definitions:
        if definition.field_name not in value_names:
            continue
        field = next(item for item in message.fields if item.name == definition.field_name)
        if field.checksum_ref is not None and field.checksum_ref != definition.name:
            continue
        if field.checksum_ref is None and field.role is not FieldRole.CHECKSUM:
            continue
        range_start, range_end = parse_covered_range(definition.covered_range)
        substitutions = {"message_length": "message_length", **numeric_names}
        substitutions["checksum_start"] = start_names[field.name]
        rendered_start = render_expression(range_start, substitutions, language="python")
        rendered_end = render_expression(range_end, substitutions, language="python")
        parameters = dict(definition.parameters)
        lines.extend(
            [
                "    if verify_checksum:",
                "        _covered = _require_range(",
                f"            raw, {rendered_start}, {rendered_end}, {definition.name!r}",
                "        )",
                "        _calculated = _calculate_checksum(",
                f"            {definition.algorithm!r}, _covered, {parameters!r}",
                "        )",
                f"        if {value_names[field.name]} != _calculated:",
                "            raise ChecksumMismatchError(",
                f'                f"checksum {definition.name} mismatch: "',
                f'                f"stored {{{value_names[field.name]}}}, "',
                '                f"calculated {_calculated}"',
                "            )",
            ]
        )
    arguments = [
        f"{attributes[field.name]}={value_names[field.name]}" for field in message.fields
    ] + ["raw=raw"]
    lines.append(f"    return {class_name}(")
    lines.extend(f"        {argument}," for argument in arguments)
    lines.extend(["    )", "", ""])
    return lines


def _common_magic_fields(spec: ProtocolSpec) -> tuple[tuple[int, bytes, str], ...]:
    common: set[tuple[int, bytes, str]] | None = None
    for message in spec.message_types:
        values: set[tuple[int, bytes, str]] = set()
        for field in message.fields:
            if (
                field.role is FieldRole.MAGIC
                and isinstance(field.offset, int)
                and field.constant is not None
            ):
                values.add((field.offset, constant_bytes(spec, field), field.name))
        common = values if common is None else common & values
    return tuple(sorted(common or ()))


def _minimum_input_size(spec: ProtocolSpec) -> int:
    framing_requirements = [1]
    if spec.framing.minimum_size is not None:
        framing_requirements.append(spec.framing.minimum_size)
    if spec.framing.fixed_size is not None:
        framing_requirements.append(spec.framing.fixed_size)
    if spec.framing.sync_word is not None:
        framing_requirements.append(len(spec.framing.sync_word))
    if spec.framing.length_field_offset is not None and spec.framing.length_field_size is not None:
        framing_requirements.append(
            spec.framing.length_field_offset + spec.framing.length_field_size
        )
    message_requirements = [
        message.fixed_size for message in spec.message_types if message.fixed_size is not None
    ]
    minimum_message = min(message_requirements) if message_requirements else 1
    return max(*framing_requirements, minimum_message)


def _python_dispatch(spec: ProtocolSpec, class_names: Mapping[str, str]) -> list[str]:
    return_type = " | ".join(class_names[message.name] for message in spec.message_types)
    lines = [
        "def parse_message(",
        "    data: bytes | bytearray | memoryview, *, verify_checksum: bool = True",
        f") -> {return_type}:",
        '    """Parse one frame and reject truncation, trailing bytes, or bad checks."""',
        "",
        "    raw = _coerce_bytes(data)",
        f"    if len(raw) < {_minimum_input_size(spec)}:",
        "        raise TruncatedMessageError(",
        '            f"frame has {len(raw)} bytes; at least "',
        f'            f"{_minimum_input_size(spec)} are required"',
        "        )",
    ]
    framing = spec.framing
    if framing.fixed_size is not None:
        lines.append(f'    _validate_exact_length(len(raw), {framing.fixed_size}, "fixed framing")')
    if framing.length_field_offset is not None and framing.length_field_size is not None:
        start = framing.length_field_offset
        end = start + framing.length_field_size
        endian = "big" if framing.length_field_size == 1 else framing.byte_order.value
        lines.extend(
            [
                f"    _declared = int.from_bytes(raw[{start}:{end}], {endian!r}, signed=False)",
                f"    _framed_length = _declared + {framing.length_adjustment}",
            ]
        )
        if framing.minimum_size is not None:
            lines.extend(
                [
                    f"    if _framed_length < {framing.minimum_size}:",
                    "        raise LengthMismatchError(",
                    '            f"declared frame length {_framed_length} is below "',
                    f'            f"minimum {framing.minimum_size}"',
                    "        )",
                ]
            )
        if framing.maximum_size is not None:
            lines.extend(
                [
                    f"    if _framed_length > {framing.maximum_size}:",
                    "        raise LengthMismatchError(",
                    '            f"declared frame length {_framed_length} exceeds "',
                    f'            f"maximum {framing.maximum_size}"',
                    "        )",
                ]
            )
        lines.append('    _validate_exact_length(len(raw), _framed_length, "framing length field")')
    if framing.sync_word is not None:
        end = len(framing.sync_word)
        lines.extend(
            [
                f"    if raw[:{end}] != {framing.sync_word!r}:",
                '        raise MagicMismatchError("framing sync word does not match")',
            ]
        )
    for offset, expected, name in _common_magic_fields(spec):
        end = offset + len(expected)
        lines.extend(
            [
                f"    if raw[{offset}:{end}] != {expected!r}:",
                f'        raise MagicMismatchError("field {name!r} has invalid fixed bytes")',
            ]
        )
    fallback = next((message for message in spec.message_types if not message.match_rules), None)
    matched_messages = [message for message in spec.message_types if message.match_rules]
    lines.append("    _matches: list[str] = []")
    for message in matched_messages:
        class_name = class_names[message.name]
        lines.extend(
            [
                f"    if _matches_{class_name}(raw):",
                f"        _matches.append({message.name!r})",
            ]
        )
    if fallback is not None:
        lines.extend(
            [
                "    if not _matches:",
                f"        return _parse_{class_names[fallback.name]}(raw, verify_checksum)",
            ]
        )
    lines.extend(
        [
            "    if not _matches:",
            "        raise UnknownMessageTypeError(",
            '            "no message type match rule accepted the frame"',
            "        )",
            "    if len(_matches) != 1:",
            "        raise AmbiguousMessageTypeError(",
            '            f"multiple message types matched: {_matches!r}"',
            "        )",
            "    _message_type = _matches[0]",
        ]
    )
    for index, message in enumerate(matched_messages):
        keyword = "if" if index == 0 else "elif"
        lines.extend(
            [
                f"    {keyword} _message_type == {message.name!r}:",
                f"        return _parse_{class_names[message.name]}(raw, verify_checksum)",
            ]
        )
    if matched_messages or fallback is None:
        lines.append('    raise AssertionError("unreachable message dispatch")')
    return lines
