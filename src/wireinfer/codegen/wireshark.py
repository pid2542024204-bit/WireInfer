"""Generate a bounded Wireshark Lua dissector."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from wireinfer.models import (
    ByteOrder,
    FieldRole,
    FieldSpec,
    FramingKind,
    MessageTypeSpec,
    ProtocolSpec,
)

from ._common import (
    CHECKSUM_ALGORITHMS,
    GeneratedArtifact,
    GenerationTarget,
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
from .capabilities import check_wireshark_capabilities


def generate_wireshark(spec: ProtocolSpec, target_dir: str | Path) -> GeneratedArtifact:
    """Generate a Lua dissector only when all dynamic layouts are representable."""

    report = check_wireshark_capabilities(spec)
    report.require_supported()
    source = _build_lua_source(spec, report.warnings)
    filename = f"{safe_identifier(spec.protocol_name, prefix='protocol')}.lua"
    path = write_artifact(target_dir, filename, source)
    return GeneratedArtifact(GenerationTarget.WIRESHARK, path, report.warnings)


def _lua_string(value: str) -> str:
    output = ['"']
    for byte in value.encode("utf-8"):
        if byte == 0x22:
            output.append('\\"')
        elif byte == 0x5C:
            output.append("\\\\")
        elif 0x20 <= byte <= 0x7E:
            output.append(chr(byte))
        else:
            output.append(f"\\{byte:03d}")
    output.append('"')
    return "".join(output)


def _lua_bytes(value: bytes) -> str:
    return "{" + ", ".join(str(byte) for byte in value) + "}"


def _lua_mapping(value: Mapping[str, object]) -> str:
    parts: list[str] = []
    for key, item in sorted(value.items()):
        if isinstance(item, bool):
            rendered = "true" if item else "false"
        elif isinstance(item, int):
            rendered = str(item)
        else:  # Capability checking rejects this before source generation.
            raise AssertionError("unsupported Lua checksum parameter")
        parts.append(f"[{_lua_string(key)}] = {rendered}")
    return "{" + ", ".join(parts) + "}"


def _comment(value: str) -> str:
    return " ".join(value.splitlines())


def _message_ids(spec: ProtocolSpec) -> dict[str, str]:
    output: dict[str, str] = {}
    used: set[str] = set()
    for message in spec.message_types:
        base = safe_identifier(message.name, prefix="message")
        candidate = base
        suffix = 2
        while candidate in used:
            candidate = f"{base}_{suffix}"
            suffix += 1
        output[message.name] = candidate
        used.add(candidate)
    return output


def _field_ids(message: MessageTypeSpec) -> dict[str, str]:
    output: dict[str, str] = {}
    used: set[str] = set()
    for field in message.fields:
        base = safe_identifier(field.name, prefix="field")
        candidate = base
        suffix = 2
        while candidate in used:
            candidate = f"{base}_{suffix}"
            suffix += 1
        output[field.name] = candidate
        used.add(candidate)
    return output


def _build_lua_source(spec: ProtocolSpec, warnings: tuple[str, ...]) -> str:
    protocol_id = safe_identifier(spec.protocol_name, prefix="protocol")
    proto = f"p_{protocol_id}"
    message_ids = _message_ids(spec)
    field_ids = {message.name: _field_ids(message) for message in spec.message_types}
    lines = [
        f"-- Generated from ProtocolSpec {spec.schema_version}.",
        "-- Supported subset: one complete UDP datagram or bounded fixed/length TCP frame,",
        "-- safe arithmetic field layouts, fixed constants, and built-in checksums.",
    ]
    lines.extend(f"-- WARNING: {_comment(warning)}" for warning in warnings)
    protocol_abbreviation = _lua_string(f"wireinfer_{protocol_id}")
    protocol_display = _lua_string(spec.protocol_name)
    truncated_abbreviation = _lua_string(f"wireinfer_{protocol_id}.truncated")
    invalid_abbreviation = _lua_string(f"wireinfer_{protocol_id}.invalid")
    checksum_abbreviation = _lua_string(f"wireinfer_{protocol_id}.checksum")
    lines.extend(
        [
            f"local {proto} = Proto({protocol_abbreviation}, {protocol_display})",
            "",
            "local expert_truncated = ProtoExpert.new(",
            f'    {truncated_abbreviation}, "Truncated message",',
            "    expert.group.MALFORMED, expert.severity.ERROR",
            ")",
            "local expert_invalid = ProtoExpert.new(",
            f'    {invalid_abbreviation}, "Invalid protocol field",',
            "    expert.group.MALFORMED, expert.severity.ERROR",
            ")",
            "local expert_checksum = ProtoExpert.new(",
            f'    {checksum_abbreviation}, "Checksum mismatch",',
            "    expert.group.CHECKSUM, expert.severity.WARN",
            ")",
            f"{proto}.experts = {{expert_truncated, expert_invalid, expert_checksum}}",
            "",
        ]
    )
    field_variables: list[str] = []
    checksum_status_variables: dict[tuple[str, str], str] = {}
    for message in spec.message_types:
        for field in message.fields:
            variable = _lua_field_variable(
                message_ids[message.name], field_ids[message.name][field.name]
            )
            field_variables.append(variable)
            lines.append(
                _lua_field_declaration(
                    spec,
                    protocol_id,
                    message,
                    field,
                    message_ids[message.name],
                    field_ids[message.name][field.name],
                )
            )
            if field.role is FieldRole.CHECKSUM:
                status = f"{variable}_good"
                checksum_status_variables[(message.name, field.name)] = status
                field_variables.append(status)
                status_abbreviation = _lua_string(
                    f"wireinfer_{protocol_id}.{message_ids[message.name]}."
                    f"{field_ids[message.name][field.name]}_good"
                )
                status_label = _lua_string(f"{message.name}.{field.name} valid")
                lines.append(
                    f"local {status} = ProtoField.bool({status_abbreviation}, {status_label})"
                )
    lines.extend(
        [
            "",
            f"{proto}.fields = {{{', '.join(field_variables)}}}",
            "",
        ]
    )
    lines.extend(_lua_helpers())
    lines.extend(_lua_checksum_helpers())
    for message in spec.message_types:
        lines.extend(
            _lua_matcher(
                message,
                message_ids[message.name],
            )
        )
        lines.extend(
            _lua_message_dissector(
                spec,
                message,
                message_ids[message.name],
                field_ids[message.name],
                checksum_status_variables,
            )
        )
    lines.extend(_lua_main_dissector(spec, proto, message_ids))
    lines.extend(_lua_registration(proto))
    lines.append("")
    return "\n".join(lines)


def _lua_field_variable(message_id: str, field_id: str) -> str:
    return f"f_{message_id}_{field_id}"


def _numeric_enum(field: FieldSpec) -> dict[int, str]:
    output: dict[int, str] = {}
    for value, label in field.enum_values.items():
        try:
            output[int(value, 0)] = label
        except ValueError:
            continue
    return output


def _lua_enum(values: Mapping[int, str]) -> str:
    return (
        "{"
        + ", ".join(f"[{value}] = {_lua_string(label)}" for value, label in sorted(values.items()))
        + "}"
    )


def _lua_field_declaration(
    spec: ProtocolSpec,
    protocol_id: str,
    message: MessageTypeSpec,
    field: FieldSpec,
    message_id: str,
    field_id: str,
) -> str:
    variable = _lua_field_variable(message_id, field_id)
    abbreviation = f"wireinfer_{protocol_id}.{message_id}.{field_id}"
    label = f"{message.name}.{field.name}"
    numeric = parser_numeric_type(spec, field)
    if numeric is not None:
        kind = f"{'int' if numeric.signed else 'uint'}{numeric.width * 8}"
        values = _numeric_enum(field)
        suffix = f", {_lua_enum(values)}" if values else ""
        return (
            f"local {variable} = ProtoField.{kind}({_lua_string(abbreviation)}, "
            f"{_lua_string(label)}, base.DEC{suffix})"
        )
    if string_encoding(field) is not None:
        return (
            f"local {variable} = ProtoField.string("
            f"{_lua_string(abbreviation)}, {_lua_string(label)})"
        )
    del spec
    return f"local {variable} = ProtoField.bytes({_lua_string(abbreviation)}, {_lua_string(label)})"


def _lua_helpers() -> list[str]:
    return [
        "local function valid_range(start_offset, size, frame_length)",
        '    return type(start_offset) == "number" and',
        '        type(size) == "number" and',
        "        start_offset >= 0 and size > 0 and",
        "        start_offset + size <= frame_length and",
        "        start_offset % 1 == 0 and size % 1 == 0",
        "end",
        "",
        "local function byte_range_matches(buffer, start_offset, expected, mask, frame_length)",
        "    if not valid_range(start_offset, #expected, frame_length) then return false end",
        "    for index = 1, #expected do",
        "        local actual = buffer(start_offset + index - 1, 1):uint()",
        "        local selected = mask and mask[index] or 255",
        "        if math.floor(actual / 1) % 256 ~= actual then return false end",
        "        local left = 0",
        "        local right = 0",
        "        local bit_value = 1",
        "        local a = actual",
        "        local b = expected[index]",
        "        local m = selected",
        "        for _ = 1, 8 do",
        "            if m % 2 == 1 then",
        "                if a % 2 == 1 then left = left + bit_value end",
        "                if b % 2 == 1 then right = right + bit_value end",
        "            end",
        "            a = math.floor(a / 2)",
        "            b = math.floor(b / 2)",
        "            m = math.floor(m / 2)",
        "            bit_value = bit_value * 2",
        "        end",
        "        if left ~= right then return false end",
        "    end",
        "    return true",
        "end",
        "",
        "local function validate_coverage(ranges, frame_length)",
        "    table.sort(ranges, function(left, right) return left.start < right.start end)",
        "    local cursor = 0",
        "    for _, item in ipairs(ranges) do",
        "        if item.start ~= cursor then",
        '            return false, "layout gap/overlap before " .. item.name',
        "        end",
        "        cursor = item.finish",
        "    end",
        "    if cursor ~= frame_length then",
        '        return false, "layout does not cover complete frame"',
        "    end",
        "    return true, nil",
        "end",
        "",
        "local function bxor(left, right)",
        "    local result = 0",
        "    local bit_value = 1",
        "    while left > 0 or right > 0 do",
        "        if left % 2 ~= right % 2 then result = result + bit_value end",
        "        left = math.floor(left / 2)",
        "        right = math.floor(right / 2)",
        "        bit_value = bit_value * 2",
        "    end",
        "    return result",
        "end",
        "",
    ]


def _lua_checksum_helpers() -> list[str]:
    defaults = []
    for name, (width, polynomial, init, xorout, reflected) in sorted(CHECKSUM_ALGORITHMS.items()):
        rendered_polynomial = str(polynomial) if polynomial is not None else "nil"
        rendered_init = str(init) if init is not None else "nil"
        rendered_xorout = str(xorout) if xorout is not None else "nil"
        rendered_reflected = "true" if reflected else "false" if reflected is not None else "nil"
        defaults.append(
            f"    [{_lua_string(name)}] = "
            f"{{{width}, {rendered_polynomial}, {rendered_init}, "
            f"{rendered_xorout}, {rendered_reflected}}},"
        )
    return [
        "local checksum_defaults = {",
        *defaults,
        "}",
        "",
        "local function reflect(value, width)",
        "    local output = 0",
        "    for _ = 1, width do",
        "        output = output * 2 + value % 2",
        "        value = math.floor(value / 2)",
        "    end",
        "    return output",
        "end",
        "",
        "local function crc(",
        "    buffer, start_offset, end_offset, width,",
        "    polynomial, init, xorout, reflected",
        ")",
        "    local modulus = 2 ^ width",
        "    local mask = modulus - 1",
        "    local register = init % modulus",
        "    if reflected then",
        "        local reflected_polynomial = reflect(polynomial, width)",
        "        for offset = start_offset, end_offset - 1 do",
        "            register = bxor(register, buffer(offset, 1):uint())",
        "            for _ = 1, 8 do",
        "                if register % 2 == 1 then",
        "                    register = bxor(",
        "                        math.floor(register / 2), reflected_polynomial",
        "                    )",
        "                else",
        "                    register = math.floor(register / 2)",
        "                end",
        "            end",
        "        end",
        "    else",
        "        local high_bit = 2 ^ (width - 1)",
        "        for offset = start_offset, end_offset - 1 do",
        "            local byte = buffer(offset, 1):uint()",
        "            register = bxor(register, byte * 2 ^ (width - 8))",
        "            for _ = 1, 8 do",
        "                if register >= high_bit then",
        "                    register = bxor((register * 2) % modulus, polynomial)",
        "                else",
        "                    register = (register * 2) % modulus",
        "                end",
        "            end",
        "        end",
        "    end",
        "    return bxor(register, xorout) % (mask + 1)",
        "end",
        "",
        "local function checksum(algorithm, buffer, start_offset, end_offset, parameters)",
        '    local initial = parameters["initial"] or 0',
        '    if algorithm == "sum8" then',
        "        local value = initial",
        "        for offset = start_offset, end_offset - 1 do",
        "            value = value + buffer(offset, 1):uint()",
        "        end",
        "        return value % 256",
        '    elseif algorithm == "xor8" then',
        "        local value = initial % 256",
        "        for offset = start_offset, end_offset - 1 do",
        "            value = bxor(value, buffer(offset, 1):uint())",
        "        end",
        "        return value",
        '    elseif algorithm == "twos_complement_sum8" or',
        '        algorithm == "twos-complement-sum8" then',
        "        local value = initial",
        "        for offset = start_offset, end_offset - 1 do",
        "            value = value + buffer(offset, 1):uint()",
        "        end",
        "        return (-value) % 256",
        '    elseif algorithm == "fletcher16" then',
        "        local first = initial % 255",
        '        local second = (parameters["second_initial"] or 0) % 255',
        "        for offset = start_offset, end_offset - 1 do",
        "            first = (first + buffer(offset, 1):uint()) % 255",
        "            second = (second + first) % 255",
        "        end",
        "        return second * 256 + first",
        "    end",
        "    local defaults = checksum_defaults[algorithm]",
        "    local width = defaults[1] * 8",
        '    local polynomial = parameters["polynomial"] or parameters["poly"] or defaults[2]',
        '    local init = parameters["init"] or defaults[3]',
        '    local xorout = parameters["xorout"] or defaults[4]',
        '    local reflected = parameters["reflect_input"]',
        '    if reflected == nil then reflected = parameters["refin"] end',
        "    if reflected == nil then reflected = defaults[5] end",
        "    return crc(",
        "        buffer, start_offset, end_offset, width,",
        "        polynomial, init, xorout, reflected",
        "    )",
        "end",
        "",
    ]


def _lua_matcher(message: MessageTypeSpec, message_id: str) -> list[str]:
    lines = [f"local function matches_{message_id}(buffer, frame_length)"]
    if not message.match_rules:
        lines.extend(["    return true", "end", ""])
        return lines
    for rule in message.match_rules:
        expected = _lua_bytes(rule.value)
        mask = _lua_bytes(rule.mask) if rule.mask is not None else "nil"
        lines.extend(
            [
                "    if not byte_range_matches(",
                f"        buffer, {rule.offset}, {expected}, {mask}, frame_length",
                "    ) then",
                "        return false",
                "    end",
            ]
        )
    lines.extend(["    return true", "end", ""])
    return lines


def _checksum_start_render(
    message: MessageTypeSpec,
    names: Mapping[str, str],
) -> str | None:
    checksum_field = next(
        (field for field in message.fields if field.role is FieldRole.CHECKSUM), None
    )
    if checksum_field is None:
        return None
    substitutions = {"message_length": "frame_length", **names}
    return render_expression(parse_expression(checksum_field.offset), substitutions, language="lua")


def _render_lua_expression(
    value: int | str,
    message: MessageTypeSpec,
    names: Mapping[str, str],
) -> str:
    expression = parse_expression(value)
    substitutions = {"message_length": "frame_length", **names}
    if "checksum_start" in expression.names:
        checksum_start = _checksum_start_render(message, names)
        assert checksum_start is not None
        substitutions["checksum_start"] = checksum_start
    return render_expression(expression, substitutions, language="lua")


def _lua_read_numeric(spec: ProtocolSpec, field: FieldSpec, range_name: str) -> str:
    numeric = parser_numeric_type(spec, field)
    assert numeric is not None
    order = resolved_storage_byte_order(spec, field)
    prefix = "le_" if numeric.width > 1 and order is ByteOrder.LITTLE else ""
    method = "int" if numeric.signed else "uint"
    return f"{range_name}:{prefix}{method}()"


def _lua_message_dissector(
    spec: ProtocolSpec,
    message: MessageTypeSpec,
    message_id: str,
    field_ids: Mapping[str, str],
    checksum_status_variables: Mapping[tuple[str, str], str],
) -> list[str]:
    lines = [
        f"local function dissect_{message_id}(buffer, pinfo, parent, frame_length)",
        f"    local tree = parent:add(buffer(0, frame_length), {_lua_string(message.name)})",
        "    local ranges = {}",
    ]
    numeric_names: dict[str, str] = {}
    value_names: dict[str, str] = {}
    start_names: dict[str, str] = {}
    range_names: dict[str, str] = {}
    for field in message.fields:
        field_id = field_ids[field.name]
        start = f"start_{field_id}"
        size = f"size_{field_id}"
        field_range = f"range_{field_id}"
        value = f"value_{field_id}"
        start_names[field.name] = start
        range_names[field.name] = field_range
        start_expression = _render_lua_expression(field.offset, message, numeric_names)
        size_expression = _render_lua_expression(field.size, message, numeric_names)
        boundary_message = _lua_string(f"field {field.name} exceeds frame boundary")
        lines.extend(
            [
                f"    local {start} = {start_expression}",
                f"    local {size} = {size_expression}",
                f"    if not valid_range({start}, {size}, frame_length) then",
                f"        tree:add_proto_expert_info(expert_truncated, {boundary_message})",
                "        return false",
                "    end",
                f"    local {field_range} = buffer({start}, {size})",
                "    table.insert(ranges, {",
                f"        start = {start}, finish = {start} + {size},",
                f"        name = {_lua_string(field.name)}",
                "    })",
            ]
        )
        variable = _lua_field_variable(message_id, field_id)
        numeric = parser_numeric_type(spec, field)
        if numeric is not None:
            add_method = (
                "add_le"
                if numeric.width > 1
                and resolved_storage_byte_order(spec, field) is ByteOrder.LITTLE
                else "add"
            )
            lines.extend(
                [
                    f"    local {value} = {_lua_read_numeric(spec, field, field_range)}",
                    f"    tree:{add_method}({variable}, {field_range})",
                ]
            )
            numeric_names[field.name] = value
            value_names[field.name] = value
        else:
            lines.append(f"    tree:add({variable}, {field_range})")
        if field.constant is not None:
            expected_bytes = _lua_bytes(constant_bytes(spec, field))
            mismatch_message = _lua_string(f"field {field.name} constant mismatch")
            lines.extend(
                [
                    "    if not byte_range_matches(",
                    f"        buffer, {start}, {expected_bytes}, nil, frame_length",
                    "    ) then",
                    f"        tree:add_proto_expert_info(expert_invalid, {mismatch_message})",
                    "        return false",
                    "    end",
                ]
            )
    expected = (
        str(message.fixed_size)
        if message.fixed_size is not None
        else _render_lua_expression(
            message.size_expression or "message_length", message, numeric_names
        )
    )
    lines.extend(
        [
            f"    local expected_length = {expected}",
            "    if expected_length ~= frame_length then",
            '        tree:add_proto_expert_info(expert_invalid, "bad message size")',
            "        return false",
            "    end",
            "    local coverage_ok, coverage_error = validate_coverage(ranges, frame_length)",
            "    if not coverage_ok then",
            "        tree:add_proto_expert_info(expert_invalid, coverage_error)",
            "        return false",
            "    end",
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
        covered_start_expression, covered_end_expression = parse_covered_range(
            definition.covered_range
        )
        substitutions = {"message_length": "frame_length", **numeric_names}
        substitutions["checksum_start"] = start_names[field.name]
        covered_start = render_expression(covered_start_expression, substitutions, language="lua")
        covered_end = render_expression(covered_end_expression, substitutions, language="lua")
        status = checksum_status_variables[(message.name, field.name)]
        field_id = field_ids[field.name]
        calculated = f"calculated_{field_id}"
        checksum_good = f"checksum_good_{field_id}"
        algorithm = _lua_string(definition.algorithm.lower())
        parameters = _lua_mapping(definition.parameters)
        checksum_message = _lua_string(f"checksum {definition.name} mismatch")
        lines.extend(
            [
                f"    local covered_start = {covered_start}",
                f"    local covered_end = {covered_end}",
                "    if covered_start < 0 or covered_end < covered_start or",
                "        covered_end > frame_length then",
                '        tree:add_proto_expert_info(expert_invalid, "bad checksum range")',
                "        return false",
                "    end",
                f"    local {calculated} = checksum(",
                f"        {algorithm}, buffer, covered_start, covered_end, {parameters}",
                "    )",
                f"    local {checksum_good} = {value_names[field.name]} == {calculated}",
                f"    tree:add({status}, {range_names[field.name]}, {checksum_good})",
                f"    if not {checksum_good} then",
                f"        tree:add_proto_expert_info(expert_checksum, {checksum_message})",
                "    end",
            ]
        )
    lines.extend(
        [
            f"    pinfo.cols.info = {_lua_string(message.name)}",
            "    return true",
            "end",
            "",
        ]
    )
    return lines


def _framing_header_size(spec: ProtocolSpec) -> int:
    framing = spec.framing
    candidates = [1]
    if framing.sync_word is not None:
        candidates.append(len(framing.sync_word))
    if framing.length_field_offset is not None and framing.length_field_size is not None:
        candidates.append(framing.length_field_offset + framing.length_field_size)
    if framing.minimum_size is not None:
        candidates.append(framing.minimum_size)
    return max(candidates)


def _lua_main_dissector(
    spec: ProtocolSpec, proto: str, message_ids: Mapping[str, str]
) -> list[str]:
    framing = spec.framing
    header_size = _framing_header_size(spec)
    lines = [
        f"function {proto}.dissector(buffer, pinfo, tree)",
        "    local available = buffer:len()",
        "    local can_desegment = pinfo.can_desegment == true or",
        "        pinfo.can_desegment == 1",
        f"    if available < {header_size} then",
        "        if can_desegment then",
        "            pinfo.desegment_offset = 0",
        f"            pinfo.desegment_len = {header_size} - available",
        "            return 0",
        "        end",
        f"        local short_tree = tree:add({proto}, buffer())",
        '        short_tree:add_proto_expert_info(expert_truncated, "frame header is truncated")',
        "        return 0",
        "    end",
        "    local frame_length = available",
    ]
    if framing.kind is FramingKind.FIXED_LENGTH:
        assert framing.fixed_size is not None
        lines.append(f"    frame_length = {framing.fixed_size}")
    elif framing.kind is FramingKind.LENGTH_PREFIXED:
        assert framing.length_field_offset is not None
        assert framing.length_field_size is not None
        start = framing.length_field_offset
        end = start + framing.length_field_size
        method = (
            "le_uint"
            if framing.length_field_size > 1 and framing.byte_order is ByteOrder.LITTLE
            else "uint"
        )
        lines.append(
            f"    frame_length = buffer({start}, {end - start}):{method}() + "
            f"{framing.length_adjustment}"
        )
    if framing.minimum_size is not None:
        lines.extend(
            [
                f"    if frame_length < {framing.minimum_size} then",
                f"        local bad = tree:add({proto}, buffer())",
                '        bad:add_proto_expert_info(expert_invalid, "length below minimum")',
                "        return 0",
                "    end",
            ]
        )
    if framing.maximum_size is not None:
        lines.extend(
            [
                f"    if frame_length > {framing.maximum_size} then",
                f"        local bad = tree:add({proto}, buffer())",
                '        bad:add_proto_expert_info(expert_invalid, "length above maximum")',
                "        return 0",
                "    end",
            ]
        )
    lines.extend(
        [
            "    if available < frame_length then",
            "        if can_desegment then",
            "            pinfo.desegment_offset = 0",
            "            pinfo.desegment_len = frame_length - available",
            "            return 0",
            "        end",
            f"        local short_tree = tree:add({proto}, buffer())",
            '        short_tree:add_proto_expert_info(expert_truncated, "truncated frame")',
            "        return 0",
            "    end",
            "    if available > frame_length and not can_desegment then",
            f"        local bad = tree:add({proto}, buffer())",
            '        bad:add_proto_expert_info(expert_invalid, "trailing datagram bytes")',
            "        return 0",
            "    end",
            f"    local root = tree:add({proto}, buffer(0, frame_length))",
            f"    pinfo.cols.protocol = {_lua_string(spec.protocol_name)}",
        ]
    )
    if framing.sync_word is not None:
        sync_word = _lua_bytes(framing.sync_word)
        lines.extend(
            [
                f"    if not byte_range_matches(buffer, 0, {sync_word}, nil, frame_length) then",
                '        root:add_proto_expert_info(expert_invalid, "sync word mismatch")',
                "        return 0",
                "    end",
            ]
        )
    lines.extend(["    local matched = 0", "    local selected = nil"])
    fallback: MessageTypeSpec | None = None
    for message in spec.message_types:
        if not message.match_rules:
            fallback = message
            continue
        message_id = message_ids[message.name]
        lines.extend(
            [
                f"    if matches_{message_id}(buffer, frame_length) then",
                "        matched = matched + 1",
                f"        selected = {_lua_string(message.name)}",
                "    end",
            ]
        )
    if fallback is not None:
        lines.append(
            f"    if matched == 0 then selected = {_lua_string(fallback.name)}; matched = 1 end"
        )
    lines.extend(
        [
            "    if matched == 0 then",
            '        root:add_proto_expert_info(expert_invalid, "no message type matched")',
            "        return 0",
            "    end",
            "    if matched > 1 then",
            '        root:add_proto_expert_info(expert_invalid, "ambiguous message type")',
            "        return 0",
            "    end",
        ]
    )
    for index, message in enumerate(spec.message_types):
        keyword = "if" if index == 0 else "elseif"
        lines.extend(
            [
                f"    {keyword} selected == {_lua_string(message.name)} then",
                f"        dissect_{message_ids[message.name]}(",
                "            buffer, pinfo, root, frame_length",
                "        )",
            ]
        )
    lines.extend(
        [
            "    end",
            "    return frame_length",
            "end",
            "",
        ]
    )
    return lines


def _lua_registration(proto: str) -> list[str]:
    return [
        f'{proto}.prefs.udp_port = Pref.uint("UDP port", 0, "Decode this UDP port (0 disables)")',
        f'{proto}.prefs.tcp_port = Pref.uint("TCP port", 0, "Decode this TCP port (0 disables)")',
        "local registered_udp_port = 0",
        "local registered_tcp_port = 0",
        "",
        f"function {proto}.init()",
        '    local udp_table = DissectorTable.get("udp.port")',
        '    local tcp_table = DissectorTable.get("tcp.port")',
        f"    if registered_udp_port ~= 0 then udp_table:remove(registered_udp_port, {proto}) end",
        f"    if registered_tcp_port ~= 0 then tcp_table:remove(registered_tcp_port, {proto}) end",
        f"    registered_udp_port = {proto}.prefs.udp_port",
        f"    registered_tcp_port = {proto}.prefs.tcp_port",
        f"    if registered_udp_port ~= 0 then udp_table:add(registered_udp_port, {proto}) end",
        f"    if registered_tcp_port ~= 0 then tcp_table:add(registered_tcp_port, {proto}) end",
        "end",
        f"{proto}.prefs_changed = {proto}.init",
    ]
