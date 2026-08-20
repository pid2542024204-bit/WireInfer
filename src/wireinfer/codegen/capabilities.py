"""Honest ProtocolSpec subset checks for every generator target."""

from __future__ import annotations

from dataclasses import dataclass

from wireinfer.models import (
    ByteOrder,
    FieldRole,
    FramingKind,
    MatchRule,
    MessageTypeSpec,
    ProtocolSpec,
    RuleSeverity,
)

from ._common import (
    CHECKSUM_ALGORITHMS,
    CapabilityIssue,
    CapabilityReport,
    GenerationTarget,
    constant_bytes,
    expression_linear_form,
    is_raw_data_type,
    parse_covered_range,
    parse_expression,
    parser_numeric_type,
    resolved_storage_byte_order,
)


@dataclass(frozen=True, slots=True)
class DispatchRule:
    """A common one-byte discriminator usable by declarative generators."""

    offset: int
    values: tuple[tuple[str, int], ...]


_HANDLED_VALIDATION_KINDS = {
    "checksum",
    "constant",
    "fixed_length",
    "length",
    "magic",
    "maximum_length",
    "minimum_length",
}
_SUPPORTED_FRAMING = {
    FramingKind.FIXED_LENGTH,
    FramingKind.LENGTH_PREFIXED,
    FramingKind.SYNC_WORD,
    FramingKind.DATAGRAM,
    FramingKind.STREAM,
    FramingKind.UNKNOWN,
}
_SUPPORTED_LENGTH_SEMANTICS = {
    "frame_length",
    "payload",
    "payload_length",
    "remaining",
    "remaining_length",
    "total",
    "total_frame_length",
    "total_length",
    "value_plus_constant",
}


def find_dispatch_rule(spec: ProtocolSpec) -> DispatchRule | None:
    """Find a common unmasked one-byte match offset with unique values."""

    if len(spec.message_types) < 2:
        return None
    common_offsets: set[int] | None = None
    by_message: dict[str, dict[int, int]] = {}
    for message in spec.message_types:
        candidates = {
            rule.offset: rule.value[0]
            for rule in message.match_rules
            if rule.mask is None and len(rule.value) == 1
        }
        by_message[message.name] = candidates
        offsets = set(candidates)
        common_offsets = offsets if common_offsets is None else common_offsets & offsets
    for offset in sorted(common_offsets or ()):
        values = tuple(
            (message.name, by_message[message.name][offset]) for message in spec.message_types
        )
        if len({value for _, value in values}) == len(values):
            return DispatchRule(offset=offset, values=values)
    return None


def check_capabilities(spec: ProtocolSpec, target: GenerationTarget | str) -> CapabilityReport:
    """Return all known errors and warnings without writing an artifact."""

    resolved_target = GenerationTarget(target)
    issues: list[CapabilityIssue] = []
    _check_shared(spec, resolved_target, issues)
    if resolved_target is GenerationTarget.KAITAI:
        _check_kaitai(spec, issues)
    elif resolved_target is GenerationTarget.WIRESHARK:
        _check_wireshark(spec, issues)
    else:
        _check_python(spec, issues)
    return CapabilityReport(resolved_target, tuple(issues))


def check_python_capabilities(spec: ProtocolSpec) -> CapabilityReport:
    return check_capabilities(spec, GenerationTarget.PYTHON)


def check_kaitai_capabilities(spec: ProtocolSpec) -> CapabilityReport:
    return check_capabilities(spec, GenerationTarget.KAITAI)


def check_wireshark_capabilities(spec: ProtocolSpec) -> CapabilityReport:
    return check_capabilities(spec, GenerationTarget.WIRESHARK)


def _add(
    issues: list[CapabilityIssue],
    code: str,
    message: str,
    *,
    fatal: bool = True,
    message_type: str | None = None,
    field: str | None = None,
) -> None:
    issues.append(CapabilityIssue(code, message, fatal, message_type, field))


def _check_shared(
    spec: ProtocolSpec,
    target: GenerationTarget,
    issues: list[CapabilityIssue],
) -> None:
    if spec.framing.kind not in _SUPPORTED_FRAMING:
        _add(issues, "framing-kind", f"unsupported framing kind {spec.framing.kind.value!r}")
    semantics = spec.framing.length_semantics
    if semantics is not None and semantics.lower() not in _SUPPORTED_LENGTH_SEMANTICS:
        _add(
            issues,
            "length-semantics",
            f"length semantics {semantics!r} cannot be reduced to value + length_adjustment",
        )
    if spec.framing.kind is FramingKind.LENGTH_PREFIXED:
        assert spec.framing.length_field_offset is not None
        assert spec.framing.length_field_size is not None
        if spec.framing.length_field_size > 1 and spec.framing.byte_order is ByteOrder.UNKNOWN:
            _add(issues, "length-endian", "multi-byte framing length has unknown byte order")

    fallback_messages = [message for message in spec.message_types if not message.match_rules]
    if len(spec.message_types) > 1 and len(fallback_messages) > 1:
        _add(
            issues,
            "ambiguous-dispatch",
            "multiple message types have no match rule; generated code cannot choose one safely",
        )

    for rule in spec.validation_rules:
        if rule.kind.lower() not in _HANDLED_VALIDATION_KINDS:
            _add(
                issues,
                "validation-rule",
                f"validation rule {rule.kind!r} is not implemented by the generator",
                fatal=rule.severity is RuleSeverity.ERROR,
            )

    for message in spec.message_types:
        _check_message(spec, message, target, issues)
    _check_checksums(spec, target, issues)


def _checksum_offset(message: MessageTypeSpec) -> int | str | None:
    checksum_fields = [field for field in message.fields if field.role is FieldRole.CHECKSUM]
    if not checksum_fields:
        return None
    return checksum_fields[0].offset


def _check_expression(
    value: int | str,
    *,
    available_names: set[str],
    checksum_offset: int | str | None,
    issues: list[CapabilityIssue],
    code: str,
    message: MessageTypeSpec,
    field_name: str | None = None,
) -> None:
    try:
        parsed = parse_expression(value)
    except ValueError as exc:
        _add(
            issues,
            code,
            str(exc),
            message_type=message.name,
            field=field_name,
        )
        return
    allowed = available_names | {"message_length"}
    unsupported = set(parsed.names) - allowed - {"checksum_start"}
    if unsupported:
        _add(
            issues,
            code,
            "expression references unavailable or non-numeric field(s): "
            + ", ".join(sorted(unsupported)),
            message_type=message.name,
            field=field_name,
        )
    if "checksum_start" not in parsed.names:
        return
    if checksum_offset is None:
        _add(
            issues,
            code,
            "expression uses checksum_start but this message has no checksum field",
            message_type=message.name,
            field=field_name,
        )
        return
    try:
        checksum_expression = parse_expression(checksum_offset)
    except ValueError:
        return
    if "checksum_start" in checksum_expression.names:
        _add(
            issues,
            code,
            "checksum_start is circular because the checksum offset also references checksum_start",
            message_type=message.name,
            field=field_name,
        )
        return
    missing = set(checksum_expression.names) - allowed
    if missing:
        _add(
            issues,
            code,
            "checksum_start depends on field(s) not available here: " + ", ".join(sorted(missing)),
            message_type=message.name,
            field=field_name,
        )


def _check_message(
    spec: ProtocolSpec,
    message: MessageTypeSpec,
    target: GenerationTarget,
    issues: list[CapabilityIssue],
) -> None:
    available_numeric: set[str] = set()
    checksum_offset = _checksum_offset(message)
    for field in message.fields:
        _check_expression(
            field.offset,
            available_names=available_numeric,
            checksum_offset=checksum_offset,
            issues=issues,
            code="field-offset",
            message=message,
            field_name=field.name,
        )
        _check_expression(
            field.size,
            available_names=available_numeric,
            checksum_offset=checksum_offset,
            issues=issues,
            code="field-size",
            message=message,
            field_name=field.name,
        )
        numeric = parser_numeric_type(spec, field)
        numeric_roles = {
            FieldRole.MESSAGE_TYPE,
            FieldRole.ENUM,
            FieldRole.FLAGS,
            FieldRole.LENGTH,
            FieldRole.COUNTER,
            FieldRole.INTEGER,
            FieldRole.TIMESTAMP,
            FieldRole.CHECKSUM,
        }
        if field.role in numeric_roles and numeric is None:
            if field.role in {FieldRole.INTEGER, FieldRole.TIMESTAMP} and is_raw_data_type(field):
                _add(
                    issues,
                    "raw-numeric-hypothesis",
                    "numeric byte order is unresolved; generated output preserves raw bytes",
                    fatal=False,
                    message_type=message.name,
                    field=field.name,
                )
            else:
                _add(
                    issues,
                    "numeric-width",
                    "numeric roles require an explicit 1, 2, 4, or 8 byte integer type",
                    message_type=message.name,
                    field=field.name,
                )
        if numeric is not None:
            if not isinstance(field.size, int) or numeric.width != field.size:
                _add(
                    issues,
                    "numeric-width",
                    f"data_type width {numeric.width} does not match field size {field.size!r}",
                    message_type=message.name,
                    field=field.name,
                )
            if numeric.width > 1 and resolved_storage_byte_order(spec, field) is ByteOrder.UNKNOWN:
                _add(
                    issues,
                    "numeric-endian",
                    "multi-byte numeric field requires a known byte order",
                    message_type=message.name,
                    field=field.name,
                )
            available_numeric.add(field.name)
        if field.role in {FieldRole.CONSTANT, FieldRole.MAGIC} and field.constant is None:
            _add(
                issues,
                "missing-constant",
                "constant/magic role has no expected constant value",
                message_type=message.name,
                field=field.name,
            )
        if field.constant is not None:
            try:
                constant_bytes(spec, field)
            except ValueError as exc:
                _add(
                    issues,
                    "constant-encoding",
                    str(exc),
                    message_type=message.name,
                    field=field.name,
                )
        for rule in field.validation_rules:
            if rule.kind.lower() not in _HANDLED_VALIDATION_KINDS:
                _add(
                    issues,
                    "field-validation-rule",
                    f"validation rule {rule.kind!r} is not implemented",
                    fatal=rule.severity is RuleSeverity.ERROR,
                    message_type=message.name,
                    field=field.name,
                )

    if message.size_expression is not None:
        _check_expression(
            message.size_expression,
            available_names=available_numeric,
            checksum_offset=checksum_offset,
            issues=issues,
            code="message-size",
            message=message,
        )
    elif message.fixed_size is None:
        _add(
            issues,
            "caller-framing",
            "message size is unresolved; the generated parser treats its input as one "
            "complete frame",
            fatal=False,
            message_type=message.name,
        )
    if target is GenerationTarget.KAITAI:
        _check_kaitai_layout(message, issues)


def _check_checksums(
    spec: ProtocolSpec,
    target: GenerationTarget,
    issues: list[CapabilityIssue],
) -> None:
    definitions = {definition.name: definition for definition in spec.checksum_definitions}
    for message in spec.message_types:
        for field in message.fields:
            if field.checksum_ref is not None and field.checksum_ref not in definitions:
                _add(
                    issues,
                    "checksum-reference",
                    f"checksum_ref {field.checksum_ref!r} does not name a definition",
                    message_type=message.name,
                    field=field.name,
                )
    for definition in spec.checksum_definitions:
        algorithm = definition.algorithm.lower()
        if algorithm not in CHECKSUM_ALGORITHMS:
            _add(
                issues,
                "checksum-algorithm",
                f"checksum algorithm {definition.algorithm!r} is unsupported",
            )
            continue
        width = CHECKSUM_ALGORITHMS[algorithm][0]
        matching_fields = [
            (message, field)
            for message in spec.message_types
            for field in message.fields
            if field.name == definition.field_name
            and (
                field.checksum_ref == definition.name
                or (field.checksum_ref is None and field.role is FieldRole.CHECKSUM)
            )
        ]
        if not matching_fields:
            _add(
                issues,
                "checksum-field",
                f"checksum definition {definition.name!r} has no matching checksum field",
            )
            continue
        for message, field in matching_fields:
            if field.size != width:
                _add(
                    issues,
                    "checksum-width",
                    f"algorithm stores {width} bytes but the field size is {field.size!r}",
                    message_type=message.name,
                    field=field.name,
                )
            try:
                start, end = parse_covered_range(definition.covered_range)
            except ValueError as exc:
                _add(
                    issues,
                    "checksum-range",
                    str(exc),
                    message_type=message.name,
                    field=field.name,
                )
            else:
                allowed = {
                    item.name
                    for item in message.fields
                    if parser_numeric_type(spec, item) is not None
                } | {"message_length", "checksum_start"}
                unsupported = (set(start.names) | set(end.names)) - allowed
                if unsupported:
                    _add(
                        issues,
                        "checksum-range",
                        "range references unsupported field(s): " + ", ".join(sorted(unsupported)),
                        message_type=message.name,
                        field=field.name,
                    )
            if width > 1 and definition.stored_endian is ByteOrder.UNKNOWN:
                _add(
                    issues,
                    "checksum-endian",
                    "multi-byte stored checksum requires a known byte order",
                    message_type=message.name,
                    field=field.name,
                )
        if any(not isinstance(value, (int, bool)) for value in definition.parameters.values()):
            _add(
                issues,
                "checksum-parameters",
                f"checksum definition {definition.name!r} has non-integer parameters",
            )
        if target is GenerationTarget.KAITAI:
            _add(
                issues,
                "kaitai-checksum",
                f"Kaitai output exposes {definition.field_name!r} but does not verify "
                f"{definition.algorithm}",
                fatal=False,
            )


def _check_python(spec: ProtocolSpec, issues: list[CapabilityIssue]) -> None:
    if spec.framing.kind in {FramingKind.SYNC_WORD, FramingKind.STREAM, FramingKind.UNKNOWN}:
        _add(
            issues,
            "python-record-boundary",
            "the Python parse_message API expects exactly one already-framed message",
            fatal=False,
        )


def _match_rule_backed_by_field(
    spec: ProtocolSpec, message: MessageTypeSpec, rule: MatchRule
) -> bool:
    if rule.mask is not None:
        return False
    for field in message.fields:
        if field.offset != rule.offset or field.size != len(rule.value):
            continue
        if field.role is FieldRole.STRING:
            return False
        if field.constant is None:
            return True
        try:
            if constant_bytes(spec, field) == rule.value:
                return True
        except ValueError:
            continue
    return False


def _check_kaitai(spec: ProtocolSpec, issues: list[CapabilityIssue]) -> None:
    dispatch = find_dispatch_rule(spec)
    if len(spec.message_types) > 1 and dispatch is None:
        _add(
            issues,
            "kaitai-dispatch",
            "multiple message types require a common unmasked one-byte discriminator",
        )
    for message in spec.message_types:
        for rule in message.match_rules:
            is_dispatch = (
                dispatch is not None
                and rule.offset == dispatch.offset
                and len(rule.value) == 1
                and rule.mask is None
            )
            if rule.mask is not None:
                _add(
                    issues,
                    "kaitai-mask",
                    "masked match rules cannot be represented as Kaitai contents/valid checks",
                    message_type=message.name,
                )
            elif not is_dispatch and not _match_rule_backed_by_field(spec, message, rule):
                _add(
                    issues,
                    "kaitai-match-rule",
                    "match rule is not represented by a constant field in the sequential layout",
                    message_type=message.name,
                )
    for message in spec.message_types:
        if message.limitations:
            _add(
                issues,
                "message-limitations",
                "message limitations are emitted as comments and remain the caller's "
                "responsibility",
                fatal=False,
                message_type=message.name,
            )
    for validation_rule in spec.validation_rules:
        if validation_rule.kind.lower() not in {"constant", "magic"}:
            _add(
                issues,
                "kaitai-validation",
                f"Kaitai output does not encode protocol validation rule {validation_rule.kind!r}",
                fatal=False,
            )


def _check_kaitai_layout(message: MessageTypeSpec, issues: list[CapabilityIssue]) -> None:
    cursor: tuple[dict[str, int], int] = ({}, 0)
    for field in message.fields:
        try:
            offset = expression_linear_form(parse_expression(field.offset))
            size = expression_linear_form(parse_expression(field.size))
        except ValueError:
            continue
        if offset != cursor:
            _add(
                issues,
                "kaitai-layout",
                "Kaitai seq requires fields to be contiguous in declaration order",
                message_type=message.name,
                field=field.name,
            )
        coefficients = dict(offset[0])
        for name, value in size[0].items():
            coefficients[name] = coefficients.get(name, 0) + value
            if coefficients[name] == 0:
                del coefficients[name]
        cursor = (coefficients, offset[1] + size[1])
    expected_value: int | str = (
        message.fixed_size
        if message.fixed_size is not None
        else message.size_expression or "message_length"
    )
    try:
        expected = expression_linear_form(parse_expression(expected_value))
    except ValueError:
        return
    end_of_stream = ({"message_length": 1}, 0)
    if cursor != expected and cursor != end_of_stream:
        _add(
            issues,
            "kaitai-layout-end",
            "sequential fields do not symbolically cover the complete message",
            message_type=message.name,
        )
    elif cursor == end_of_stream and expected != end_of_stream:
        _add(
            issues,
            "kaitai-message-size",
            "Kaitai treats its input as one framed message and does not independently "
            "cross-check size_expression against stream size",
            fatal=False,
            message_type=message.name,
        )


def _check_wireshark(spec: ProtocolSpec, issues: list[CapabilityIssue]) -> None:
    if (spec.framing.transport or "").lower() == "tcp" and spec.framing.kind not in {
        FramingKind.FIXED_LENGTH,
        FramingKind.LENGTH_PREFIXED,
    }:
        _add(
            issues,
            "wireshark-tcp-reassembly",
            "TCP output requires fixed_length or length_prefixed framing for bounded reassembly",
        )
    if spec.framing.kind in {FramingKind.SYNC_WORD, FramingKind.UNKNOWN, FramingKind.STREAM}:
        _add(
            issues,
            "wireshark-record-boundary",
            "without fixed/length framing the dissector treats each supplied buffer as one message",
            fatal=False,
        )
