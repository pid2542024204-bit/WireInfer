"""Composable end-to-end field inference and ProtocolSpec construction."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, replace
from typing import Any, cast

from wireinfer.alignment import (
    AlignmentLimitError,
    ProgressiveAlignmentResult,
    progressive_align,
)
from wireinfer.clustering import ClusteringConfig, cluster_samples
from wireinfer.config import InferenceConfig
from wireinfer.errors import InferenceError, ResourceLimitError
from wireinfer.framing import FramingCandidate, infer_framing
from wireinfer.inference.boundaries import BoundaryEvidence, propose_boundaries
from wireinfer.inference.checksums import detect_checksums
from wireinfer.inference.common import SemanticCandidate
from wireinfer.inference.constants import detect_constants
from wireinfer.inference.counters import detect_counters
from wireinfer.inference.enums import detect_enums
from wireinfer.inference.lengths import detect_length_fields
from wireinfer.inference.padding import detect_padding
from wireinfer.inference.strings import detect_strings
from wireinfer.inference.timestamps import detect_timestamps
from wireinfer.models import (
    AlternativeHypothesis,
    ByteOrder,
    ByteRange,
    ChecksumDefinition,
    Evidence,
    EvidenceLevel,
    FieldRole,
    FieldSpec,
    Finding,
    FramingKind,
    FramingSpec,
    InferenceResult,
    MatchRule,
    MessageTypeSpec,
    ProtocolSpec,
    Sample,
)


@dataclass(frozen=True, slots=True)
class _MessageGroup:
    name: str
    sample_positions: tuple[int, ...]
    type_value: int | None
    match_offset: int | None


_ROLE_PRIORITY = {
    "checksum": 100,
    "length": 96,
    "message_type": 94,
    "magic": 92,
    "counter": 90,
    "string": 88,
    "padding": 82,
    "timestamp": 76,
    "enum": 72,
    "constant": 68,
    "integer": 58,
    "payload": 20,
    "unknown": 10,
}


def _normalize_input_samples(
    samples: Iterable[Sample | bytes | bytearray | memoryview],
    config: InferenceConfig,
) -> tuple[Sample, ...]:
    output: list[Sample] = []
    total_bytes = 0
    for position, item in enumerate(samples):
        if position >= config.max_samples:
            raise ResourceLimitError(
                f"sample count exceeds max_samples={config.max_samples}",
                hint="use a smaller input or raise the trusted-input limit",
            )
        if isinstance(item, Sample):
            sample = item
        elif isinstance(item, (bytes, bytearray, memoryview)):
            raw = bytes(item)
            if not raw:
                raise InferenceError(f"sample {position} is empty")
            sample = Sample(raw=raw, source="<api>", index=position)
        else:
            raise TypeError("samples must contain Sample or bytes-like objects")
        if len(sample.raw) > config.max_sample_size:
            raise ResourceLimitError(
                f"sample {position} has {len(sample.raw)} bytes, above "
                f"max_sample_size={config.max_sample_size}"
            )
        if config.direction is not None and sample.direction != config.direction:
            continue
        if config.flow is not None and sample.flow != config.flow:
            continue
        total_bytes += len(sample.raw)
        if total_bytes > config.max_total_bytes:
            raise ResourceLimitError(
                f"decoded input exceeds max_total_bytes={config.max_total_bytes}"
            )
        output.append(sample)
    if not output:
        raise InferenceError("no samples remain after applying input filters")
    return tuple(output)


def _candidate_to_dict(candidate: FramingCandidate) -> dict[str, object]:
    return {
        "kind": candidate.kind,
        "score": candidate.score,
        "score_components": dict(candidate.score_components),
        "parameters": dict(candidate.parameters),
        "frame_ranges": [{"start": frame.start, "end": frame.end} for frame in candidate.frames],
        "unexplained_ranges": [
            {"start": item.start, "end": item.end} for item in candidate.unexplained
        ],
        "warnings": list(candidate.warnings),
    }


def _boundary_to_dict(boundary: BoundaryEvidence) -> dict[str, object]:
    return {
        "offset": boundary.offset,
        "score": boundary.score,
        "signals": list(boundary.signals),
    }


def _resolve_raw_stream(
    samples: tuple[Sample, ...],
    config: InferenceConfig,
) -> tuple[tuple[Sample, ...], tuple[FramingCandidate, ...], tuple[str, ...]]:
    unresolved_positions = {
        position
        for position, sample in enumerate(samples)
        if sample.metadata.get("framing") == "unresolved"
        and (
            sample.metadata.get("input_format") == "raw-binary"
            or sample.metadata.get("transport") == "tcp"
        )
    }
    if not unresolved_positions:
        return samples, (), ()

    framed: list[Sample] = []
    contextual_candidates: list[FramingCandidate] = []
    selected_signatures: set[tuple[str, tuple[tuple[str, str], ...]]] = set()
    warnings: list[str] = []
    for position, source in enumerate(samples):
        if position not in unresolved_positions:
            framed.append(source)
            continue
        candidates = infer_framing(source.raw, config)
        if not candidates:
            context = "TCP stream" if source.metadata.get("transport") == "tcp" else "raw stream"
            raise InferenceError(
                f"{context} sample {source.index} produced no framing candidate with "
                "at least three bounded frames"
            )
        selected = candidates[0]
        selected_signatures.add(
            (
                selected.kind,
                tuple(sorted((key, repr(value)) for key, value in selected.parameters.items())),
            )
        )
        for candidate in candidates:
            contextual_candidates.append(
                replace(
                    candidate,
                    parameters={**dict(candidate.parameters), "stream_index": position},
                )
            )
        if len(framed) + len(selected.frames) > config.max_samples:
            raise ResourceLimitError(
                f"inferred frame count exceeds max_samples={config.max_samples}",
                hint="use a smaller capture, filter a flow, or raise the trusted-input limit",
            )
        for local_index, frame in enumerate(selected.frames):
            framed.append(
                Sample(
                    raw=source.raw[frame.start : frame.end],
                    source=source.source,
                    index=len(framed),
                    timestamp=source.timestamp,
                    direction=source.direction,
                    flow=source.flow,
                    stream_offset=(source.stream_offset or 0) + frame.start,
                    metadata={
                        **dict(source.metadata),
                        "framing": "inferred",
                        "framing_kind": selected.kind,
                        "framing_score": selected.score,
                        "source_stream_index": position,
                        "stream_frame_index": local_index,
                    },
                )
            )
        warnings.extend(f"stream {position}: {warning}" for warning in selected.warnings)
        if selected.unexplained:
            warnings.append(
                f"stream {position}: selected framing retains "
                f"{sum(item.size for item in selected.unexplained)} unexplained stream byte(s)"
            )
    if len(selected_signatures) > 1:
        warnings.append(
            "independent TCP/raw streams selected different framing parameters; "
            "the highest-scoring candidate defines the shared ProtocolSpec"
        )
    ranked_candidates = tuple(
        sorted(
            contextual_candidates,
            key=lambda candidate: (
                -candidate.score,
                candidate.kind,
                repr(sorted(candidate.parameters.items())),
            ),
        )[: config.max_framing_candidates]
    )
    return tuple(framed), ranked_candidates, tuple(dict.fromkeys(warnings))


def _semantic_candidates(
    messages: Sequence[bytes],
    config: InferenceConfig,
    *,
    cluster_labels: Sequence[int] | None = None,
) -> tuple[SemanticCandidate, ...]:
    candidates: list[SemanticCandidate] = []
    candidates.extend(detect_constants(messages))
    candidates.extend(detect_length_fields(messages))
    candidates.extend(detect_counters(messages))
    candidates.extend(detect_strings(messages))
    candidates.extend(detect_padding(messages))
    candidates.extend(detect_timestamps(messages))
    candidates.extend(detect_enums(messages, cluster_labels=cluster_labels))
    if config.checksum_search != "off":
        candidates.extend(
            detect_checksums(
                messages,
                max_candidates=4 if config.checksum_search == "fast" else 16,
            )
        )
    return tuple(candidates)


def _overlaps(left: SemanticCandidate, right: SemanticCandidate) -> bool:
    return left.start < right.end and right.start < left.end


def _choose_type_candidate(
    messages: Sequence[bytes], candidates: Sequence[SemanticCandidate]
) -> SemanticCandidate | None:
    string_ranges = [
        item for item in candidates if item.role == "string" and item.confidence >= 0.65
    ]
    length_ranges = [
        item for item in candidates if item.role == "length" and item.confidence >= 0.7
    ]
    structural_type_offsets = {
        item.end
        for item in candidates
        if item.role in {"magic", "length"} and item.confidence >= 0.7
    }
    viable: list[SemanticCandidate] = []
    for candidate in candidates:
        if candidate.role not in {"message_type", "enum"} or candidate.width != 1:
            continue
        if candidate.confidence < (0.7 if candidate.role == "message_type" else 0.78):
            continue
        string_conflict = any(_overlaps(candidate, item) for item in string_ranges)
        if (
            string_conflict
            and not (
                candidate.role == "message_type"
                and candidate.confidence >= 0.75
                and candidate.start in structural_type_offsets
            )
        ) or any(_overlaps(candidate, item) for item in length_ranges):
            continue
        counts = Counter(message[candidate.start] for message in messages)
        if not 2 <= len(counts) <= 16 or min(counts.values()) < 2:
            continue
        viable.append(candidate)
    if not viable:
        return None
    return max(
        viable,
        key=lambda item: (
            item.confidence
            + (0.08 if item.role == "message_type" else 0.0)
            + 0.04 / (item.start + 1),
            -item.start,
        ),
    )


def _message_groups(
    messages: Sequence[bytes], type_candidate: SemanticCandidate | None
) -> tuple[_MessageGroup, ...]:
    if type_candidate is None:
        return (_MessageGroup("message", tuple(range(len(messages))), None, None),)
    grouped: dict[int, list[int]] = defaultdict(list)
    for position, message in enumerate(messages):
        grouped[message[type_candidate.start]].append(position)
    return tuple(
        _MessageGroup(
            name=f"message_{value:02x}",
            sample_positions=tuple(positions),
            type_value=value,
            match_offset=type_candidate.start,
        )
        for value, positions in sorted(grouped.items())
    )


def _single_type_candidate(
    messages: Sequence[bytes], candidates: Sequence[SemanticCandidate]
) -> SemanticCandidate | None:
    """Recognize a stable one-byte discriminator directly after a length field.

    With only one observed message type, an enum detector cannot establish a
    discriminator.  The structural position still provides useful evidence,
    though, and retaining the competing ``constant`` interpretation keeps the
    result honest.
    """

    lengths = sorted(
        (item for item in candidates if item.role == "length" and item.confidence >= 0.7),
        key=lambda item: (item.confidence, item.width, -item.start),
        reverse=True,
    )
    for length in lengths:
        offset = length.end
        if any(len(message) <= offset for message in messages):
            continue
        value = messages[0][offset]
        if any(message[offset] != value for message in messages[1:]):
            continue
        constant = next(
            (
                item
                for item in candidates
                if item.role == "constant"
                and item.start <= offset
                and item.end >= offset + 1
                and item.confidence >= 0.7
            ),
            None,
        )
        if constant is None:
            continue
        return SemanticCandidate(
            role="message_type",
            start=offset,
            end=offset + 1,
            confidence=min(0.86, 0.62 + 0.2 * length.confidence + 0.1 * constant.confidence),
            score_components={
                "constant_support": constant.confidence,
                "length_adjacency": 1.0,
                "single_observed_value": 1.0,
            },
            hypothesis={"values": [{"value": value, "sample_count": len(messages)}]},
            evidence=(
                "one stable byte immediately follows the inferred length field",
                f"the value 0x{value:02x} occurs in all {len(messages)} samples",
            ),
            coverage=1.0,
            alternatives=(
                {
                    "role": "constant",
                    "reason": "only one discriminator value was observed",
                },
            ),
            warnings=(
                "message-type role is structural because the dataset contains only one value",
            ),
        )
    return None


def _candidate_key(candidate: SemanticCandidate) -> str:
    return f"{candidate.role}_{candidate.start}_{candidate.end}"


def _refined_structural_candidates(
    candidates: Sequence[SemanticCandidate],
) -> tuple[SemanticCandidate, ...]:
    """Split a leading constant where a supported length field starts inside it."""

    structural = [item for item in candidates if item.role in {"magic", "length"}]
    lengths = [item for item in structural if item.role == "length"]
    if not lengths:
        return tuple(structural)
    length = max(
        lengths,
        key=lambda item: (item.confidence, item.width, -item.start),
    )
    refined: list[SemanticCandidate] = []
    for magic in (item for item in structural if item.role == "magic"):
        if magic.start != 0 or not 0 < length.start < magic.end:
            continue
        encoded = magic.hypothesis.get("value_hex")
        if not isinstance(encoded, str):
            continue
        value = bytes.fromhex(encoded)[: length.start]
        if not value:
            continue
        refined.append(
            SemanticCandidate(
                role="magic",
                start=0,
                end=length.start,
                confidence=magic.confidence,
                score_components={**dict(magic.score_components), "length_boundary": 1.0},
                hypothesis={"value_hex": value.hex()},
                evidence=(
                    *magic.evidence,
                    "the leading constant is split at an independently supported length field",
                ),
                coverage=magic.coverage,
                alternatives=magic.alternatives,
                warnings=magic.warnings,
            )
        )
    return tuple((*structural, *refined))


def _refined_string_candidates(
    candidates: Sequence[SemanticCandidate],
) -> tuple[SemanticCandidate, ...]:
    """Retain the printable suffix when a counter byte adjoins an ASCII field."""

    refined: list[SemanticCandidate] = []
    counters = [item for item in candidates if item.role == "counter"]
    for string in (item for item in candidates if item.role == "string"):
        for counter in counters:
            if not string.start <= counter.start < counter.end < string.end:
                continue
            removed = counter.end - string.start
            hypothesis = dict(string.hypothesis)
            hypothesis["fixed_width"] = string.end - counter.end
            examples = hypothesis.get("examples")
            if isinstance(examples, list) and all(isinstance(item, str) for item in examples):
                hypothesis["examples"] = [item[removed:] for item in examples]
            refined.append(
                SemanticCandidate(
                    role="string",
                    start=counter.end,
                    end=string.end,
                    confidence=string.confidence,
                    score_components={
                        **dict(string.score_components),
                        "counter_boundary": 1.0,
                    },
                    hypothesis=hypothesis,
                    evidence=(
                        *string.evidence,
                        "printable suffix begins after an independently supported counter",
                    ),
                    coverage=string.coverage,
                    alternatives=string.alternatives,
                    warnings=string.warnings,
                )
            )
    return tuple((*candidates, *refined))


def _to_finding(
    candidate: SemanticCandidate,
    sample_positions: Sequence[int],
    total_samples: int,
) -> Finding:
    alternatives = tuple(
        AlternativeHypothesis(
            hypothesis=str(item.get("role", item.get("hypothesis", item))),
            confidence=round(candidate.confidence * 0.65, 6),
            reason=str(item.get("reason", "lower-ranked compatible interpretation")),
        )
        for item in candidate.alternatives
    )
    supporting = tuple(
        Evidence(
            description=description,
            level=EvidenceLevel.DERIVED_MEASUREMENT,
            sample_indices=tuple(sample_positions[:32]),
            details={"evidence_id": _candidate_key(candidate)},
        )
        for description in candidate.evidence
    )
    group_fraction = len(sample_positions) / total_samples
    return Finding(
        kind=candidate.role,
        value_hypothesis=dict(candidate.hypothesis),
        confidence=candidate.confidence,
        score_components=dict(candidate.score_components),
        supporting_evidence=supporting,
        sample_coverage=min(1.0, candidate.coverage * group_fraction),
        byte_range=ByteRange(candidate.start, candidate.end),
        alternative_hypotheses=alternatives,
        warnings=candidate.warnings,
    )


def _select_candidates(
    candidates: Sequence[SemanticCandidate],
    *,
    static_limit: int,
    type_candidate: SemanticCandidate | None,
) -> list[SemanticCandidate]:
    pool = [
        item
        for item in candidates
        if item.end <= static_limit and item.role not in {"payload", "unknown", "timestamp"}
    ]
    if type_candidate is not None and type_candidate.end <= static_limit:
        pool.append(type_candidate)
    pool.sort(
        key=lambda item: (
            _ROLE_PRIORITY.get(item.role, 0),
            item.confidence,
            item.width if item.role in {"magic", "string", "counter", "length"} else -item.width,
            -item.start,
        ),
        reverse=True,
    )
    selected: list[SemanticCandidate] = []
    for candidate in pool:
        minimum_confidence = 0.45 if candidate.role == "enum" else 0.52
        if candidate.confidence < minimum_confidence:
            continue
        if any(_overlaps(candidate, existing) for existing in selected):
            continue
        selected.append(candidate)
    selected.sort(key=lambda item: (item.start, item.end))
    return selected


def _role(candidate: SemanticCandidate) -> FieldRole:
    try:
        return FieldRole(candidate.role)
    except ValueError:
        return FieldRole.UNKNOWN


def _byte_order(value: object) -> ByteOrder | None:
    if value == "big":
        return ByteOrder.BIG
    if value == "little":
        return ByteOrder.LITTLE
    return None


def _field_type(role: FieldRole, width: int, hypothesis: dict[str, Any]) -> str:
    if role is FieldRole.STRING:
        return str(hypothesis.get("encoding", "ascii"))
    if role in {
        FieldRole.LENGTH,
        FieldRole.COUNTER,
        FieldRole.INTEGER,
        FieldRole.TIMESTAMP,
        FieldRole.ENUM,
        FieldRole.MESSAGE_TYPE,
        FieldRole.CHECKSUM,
    } and width in {1, 2, 4, 8}:
        return f"uint{width * 8}"
    return "bytes"


def _make_field(
    candidate: SemanticCandidate,
    name: str,
    *,
    offset: int | str | None = None,
    size: int | str | None = None,
    checksum_ref: str | None = None,
) -> FieldSpec:
    role = _role(candidate)
    hypothesis = dict(candidate.hypothesis)
    width = candidate.width
    enum_values: dict[str, str] = {}
    if role in {FieldRole.ENUM, FieldRole.MESSAGE_TYPE}:
        for item in cast(list[dict[str, object]], hypothesis.get("values", [])):
            enum_value = cast(int, item["value"])
            enum_values[str(enum_value)] = f"value_{enum_value:02x}"
    constant: bytes | None = None
    encoded_constant = hypothesis.get("value_hex")
    if isinstance(encoded_constant, str):
        constant = bytes.fromhex(encoded_constant)
    return FieldSpec(
        name=name,
        role=role,
        offset=candidate.start if offset is None else offset,
        size=width if size is None else size,
        data_type=_field_type(role, width, hypothesis),
        byte_order=_byte_order(
            hypothesis.get("stored_endian")
            if role is FieldRole.CHECKSUM
            else hypothesis.get("endian")
        ),
        signed=False
        if role
        in {
            FieldRole.LENGTH,
            FieldRole.COUNTER,
            FieldRole.INTEGER,
            FieldRole.TIMESTAMP,
            FieldRole.ENUM,
            FieldRole.MESSAGE_TYPE,
            FieldRole.CHECKSUM,
        }
        else None,
        constant=constant,
        enum_values=enum_values,
        checksum_ref=checksum_ref,
        confidence=candidate.confidence,
        evidence_refs=(_candidate_key(candidate),),
        alternatives=tuple(str(item) for item in candidate.alternatives),
        description=f"Evidence-backed {candidate.role} hypothesis",
    )


def _generic_field(
    *,
    name: str,
    role: FieldRole,
    offset: int | str,
    size: int | str,
    confidence: float,
    description: str,
    byte_order: ByteOrder | None = None,
) -> FieldSpec:
    width = size if isinstance(size, int) else 0
    numeric_integer = (
        role is FieldRole.INTEGER
        and width in {1, 2, 4, 8}
        and byte_order in {ByteOrder.BIG, ByteOrder.LITTLE}
    )
    return FieldSpec(
        name=name,
        role=role,
        offset=offset,
        size=size,
        data_type=f"uint{width * 8}" if numeric_integer else "bytes",
        byte_order=byte_order if numeric_integer else None,
        signed=False if numeric_integer else None,
        confidence=confidence,
        alternatives=("unknown raw bytes",) if role is not FieldRole.UNKNOWN else (),
        description=description,
    )


def _fields_for_group(
    messages: Sequence[bytes],
    candidates: Sequence[SemanticCandidate],
    *,
    type_candidate: SemanticCandidate | None,
    checksum_ref: str | None,
    protocol_order: ByteOrder,
) -> tuple[FieldSpec, ...]:
    minimum = min(map(len, messages))
    maximum = max(map(len, messages))
    fixed = minimum == maximum
    checksum_candidates = [item for item in candidates if item.role == "checksum"]
    checksum = max(checksum_candidates, key=lambda item: item.confidence, default=None)
    checksum_width = checksum.width if checksum is not None else 0
    static_limit = minimum if fixed else minimum - checksum_width
    eligible_candidates = [
        item
        for item in candidates
        if not (
            fixed
            and item.role == "length"
            and not (
                item.hypothesis.get("relation") == "total_frame_length"
                and item.hypothesis.get("adjustment") == 0
                and not item.hypothesis.get("failed_samples")
            )
        )
    ]
    selected = _select_candidates(
        [
            item
            for item in _refined_string_candidates(eligible_candidates)
            if item.role != "checksum"
            and (
                item.role != "message_type"
                or type_candidate is None
                or item.start == type_candidate.start
            )
        ],
        static_limit=static_limit,
        type_candidate=type_candidate,
    )
    if fixed and checksum is not None:
        selected.append(checksum)
        selected.sort(key=lambda item: (item.start, item.end))

    fields: list[FieldSpec] = []
    counters: Counter[str] = Counter()
    cursor = 0

    def append_candidate(candidate: SemanticCandidate) -> None:
        counters[candidate.role] += 1
        suffix = counters[candidate.role]
        name = candidate.role if suffix == 1 else f"{candidate.role}_{suffix}"
        fields.append(
            _make_field(
                candidate,
                name,
                checksum_ref=checksum_ref if candidate.role == "checksum" else None,
            )
        )

    for candidate in selected:
        if candidate.start < cursor:
            continue
        if candidate.start > cursor:
            _append_gap_fields(
                fields,
                cursor,
                candidate.start,
                previous_role=fields[-1].role if fields else None,
                next_role=_role(candidate),
                protocol_order=protocol_order,
            )
        append_candidate(candidate)
        cursor = candidate.end

    if fixed:
        if cursor < maximum:
            _append_gap_fields(
                fields,
                cursor,
                maximum,
                previous_role=fields[-1].role if fields else None,
                next_role=None,
                protocol_order=protocol_order,
            )
    else:
        # The shortest sample only gives an upper bound for the static prefix.
        # Preserve a strongly implied natural-width integer, but do not label the
        # first bytes of a variable payload as a fixed unknown field.
        remaining_prefix = static_limit - cursor
        previous_role = fields[-1].role if fields else None
        inferred_width = 0
        if previous_role is FieldRole.ENUM and remaining_prefix > 4:
            inferred_width = 4
        elif (
            previous_role
            in {
                FieldRole.COUNTER,
                FieldRole.MESSAGE_TYPE,
                FieldRole.LENGTH,
            }
            and remaining_prefix > 4
        ):
            inferred_width = 2
        elif previous_role in {
            FieldRole.COUNTER,
            FieldRole.ENUM,
            FieldRole.MESSAGE_TYPE,
            FieldRole.LENGTH,
        } and remaining_prefix in {2, 4}:
            inferred_width = remaining_prefix
        if inferred_width:
            fields.append(
                _generic_field(
                    name=f"integer_{cursor}",
                    role=FieldRole.INTEGER,
                    offset=cursor,
                    size=inferred_width,
                    confidence=0.52,
                    description=(
                        "Natural-width integer candidate; units and signedness are unknown"
                    ),
                    byte_order=protocol_order,
                )
            )
            cursor += inferred_width
        payload_size_expression = (
            f"message_length - {cursor + checksum_width}"
            if checksum_width
            else f"message_length - {cursor}"
        )
        fields.append(
            _generic_field(
                name="payload",
                role=FieldRole.PAYLOAD,
                offset=cursor,
                size=payload_size_expression,
                confidence=0.55,
                description="Variable region retained without a stronger semantic interpretation",
            )
        )
        if checksum is not None:
            fields.append(
                _make_field(
                    checksum,
                    "checksum",
                    offset=f"message_length - {checksum_width}",
                    size=checksum_width,
                    checksum_ref=checksum_ref,
                )
            )
    return tuple(fields)


def _append_gap_fields(
    fields: list[FieldSpec],
    start: int,
    end: int,
    *,
    previous_role: FieldRole | None,
    next_role: FieldRole | None,
    protocol_order: ByteOrder,
) -> None:
    width = end - start
    numeric_context = previous_role in {
        FieldRole.COUNTER,
        FieldRole.ENUM,
        FieldRole.MESSAGE_TYPE,
        FieldRole.LENGTH,
    }
    integer_width = 0
    if previous_role is FieldRole.ENUM and width > 4:
        integer_width = 4
    elif numeric_context and width > 4:
        integer_width = 2
    elif numeric_context and width in {2, 4}:
        integer_width = width
    if integer_width:
        fields.append(
            _generic_field(
                name=f"integer_{start}",
                role=FieldRole.INTEGER,
                offset=start,
                size=integer_width,
                confidence=0.52,
                description="Natural-width integer candidate; units and signedness are unknown",
                byte_order=protocol_order,
            )
        )
        start += integer_width
        width -= integer_width
    if width <= 0:
        return
    role = FieldRole.PAYLOAD if width >= 3 or next_role is FieldRole.CHECKSUM else FieldRole.UNKNOWN
    fields.append(
        _generic_field(
            name=f"{role.value}_{start}",
            role=role,
            offset=start,
            size=width,
            confidence=0.45 if role is FieldRole.PAYLOAD else 0.3,
            description=(
                "Opaque bytes retained as payload"
                if role is FieldRole.PAYLOAD
                else "Unresolved bytes retained verbatim"
            ),
        )
    )


def _protocol_order(candidates: Sequence[SemanticCandidate], config: InferenceConfig) -> ByteOrder:
    if config.byte_order_hint == "big":
        return ByteOrder.BIG
    if config.byte_order_hint == "little":
        return ByteOrder.LITTLE
    votes: Counter[str] = Counter()
    for candidate in candidates:
        endian = candidate.hypothesis.get("endian")
        if endian in {"big", "little"} and candidate.width > 1:
            votes[str(endian)] += max(1, round(candidate.confidence * 10))
    if not votes or votes["big"] == votes["little"]:
        return ByteOrder.UNKNOWN
    return ByteOrder(votes.most_common(1)[0][0])


def _framing_spec(
    messages: Sequence[bytes],
    semantic: Sequence[SemanticCandidate],
    raw_candidates: Sequence[FramingCandidate],
) -> FramingSpec:
    minimum = min(map(len, messages))
    maximum = max(map(len, messages))
    if raw_candidates:
        chosen = raw_candidates[0]
        if chosen.kind == "fixed":
            return FramingSpec(
                kind=FramingKind.FIXED_LENGTH,
                fixed_size=_require_int(chosen.parameters["frame_length"], "frame_length"),
                minimum_size=minimum,
                maximum_size=maximum,
                confidence=chosen.score,
                evidence_refs=("framing_0",),
            )
        if chosen.kind == "length":
            sync_hex = chosen.parameters.get("sync_word")
            return FramingSpec(
                kind=FramingKind.LENGTH_PREFIXED,
                sync_word=bytes.fromhex(str(sync_hex)) if sync_hex else None,
                length_field_offset=_require_int(chosen.parameters["field_offset"], "field_offset"),
                length_field_size=_require_int(chosen.parameters["field_width"], "field_width"),
                byte_order=ByteOrder(str(chosen.parameters["endian"])),
                length_adjustment=_require_int(
                    chosen.parameters["length_adjustment"], "length_adjustment"
                ),
                length_semantics=str(chosen.parameters["interpretation"]),
                minimum_size=minimum,
                maximum_size=maximum,
                confidence=chosen.score,
                evidence_refs=("framing_0",),
            )
        sync_hex = chosen.parameters.get("sync_word")
        return FramingSpec(
            kind=FramingKind.SYNC_WORD,
            sync_word=bytes.fromhex(str(sync_hex)) if sync_hex else None,
            minimum_size=minimum,
            maximum_size=maximum,
            confidence=chosen.score,
            evidence_refs=("framing_0",),
        )
    if minimum == maximum:
        return FramingSpec(
            kind=FramingKind.FIXED_LENGTH,
            fixed_size=minimum,
            minimum_size=minimum,
            maximum_size=maximum,
            confidence=0.9,
            evidence_refs=("observed_equal_lengths",),
        )
    length_candidates = [item for item in semantic if item.role == "length"]
    if length_candidates:
        candidate = max(length_candidates, key=lambda item: item.confidence)
        magic = next((item for item in semantic if item.role == "magic"), None)
        return FramingSpec(
            kind=FramingKind.LENGTH_PREFIXED,
            sync_word=(
                bytes.fromhex(str(magic.hypothesis["value_hex"])) if magic is not None else None
            ),
            length_field_offset=candidate.start,
            length_field_size=candidate.width,
            byte_order=_byte_order(candidate.hypothesis.get("endian")) or ByteOrder.BIG,
            length_adjustment=int(candidate.hypothesis.get("adjustment", 0)),
            length_semantics=str(candidate.hypothesis.get("relation", "total_frame_length")),
            minimum_size=minimum,
            maximum_size=maximum,
            confidence=candidate.confidence,
            evidence_refs=(_candidate_key(candidate),),
        )
    return FramingSpec(
        kind=FramingKind.DATAGRAM,
        minimum_size=minimum,
        maximum_size=maximum,
        confidence=1.0,
        evidence_refs=("observed_message_boundaries",),
    )


def _require_int(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise InferenceError(f"framing candidate {name} is not an integer")
    return value


def _checksum_definition(
    candidate: SemanticCandidate,
    *,
    name: str,
    field_name: str,
) -> ChecksumDefinition:
    hypothesis = candidate.hypothesis
    matched = cast(list[int], hypothesis.get("matched_samples", []))
    failed = cast(list[int], hypothesis.get("failed_samples", []))
    covered = cast(dict[str, object], hypothesis.get("covered_range", {}))
    return ChecksumDefinition(
        name=name,
        algorithm=str(hypothesis["algorithm"]),
        field_name=field_name,
        covered_range=f"{covered.get('start', 0)}:message_length-{candidate.width}",
        stored_endian=_byte_order(hypothesis.get("stored_endian")) or ByteOrder.BIG,
        parameters=cast(dict[str, object], hypothesis.get("parameters", {})),
        matched_samples=len(matched),
        failed_samples=len(failed),
        confidence=candidate.confidence,
    )


def infer_messages(
    samples: Iterable[Sample | bytes | bytearray | memoryview],
    config: InferenceConfig | None = None,
) -> InferenceResult:
    """Run the complete deterministic inference pipeline over local samples."""

    settings = config or InferenceConfig()
    normalized = _normalize_input_samples(samples, settings)
    normalized, framing_candidates, framing_warnings = _resolve_raw_stream(normalized, settings)
    messages = tuple(sample.raw for sample in normalized)
    if len(messages) < 3:
        raise InferenceError("at least three framed messages are required for inference")

    clustering = cluster_samples(
        messages,
        config=ClusteringConfig(
            distance_threshold=settings.clustering_distance_threshold,
            max_pairwise_comparisons=settings.max_pairwise_comparisons,
            max_clusters=settings.max_clusters,
            min_cluster_size=settings.min_cluster_size,
        ),
    )
    global_candidates = _semantic_candidates(
        messages,
        settings,
        cluster_labels=clustering.assignments,
    )
    type_candidate = _choose_type_candidate(messages, global_candidates)
    groups = _message_groups(messages, type_candidate)
    order = _protocol_order(global_candidates, settings)

    findings: list[Finding] = []
    finding_identities: set[tuple[str, int, int, str]] = set()
    evidence_references: dict[str, str] = {
        "observed_equal_lengths": "All selected messages have the same observed length.",
        "observed_message_boundaries": "Input records provide explicit message boundaries.",
    }
    warnings = list(framing_warnings)
    warnings.extend(clustering.warnings)
    alignment_cells_evaluated = 0
    aligned_group_count = 0
    skipped_alignment_group_count = 0
    boundary_candidate_count = 0
    group_analysis: list[dict[str, object]] = []
    for index, candidate in enumerate(global_candidates):
        identity = (candidate.role, candidate.start, candidate.end, repr(candidate.hypothesis))
        if identity in finding_identities:
            continue
        finding_identities.add(identity)
        findings.append(_to_finding(candidate, tuple(range(len(messages))), len(messages)))
        evidence_references[_candidate_key(candidate)] = candidate.evidence[0]
        if index >= 255:
            break

    message_specs: list[MessageTypeSpec] = []
    checksum_definitions: list[ChecksumDefinition] = []
    for group_index, group in enumerate(groups):
        group_messages = tuple(messages[position] for position in group.sample_positions)
        group_candidates = _semantic_candidates(group_messages, settings)
        group_alignment: ProgressiveAlignmentResult | None = None
        alignment_reference: str | None = None
        alignment_remaining = settings.max_alignment_cells - alignment_cells_evaluated
        alignment_status = "completed"
        alignment_reason: str | None = None
        if alignment_remaining <= 0:
            alignment_status = "skipped"
            alignment_reason = (
                f"aggregate max_alignment_cells={settings.max_alignment_cells} exhausted"
            )
        else:
            try:
                group_alignment = progressive_align(
                    group_messages,
                    sample_size=min(64, len(group_messages)),
                    max_pair_cells=alignment_remaining,
                    max_total_cells=alignment_remaining,
                    max_sequence_length=settings.max_sample_size,
                    max_output_cells=alignment_remaining,
                )
            except AlignmentLimitError as exc:
                alignment_status = "skipped"
                alignment_reason = str(exc)
        if group_alignment is None:
            skipped_alignment_group_count += 1
            assert alignment_reason is not None
            warnings.append(
                f"{group.name}: progressive alignment skipped by configured limit: "
                f"{alignment_reason}"
            )
        else:
            aligned_group_count += 1
            alignment_cells_evaluated += group_alignment.cells_evaluated
            alignment_reference = f"alignment_{group_index + 1}"
            gap_fractions = group_alignment.gap_fractions
            gap_column_count = sum(value > 0.0 for value in gap_fractions)
            evidence_references[alignment_reference] = (
                f"Progressive byte alignment mapped {len(group_messages)} sample(s) into "
                f"{group_alignment.column_count} columns; {gap_column_count} column(s) "
                f"contain gaps ({group_alignment.cells_evaluated} dynamic-programming cells)."
            )
            warnings.extend(f"{group.name}: {warning}" for warning in group_alignment.warnings)

        boundaries = propose_boundaries(
            group_messages,
            group_candidates,
            alignment=group_alignment,
        )
        boundary_candidate_count += len(boundaries)
        ranked_boundaries = sorted(
            boundaries,
            key=lambda boundary: (-boundary.score, boundary.offset),
        )[:64]
        strong_boundaries = tuple(
            sorted(
                (boundary for boundary in ranked_boundaries if boundary.score >= 0.45),
                key=lambda boundary: boundary.offset,
            )
        )
        boundary_reference = f"boundaries_{group_index + 1}"
        strong_offsets = ", ".join(str(boundary.offset) for boundary in strong_boundaries)
        evidence_references[boundary_reference] = (
            "Combined entropy, coverage, covariance, semantic, and aligned-gap signals "
            f"proposed {len(boundaries)} boundary candidate(s); supported offsets: "
            f"{strong_offsets or 'none'}."
        )
        group_structure_refs = tuple(
            reference
            for reference in (alignment_reference, boundary_reference)
            if reference is not None
        )
        group_analysis.append(
            {
                "group": group.name,
                "sample_count": len(group_messages),
                "alignment": {
                    "status": alignment_status,
                    "reason": alignment_reason,
                    "column_count": (
                        group_alignment.column_count if group_alignment is not None else None
                    ),
                    "gap_column_count": (
                        sum(value > 0.0 for value in group_alignment.gap_fractions)
                        if group_alignment is not None
                        else None
                    ),
                    "maximum_gap_fraction": (
                        round(max(group_alignment.gap_fractions, default=0.0), 6)
                        if group_alignment is not None
                        else None
                    ),
                    "cells_evaluated": (
                        group_alignment.cells_evaluated if group_alignment is not None else 0
                    ),
                },
                "boundaries": [_boundary_to_dict(boundary) for boundary in strong_boundaries],
                "boundary_candidate_count": len(boundaries),
            }
        )
        explicit_type: SemanticCandidate | None
        if type_candidate is not None:
            type_values = [{"value": group.type_value, "sample_count": len(group.sample_positions)}]
            explicit_type = SemanticCandidate(
                role="message_type",
                start=type_candidate.start,
                end=type_candidate.end,
                confidence=type_candidate.confidence,
                score_components=dict(type_candidate.score_components),
                hypothesis={"values": type_values},
                evidence=type_candidate.evidence,
                coverage=1.0,
                alternatives=type_candidate.alternatives,
                warnings=type_candidate.warnings,
            )
        else:
            explicit_type = _single_type_candidate(group_messages, group_candidates)

        if explicit_type is not None:
            explicit_identity = (
                explicit_type.role,
                explicit_type.start,
                explicit_type.end,
                repr(explicit_type.hypothesis),
            )
            evidence_references[_candidate_key(explicit_type)] = explicit_type.evidence[0]
            if explicit_identity not in finding_identities:
                finding_identities.add(explicit_identity)
                findings.append(_to_finding(explicit_type, group.sample_positions, len(messages)))

        structural = _refined_structural_candidates(global_candidates)
        combined = tuple((*structural, *group_candidates))
        checksum = max(
            (item for item in group_candidates if item.role == "checksum"),
            key=lambda item: item.confidence,
            default=None,
        )
        checksum_ref: str | None = None
        if checksum is not None:
            checksum_ref = f"checksum_{group_index + 1}"
            checksum_definitions.append(
                _checksum_definition(
                    checksum,
                    name=checksum_ref,
                    field_name="checksum",
                )
            )
        fields = _fields_for_group(
            group_messages,
            combined,
            type_candidate=explicit_type,
            checksum_ref=checksum_ref,
            protocol_order=order,
        )
        field_candidate_by_reference = {
            _candidate_key(item): item for item in _refined_string_candidates(combined)
        }
        for reference in (reference for field in fields for reference in field.evidence_refs):
            field_candidate = field_candidate_by_reference.get(reference)
            if field_candidate is None:
                continue
            evidence_references.setdefault(reference, field_candidate.evidence[0])
            field_identity = (
                field_candidate.role,
                field_candidate.start,
                field_candidate.end,
                repr(field_candidate.hypothesis),
            )
            if field_identity not in finding_identities:
                finding_identities.add(field_identity)
                findings.append(_to_finding(field_candidate, group.sample_positions, len(messages)))
        fixed_size = (
            len(group_messages[0]) if len({len(item) for item in group_messages}) == 1 else None
        )
        match_rules: tuple[MatchRule, ...] = ()
        if group.type_value is not None and group.match_offset is not None:
            match_rules = (
                MatchRule(
                    offset=group.match_offset,
                    value=bytes((group.type_value,)),
                    description="inferred message-type byte",
                ),
            )
        elif explicit_type is not None:
            explicit_value = int(
                cast(list[dict[str, int]], explicit_type.hypothesis["values"])[0]["value"]
            )
            match_rules = (
                MatchRule(
                    offset=explicit_type.start,
                    value=bytes((explicit_value,)),
                    description="structurally inferred single observed message-type byte",
                ),
            )
        message_specs.append(
            MessageTypeSpec(
                name=group.name,
                match_rules=match_rules,
                fields=fields,
                fixed_size=fixed_size,
                size_expression=None if fixed_size is not None else "message_length",
                confidence=round(
                    sum(field.confidence for field in fields) / max(len(fields), 1), 6
                ),
                evidence_refs=tuple(
                    dict.fromkeys(
                        (
                            *group_structure_refs,
                            *(reference for field in fields for reference in field.evidence_refs),
                        )
                    )
                ),
                limitations=(
                    "Low-confidence fields remain editable hypotheses; "
                    "unknown bytes are preserved.",
                ),
            )
        )

        for candidate in group_candidates:
            identity = (candidate.role, candidate.start, candidate.end, repr(candidate.hypothesis))
            if identity in finding_identities:
                continue
            finding_identities.add(identity)
            findings.append(_to_finding(candidate, group.sample_positions, len(messages)))
            evidence_references[_candidate_key(candidate)] = candidate.evidence[0]

    framing = _framing_spec(messages, global_candidates, framing_candidates)
    transports = {
        str(sample.metadata["transport"]).lower()
        for sample in normalized
        if sample.metadata.get("transport") in {"tcp", "udp"}
    }
    if len(transports) == 1:
        framing = replace(framing, transport=next(iter(transports)))
    if framing_candidates:
        evidence_references["framing_0"] = (
            "Highest-ranked byte-stream framing candidate under the documented score."
        )
    protocol_confidence = round(
        sum(message.confidence for message in message_specs) / len(message_specs), 6
    )
    spec = ProtocolSpec(
        protocol_name="inferred_protocol",
        framing=framing,
        message_types=tuple(message_specs),
        byte_order=order,
        checksum_definitions=tuple(checksum_definitions),
        confidence=protocol_confidence,
        evidence_references=evidence_references,
        generator_compatibility={"python": True, "kaitai": True, "wireshark": True},
        limitations=(
            "Confidence values are explainable heuristic ranking scores, not probabilities.",
            "Physical units, domain names, and state-machine behavior require "
            "external confirmation.",
        ),
        metadata={
            "seed": settings.seed,
            "sample_count": len(messages),
            "pipeline": [
                "normalize",
                "frame",
                "cluster",
                "statistics",
                "semantic_candidates",
                "align",
                "boundaries",
                "field_selection",
                "spec",
            ],
            "group_analysis": group_analysis,
        },
    )
    if clustering.outliers:
        warnings.append(f"clustering reported {len(clustering.outliers)} outlier sample(s)")
    if type_candidate is None:
        warnings.append("no sufficiently supported message-type field was selected")

    field_count = sum(len(message.fields) for message in message_specs)
    unknown_fields = sum(
        field.role is FieldRole.UNKNOWN for message in message_specs for field in message.fields
    )
    return InferenceResult(
        samples=normalized,
        findings=tuple(findings),
        protocol_spec=spec,
        warnings=tuple(dict.fromkeys(warnings)),
        metrics={
            "sample_count": len(messages),
            "byte_count": sum(map(len, messages)),
            "cluster_count": clustering.cluster_count,
            "message_type_count": len(message_specs),
            "field_count": field_count,
            "unknown_field_count": unknown_fields,
            "outlier_count": len(clustering.outliers),
            "alignment_cells_evaluated": alignment_cells_evaluated,
            "aligned_group_count": aligned_group_count,
            "skipped_alignment_group_count": skipped_alignment_group_count,
            "boundary_candidate_count": boundary_candidate_count,
        },
        metadata={"config": settings.to_dict()},
        framing_candidates=tuple(_candidate_to_dict(item) for item in framing_candidates),
        clusters=tuple(cluster.to_dict() for cluster in clustering.clusters),
    )


infer = infer_messages
