from __future__ import annotations

import json
import math

import pytest

from wireinfer.models import (
    CURRENT_SCHEMA_VERSION,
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
    ValidationRule,
    confidence_from_scores,
)


def test_sample_validates_copies_metadata_and_round_trips() -> None:
    metadata = {"line": 3, "marker": b"\x01"}
    sample = Sample(
        raw=b"\xaa\x55",
        source="messages.hex",
        index=2,
        timestamp=10,
        direction="tx",
        flow="device",
        stream_offset=7,
        metadata=metadata,
    )
    metadata["line"] = 99
    assert sample.metadata["line"] == 3
    assert sample.to_dict()["metadata"]["marker"] == {"$bytes": "01"}
    assert len(sample) == 2
    assert sample.end_offset == 9
    assert Sample.from_dict(sample.to_dict()) == sample


@pytest.mark.parametrize(
    "kwargs",
    [
        {"raw": b""},
        {"raw": bytearray(b"x")},
        {"index": -1},
        {"timestamp": math.nan},
        {"direction": ""},
        {"stream_offset": -1},
        {"metadata": {1: "bad"}},
    ],
)
def test_sample_rejects_invalid_state(kwargs: dict[str, object]) -> None:
    values: dict[str, object] = {"raw": b"x", "source": "source", "index": 0}
    values.update(kwargs)
    with pytest.raises((TypeError, ValueError)):
        Sample(**values)  # type: ignore[arg-type]


def test_byte_range_is_half_open_and_validated() -> None:
    span = ByteRange(2, 5)
    assert len(span) == 3
    assert span.to_dict() == {"start": 2, "end": 5}
    with pytest.raises(ValueError, match="greater than start"):
        ByteRange(2, 2)


def test_finding_computes_explainable_confidence_and_serializes_evidence() -> None:
    evidence = Evidence(
        "byte is constant in all samples",
        EvidenceLevel.DERIVED_MEASUREMENT,
        sample_indices=(0, 1),
        details={"value": "aa"},
    )
    finding = Finding.from_scores(
        kind="magic",
        value_hypothesis=b"\xaa",
        score_components={"stability": 1.0, "prefix": 0.8},
        supporting_evidence=[evidence],
        contradicting_evidence=[Evidence("one short sample omitted", sample_indices=(2,))],
        alternative_hypotheses=[
            AlternativeHypothesis("constant", 0.4, "position alone is ambiguous")
        ],
        sample_coverage=2 / 3,
        byte_range=ByteRange(0, 1),
        warnings=["confidence is a ranking score"],
    )
    assert finding.confidence == pytest.approx(0.9)
    assert finding.hypothesis == b"\xaa"
    document = finding.to_dict()
    assert document["range"] == {"start": 0, "end": 1}
    assert document["confidence_semantics"].startswith("explainable_ranking")
    assert document["supporting_evidence"][0]["sample_indices"] == [0, 1]
    assert document["value_hypothesis"] == {"$bytes": "aa"}
    assert Finding.from_dict(document) == finding


def test_finding_rejects_untraceable_or_out_of_range_scores() -> None:
    evidence = (Evidence("observed"),)
    with pytest.raises(ValueError, match="byte_range or expression"):
        Finding("kind", "value", 0.5, {"score": 0.5}, evidence, 1.0)
    with pytest.raises(ValueError, match="supporting evidence"):
        Finding("kind", "value", 0.5, {"score": 0.5}, (), 1.0, expression="global")
    with pytest.raises(ValueError, match="score component"):
        confidence_from_scores({"bad": 1.1})
    with pytest.raises(ValueError, match="at least one"):
        confidence_from_scores({})


def _complete_protocol() -> ProtocolSpec:
    fields = (
        FieldSpec(
            name="magic",
            role=FieldRole.MAGIC,
            offset=0,
            size=1,
            constant=b"\xaa",
            confidence=1.0,
            evidence_refs=("ev-magic",),
        ),
        FieldSpec(
            name="message_type",
            role=FieldRole.MESSAGE_TYPE,
            offset=1,
            size=1,
            data_type="uint8",
            enum_values={"1": "status"},
            confidence=0.9,
            evidence_refs=("ev-type",),
        ),
        FieldSpec(
            name="unknown_0",
            role=FieldRole.UNKNOWN,
            offset=2,
            size=1,
            confidence=0.1,
            alternatives=("payload",),
        ),
        FieldSpec(
            name="checksum",
            role=FieldRole.CHECKSUM,
            offset=3,
            size=1,
            data_type="uint8",
            checksum_ref="frame_sum",
            confidence=0.95,
        ),
    )
    return ProtocolSpec(
        protocol_name="Example",
        schema_version=CURRENT_SCHEMA_VERSION,
        byte_order=ByteOrder.BIG,
        framing=FramingSpec(
            kind=FramingKind.FIXED_LENGTH,
            fixed_size=4,
            sync_word=b"\xaa",
            minimum_size=4,
            maximum_size=4,
            confidence=0.95,
            evidence_refs=("ev-framing",),
        ),
        message_types=(
            MessageTypeSpec(
                name="status",
                match_rules=(MatchRule(0, b"\xaa"), MatchRule(1, b"\x01")),
                fields=fields,
                fixed_size=4,
                confidence=0.9,
                evidence_refs=("ev-type",),
            ),
        ),
        validation_rules=(
            ValidationRule("minimum_length", "len(message) >= 4", "Reject truncated frames"),
        ),
        checksum_definitions=(
            ChecksumDefinition(
                name="frame_sum",
                algorithm="sum8",
                field_name="checksum",
                covered_range="[0:3]",
                parameters={"initial": 0},
                matched_samples=9,
                failed_samples=1,
                confidence=0.9,
            ),
        ),
        confidence=0.88,
        evidence_references={
            "ev-magic": "constant aa at byte zero",
            "ev-type": "low-cardinality byte one",
            "ev-framing": "all samples are four bytes",
        },
        generator_compatibility={"python": True, "kaitai": True, "wireshark": True},
        limitations=("unknown_0 semantics unresolved",),
        metadata={"seed": 7, "binary_note": b"\x01"},
    )


def test_protocol_spec_has_stable_json_round_trip_and_byte_markers() -> None:
    original = _complete_protocol()
    encoded = original.to_json()
    restored = ProtocolSpec.from_json(encoded)
    assert restored == original
    document = restored.to_dict()
    assert document["schema_version"] == CURRENT_SCHEMA_VERSION
    assert document["message_types"][0]["fields"][0]["constant"] == {"$bytes": "aa"}
    assert document["metadata"]["binary_note"] == {"$bytes": "01"}
    assert set(document["generator_compatibility"]) == {"python", "kaitai", "wireshark"}


def test_inference_result_is_json_friendly_and_round_trips() -> None:
    sample = Sample(b"\xaa\x01\x02\x03", "samples.hex", 0)
    finding = Finding.from_scores(
        kind="framing",
        value_hypothesis={"size": 4},
        score_components={"coverage": 1.0},
        supporting_evidence=[Evidence("all samples have four bytes", sample_indices=(0,))],
        sample_coverage=1.0,
        expression="fixed_size == 4",
    )
    result = InferenceResult(
        samples=(sample,),
        findings=(finding,),
        protocol_spec=_complete_protocol(),
        warnings=("one corrupted sample excluded",),
        metrics={"coverage": 1.0},
        metadata={"run_id": "test", "marker": b"\x01"},
        framing_candidates=({"kind": "fixed", "score": 1.0},),
        clusters=({"id": 0, "sample_indices": [0]},),
    )
    document = result.to_dict()
    json.dumps(document)
    assert result.spec is result.protocol_spec
    assert InferenceResult.from_dict(document) == result
    assert result.to_dict(include_samples=False)["samples"] is None
    with pytest.raises(ValueError, match="omits samples"):
        InferenceResult.from_dict(result.to_dict(include_samples=False))


def test_fixed_message_layout_rejects_gap_overlap_and_uncovered_tail() -> None:
    first = FieldSpec("a", FieldRole.UNKNOWN, 0, 1)
    with pytest.raises(ValueError, match="gap before field 'b'"):
        MessageTypeSpec(
            "bad",
            (),
            (first, FieldSpec("b", FieldRole.UNKNOWN, 2, 1)),
            fixed_size=3,
        )
    with pytest.raises(ValueError, match="overlap before field 'b'"):
        MessageTypeSpec(
            "bad",
            (),
            (FieldSpec("a", FieldRole.UNKNOWN, 0, 2), FieldSpec("b", FieldRole.UNKNOWN, 1, 1)),
            fixed_size=2,
        )
    with pytest.raises(ValueError, match="covers 1 bytes"):
        MessageTypeSpec("bad", (), (first,), fixed_size=2)


def test_dynamic_message_layout_remains_expressible() -> None:
    message = MessageTypeSpec(
        "dynamic",
        (),
        (
            FieldSpec("length", FieldRole.LENGTH, 0, 1, data_type="uint8"),
            FieldSpec("payload", FieldRole.PAYLOAD, 1, "length"),
        ),
        size_expression="1 + length",
    )
    assert message.fields[1].size == "length"
    assert message.size_expression == "1 + length"


def test_protocol_models_reject_invalid_structural_claims() -> None:
    with pytest.raises(ValueError, match="requires fixed_size"):
        FramingSpec(kind=FramingKind.FIXED_LENGTH)
    with pytest.raises(ValueError, match="requires a length field"):
        FramingSpec(kind=FramingKind.LENGTH_PREFIXED)
    with pytest.raises(ValueError, match="known byte order"):
        FramingSpec(
            kind=FramingKind.LENGTH_PREFIXED,
            length_field_offset=1,
            length_field_size=2,
        )
    with pytest.raises(ValueError, match="requires fields"):
        MessageTypeSpec("empty", (), ())
    valid_message = _complete_protocol().message_types[0]
    with pytest.raises(ValueError, match="names must be unique"):
        ProtocolSpec(
            "duplicate",
            FramingSpec(FramingKind.FIXED_LENGTH, fixed_size=4),
            (valid_message, valid_message),
        )


def test_protocol_from_json_exposes_context_for_bad_documents() -> None:
    with pytest.raises(ValueError, match="top-level value must be an object"):
        ProtocolSpec.from_json("[]")
    with pytest.raises(ValueError, match="invalid ProtocolSpec"):
        ProtocolSpec.from_dict({"schema_version": "1.0"})
    document = _complete_protocol().to_dict()
    document["schema_version"] = "999.0"
    with pytest.raises(ValueError, match="unsupported schema_version"):
        ProtocolSpec.from_dict(document)
