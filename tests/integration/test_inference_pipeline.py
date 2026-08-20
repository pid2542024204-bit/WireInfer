from __future__ import annotations

from wireinfer import InferenceConfig, infer
from wireinfer.models import FieldRole, Sample
from wireinfer.synthetic.generator import (
    generate_fixed_telemetry,
    generate_mixed_message_protocol,
    generate_variable_sensor_frame,
)


def _assert_static_coverage(result) -> None:
    assert result.protocol_spec is not None
    for message in result.protocol_spec.message_types:
        if message.fixed_size is None:
            continue
        ordered = sorted(message.fields, key=lambda field: int(field.offset))
        cursor = 0
        for field in ordered:
            assert field.offset == cursor
            assert isinstance(field.size, int)
            cursor += field.size
        assert cursor == message.fixed_size


def test_fixed_telemetry_pipeline_is_deterministic_and_evidence_backed() -> None:
    dataset = generate_fixed_telemetry(seed=404, count=48)

    first = infer(dataset.messages, InferenceConfig(seed=9))
    second = infer(dataset.messages, InferenceConfig(seed=9))

    assert first.to_dict() == second.to_dict()
    assert first.protocol_spec is not None
    assert len(first.protocol_spec.message_types) == 2
    assert all(finding.supporting_evidence for finding in first.findings)
    assert all(finding.score_components for finding in first.findings)
    assert any(finding.kind == "checksum" for finding in first.findings)
    assert any(finding.kind == "counter" for finding in first.findings)
    assert first.metrics["alignment_cells_evaluated"] > 0
    assert first.metrics["aligned_group_count"] == 2
    assert first.protocol_spec.metadata["group_analysis"]
    assert all(
        any(reference.startswith("alignment_") for reference in message.evidence_refs)
        and any(reference.startswith("boundaries_") for reference in message.evidence_refs)
        for message in first.protocol_spec.message_types
    )
    _assert_static_coverage(first)


def test_mixed_pipeline_separates_types_and_preserves_every_byte() -> None:
    dataset = generate_mixed_message_protocol(seed=817, count=60)

    result = infer(dataset.messages)

    assert result.protocol_spec is not None
    assert len(result.protocol_spec.message_types) == 3
    assert all(message.match_rules for message in result.protocol_spec.message_types)
    assert any(
        field.role is FieldRole.STRING
        for message in result.protocol_spec.message_types
        for field in message.fields
    )
    assert any(
        field.role in {FieldRole.PAYLOAD, FieldRole.UNKNOWN}
        for message in result.protocol_spec.message_types
        for field in message.fields
    )
    _assert_static_coverage(result)


def test_variable_pipeline_emits_dynamic_payload_and_checksum() -> None:
    dataset = generate_variable_sensor_frame(seed=191, count=48)

    result = infer(dataset.messages)

    assert result.protocol_spec is not None
    message = result.protocol_spec.message_types[0]
    assert message.fixed_size is None
    payload = next(field for field in message.fields if field.role is FieldRole.PAYLOAD)
    checksum = next(field for field in message.fields if field.role is FieldRole.CHECKSUM)
    assert isinstance(payload.size, str) and "message_length" in payload.size
    assert isinstance(checksum.offset, str) and "message_length" in checksum.offset
    assert result.protocol_spec.checksum_definitions


def test_unresolved_raw_sample_is_framed_before_field_inference() -> None:
    dataset = generate_variable_sensor_frame(seed=92, count=36)
    raw = Sample(
        raw=dataset.stream,
        source="stream.bin",
        index=0,
        stream_offset=0,
        metadata={"input_format": "raw-binary", "framing": "unresolved"},
    )

    result = infer([raw])

    assert tuple(sample.raw for sample in result.samples) == dataset.messages
    assert result.framing_candidates
    assert result.protocol_spec is not None
    assert result.protocol_spec.framing.kind.value == "length_prefixed"


def test_reassembled_pcap_tcp_streams_are_independently_framed() -> None:
    dataset = generate_variable_sensor_frame(seed=93, count=36)
    streams = tuple(
        Sample(
            raw=b"".join(dataset.messages[start:end]),
            source="capture.pcap",
            index=index,
            direction="client->server",
            flow="tcp:example",
            stream_offset=10_000 + start,
            metadata={
                "input_format": "pcap",
                "transport": "tcp",
                "framing": "unresolved",
            },
        )
        for index, (start, end) in enumerate(((0, 18), (18, 36)))
    )

    result = infer(streams)

    assert tuple(sample.raw for sample in result.samples) == dataset.messages
    assert all(sample.metadata["framing"] == "inferred" for sample in result.samples)
    assert result.protocol_spec is not None
    assert result.protocol_spec.framing.kind.value == "length_prefixed"
    assert result.protocol_spec.framing.transport == "tcp"
    assert result.framing_candidates
