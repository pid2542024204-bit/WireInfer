from __future__ import annotations

from collections import Counter
from collections.abc import Callable

import pytest

from wireinfer import InferenceConfig, infer
from wireinfer.clustering import ClusteringConfig, cluster_samples
from wireinfer.framing import infer_framing
from wireinfer.models import FieldRole, ProtocolSpec
from wireinfer.synthetic import (
    GeneratedDataset,
    GroundTruthField,
    generate_fixed_telemetry,
    generate_mixed_message_protocol,
    generate_variable_sensor_frame,
)
from wireinfer.synthetic.corruption import insert_stream_noise
from wireinfer.validation import validate_samples

DatasetFactory = Callable[..., GeneratedDataset]

_SEEDS = (0, 3, 5, 10)
_SAMPLE_COUNT = 36
_OPAQUE_ROLES = frozenset({FieldRole.PAYLOAD, FieldRole.UNKNOWN})
_FAMILIES: tuple[tuple[str, DatasetFactory, frozenset[FieldRole]], ...] = (
    (
        "fixed",
        generate_fixed_telemetry,
        frozenset(
            {
                FieldRole.MAGIC,
                FieldRole.MESSAGE_TYPE,
                FieldRole.COUNTER,
                FieldRole.INTEGER,
                FieldRole.PAYLOAD,
                FieldRole.CHECKSUM,
            }
        ),
    ),
    (
        "variable",
        generate_variable_sensor_frame,
        frozenset(
            {
                FieldRole.MAGIC,
                FieldRole.LENGTH,
                FieldRole.MESSAGE_TYPE,
                FieldRole.COUNTER,
                FieldRole.STRING,
                FieldRole.PAYLOAD,
                FieldRole.CHECKSUM,
            }
        ),
    ),
    (
        "mixed",
        generate_mixed_message_protocol,
        frozenset(
            {
                FieldRole.MAGIC,
                FieldRole.LENGTH,
                FieldRole.MESSAGE_TYPE,
                FieldRole.COUNTER,
                FieldRole.INTEGER,
                FieldRole.ENUM,
                FieldRole.STRING,
                FieldRole.PADDING,
                FieldRole.PAYLOAD,
                FieldRole.CHECKSUM,
            }
        ),
    ),
)


def _truth_range(field: GroundTruthField, message_length: int) -> tuple[int, int]:
    def boundary(value: int | str) -> int:
        if isinstance(value, int):
            return value
        terms = value.split()
        assert terms and terms[0] == "message_length"
        if len(terms) == 1:
            return message_length
        assert len(terms) == 3 and terms[1] in {"+", "-"}
        adjustment = int(terms[2])
        return message_length + adjustment if terms[1] == "+" else message_length - adjustment

    start = boundary(field.offset)
    end = start + field.size if isinstance(field.size, int) else boundary(field.size)
    return start, end


def _assert_lossless_field_coverage(spec: ProtocolSpec, dataset: GeneratedDataset) -> None:
    report = validate_samples(spec, dataset.valid_messages)

    assert report.parse_success_rate == 1.0
    assert report.unconsumed_bytes == 0
    assert set(report.field_coverage.values()) == {1.0}
    valid_types = tuple(
        message_type
        for message_type, valid in zip(dataset.message_types, dataset.valid, strict=True)
        if valid
    )
    for raw, message_type, sample_result in zip(
        dataset.valid_messages, valid_types, report.sample_results, strict=True
    ):
        ordered = sorted(sample_result.parsed_fields, key=lambda field: field.offset)
        assert sample_result.success
        assert sample_result.consumed_bytes == len(raw)
        assert ordered and ordered[0].offset == 0
        assert b"".join(field.raw for field in ordered) == raw
        inferred_roles = {
            (field.offset, field.offset + field.size): field.role.value for field in ordered
        }
        for truth_field in dataset.protocol.message_fields[message_type]:
            expected_range = _truth_range(truth_field, len(raw))
            assert inferred_roles.get(expected_range) == truth_field.role, (
                dataset.protocol.family,
                dataset.protocol.seed,
                truth_field.role,
                expected_range,
                inferred_roles.get(expected_range),
            )


def _framing_metrics(dataset: GeneratedDataset) -> tuple[float, float]:
    candidates = infer_framing(dataset.stream)
    predicted = (
        {(frame.start, frame.end) for frame in candidates[0].frames} if candidates else set()
    )
    expected = set(dataset.stream_ranges)
    matched = len(predicted & expected)
    precision = matched / len(predicted) if predicted else 0.0
    recall = matched / len(expected) if expected else 0.0
    return precision, recall


def _truth_widths(datasets: tuple[GeneratedDataset, ...], role: str) -> set[int]:
    return {
        field.size
        for dataset in datasets
        for fields in dataset.protocol.message_fields.values()
        for field in fields
        if field.role == role and isinstance(field.size, int)
    }


@pytest.mark.parametrize("seed", _SEEDS)
@pytest.mark.parametrize(
    ("family", "factory", "required_roles"),
    _FAMILIES,
    ids=[family for family, _, _ in _FAMILIES],
)
def test_inference_is_deterministic_role_complete_and_lossless(
    family: str,
    factory: DatasetFactory,
    required_roles: frozenset[FieldRole],
    seed: int,
) -> None:
    dataset = factory(seed=seed, count=_SAMPLE_COUNT)
    config = InferenceConfig(seed=50_000 + seed)

    first = infer(dataset.messages, config)
    second = infer(dataset.messages, config)

    assert first.to_dict() == second.to_dict()
    assert first.protocol_spec is not None
    observed_roles = {
        field.role for message in first.protocol_spec.message_types for field in message.fields
    }
    assert required_roles <= observed_roles, (
        family,
        seed,
        sorted(role.value for role in required_roles - observed_roles),
    )
    opaque_fields = [
        field
        for message in first.protocol_spec.message_types
        for field in message.fields
        if field.role in _OPAQUE_ROLES
    ]
    assert opaque_fields
    assert all(field.data_type in {"bytes", "raw", "bytearray"} for field in opaque_fields)
    _assert_lossless_field_coverage(first.protocol_spec, dataset)


@pytest.mark.parametrize(
    ("family", "factory", "algorithm_count"),
    [
        ("fixed", generate_fixed_telemetry, 3),
        ("variable", generate_variable_sensor_frame, 2),
        ("mixed", generate_mixed_message_protocol, 2),
    ],
)
def test_fixed_seeds_span_randomized_protocol_dimensions(
    family: str,
    factory: DatasetFactory,
    algorithm_count: int,
) -> None:
    datasets = tuple(factory(seed=seed, count=12) for seed in _SEEDS)

    assert {len(dataset.protocol.magic) for dataset in datasets} == {1, 2, 3}, family
    assert {dataset.protocol.byte_order for dataset in datasets} == {"big", "little"}, family
    assert len({dataset.protocol.checksum_algorithm for dataset in datasets}) == algorithm_count
    assert len({len(message) for dataset in datasets for message in dataset.messages}) >= 3


def test_fixed_seeds_span_field_widths_and_checksum_storage_endian() -> None:
    fixed = tuple(generate_fixed_telemetry(seed=seed, count=12) for seed in _SEEDS)
    variable = tuple(generate_variable_sensor_frame(seed=seed, count=12) for seed in _SEEDS)

    assert _truth_widths(fixed, "counter") == {1, 2}
    assert _truth_widths(variable, "counter") == {1, 2}
    assert _truth_widths(variable, "length") == {1, 2}
    checksum_orders = {
        field.byte_order
        for dataset in variable
        for fields in dataset.protocol.message_fields.values()
        for field in fields
        if field.role == "checksum"
    }
    assert checksum_orders == {"big", "little"}
    assert any(
        field.byte_order != dataset.protocol.byte_order
        for dataset in variable
        for fields in dataset.protocol.message_fields.values()
        for field in fields
        if field.role == "checksum"
    )


@pytest.mark.parametrize("seed", _SEEDS)
def test_mixed_clustering_is_not_single_cluster_and_meets_purity(seed: int) -> None:
    dataset = generate_mixed_message_protocol(seed=seed, count=_SAMPLE_COUNT)
    config = ClusteringConfig(distance_threshold=InferenceConfig().clustering_distance_threshold)

    result = cluster_samples(dataset.messages, config=config)
    repeated = cluster_samples(dataset.messages, config=config)

    assert result.to_dict() == repeated.to_dict()
    assert result.cluster_count > 1
    correctly_clustered = 0
    for cluster_id in set(result.assignments):
        labels = Counter(
            message_type
            for message_type, assignment in zip(
                dataset.message_types, result.assignments, strict=True
            )
            if assignment == cluster_id
        )
        correctly_clustered += max(labels.values(), default=0)
    purity = correctly_clustered / len(dataset.messages)
    assert purity >= 0.90, (seed, result.cluster_count, purity)


def test_raw_framing_meets_clean_and_one_percent_noise_thresholds() -> None:
    clean_bytes = 0
    noise_bytes = 0
    for family_index, (family, factory, _) in enumerate(_FAMILIES):
        for seed in _SEEDS:
            clean = factory(seed=seed, count=_SAMPLE_COUNT)
            precision, recall = _framing_metrics(clean)
            assert precision >= 0.98, (family, seed, precision, recall)
            assert recall >= 0.98, (family, seed, precision, recall)

            # A 16% chance at each frame boundary is about 1% of stream bytes for
            # these bounded frames; the exact byte-level ratio is checked below.
            noisy = insert_stream_noise(
                clean,
                seed=10_000 + (family_index * 1_000) + seed,
                probability=0.16,
                max_run=1,
            )
            _, noisy_recall = _framing_metrics(noisy)
            assert noisy_recall >= 0.90, (family, seed, noisy_recall)
            clean_bytes += len(clean.stream)
            noise_bytes += len(noisy.stream) - len(clean.stream)

    noise_ratio = noise_bytes / clean_bytes
    assert 0.008 <= noise_ratio <= 0.012, noise_ratio
