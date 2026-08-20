"""Reproducible, truth-derived acceptance benchmark for WireInfer."""

from __future__ import annotations

import importlib.util
import re
import sys
import tempfile
import time
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from types import ModuleType
from typing import Final

from wireinfer.api import infer
from wireinfer.clustering import ClusteringConfig, cluster_samples
from wireinfer.codegen import generate_python
from wireinfer.config import InferenceConfig
from wireinfer.framing import infer_framing
from wireinfer.models import FieldSpec, MessageTypeSpec, ProtocolSpec
from wireinfer.synthetic import (
    GeneratedDataset,
    GroundTruthField,
    generate_fixed_telemetry,
    generate_mixed_message_protocol,
    generate_variable_sensor_frame,
)
from wireinfer.synthetic.corruption import insert_stream_noise_ratio


@dataclass(frozen=True, slots=True)
class BenchmarkResult:
    """Measured benchmark values; no acceptance number is precomputed or substituted."""

    seed: int
    sample_count: int
    framing_precision: float
    framing_recall: float
    noisy_frame_recall: float
    noise_byte_ratio: float
    cluster_purity: float
    field_boundary_precision: float
    field_boundary_recall: float
    field_boundary_f1: float
    semantic_role_accuracy: float
    checksum_detection_rate: float
    generated_parser_success_rate: float
    runtime_seconds: float
    peak_sample_count: int
    warnings: tuple[str, ...] = ()

    @property
    def acceptance_passed(self) -> bool:
        """Apply only thresholds explicitly required by the product objective."""

        return (
            self.framing_precision >= 0.98
            and self.framing_recall >= 0.98
            and self.noisy_frame_recall >= 0.90
            and 0.0 < self.noise_byte_ratio <= 0.011
            and self.cluster_purity >= 0.90
            and self.checksum_detection_rate == 1.0
            and self.generated_parser_success_rate == 1.0
        )

    def to_dict(self) -> dict[str, object]:
        value = asdict(self)
        value["warnings"] = list(self.warnings)
        value["acceptance_passed"] = self.acceptance_passed
        return value

    def to_text(self) -> str:
        metrics = (
            ("framing precision", self.framing_precision),
            ("framing recall", self.framing_recall),
            ("noisy valid-frame recall", self.noisy_frame_recall),
            ("noise byte ratio", self.noise_byte_ratio),
            ("cluster purity", self.cluster_purity),
            ("field boundary precision", self.field_boundary_precision),
            ("field boundary recall", self.field_boundary_recall),
            ("field boundary F1", self.field_boundary_f1),
            ("semantic role accuracy", self.semantic_role_accuracy),
            ("checksum detection rate", self.checksum_detection_rate),
            ("generated parser success rate", self.generated_parser_success_rate),
        )
        lines = ["WireInfer truth-derived benchmark"]
        lines.extend(f"{name}: {value:.4f}" for name, value in metrics)
        lines.extend(
            (
                f"runtime: {self.runtime_seconds:.4f} s",
                f"peak sample count: {self.peak_sample_count}",
                f"acceptance: {'PASS' if self.acceptance_passed else 'FAIL'}",
            )
        )
        lines.extend(f"warning: {warning}" for warning in self.warnings)
        return "\n".join(lines) + "\n"


_MESSAGE_LENGTH: Final = re.compile(r"message_length(?:\s*([+-])\s*(\d+))?\Z")


def _expression(value: int | str, message_length: int) -> int:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if not isinstance(value, str):
        raise ValueError(f"unsupported boundary value {value!r}")
    match = _MESSAGE_LENGTH.fullmatch(value.strip())
    if match is None:
        raise ValueError(f"unsupported synthetic benchmark expression {value!r}")
    sign, amount_text = match.groups()
    amount = int(amount_text or "0")
    return message_length - amount if sign == "-" else message_length + amount


def _truth_range(field: GroundTruthField, message_length: int) -> tuple[int, int]:
    start = _expression(field.offset, message_length)
    # The synthetic truth model uses a dynamic size expression as the exclusive
    # end boundary (for example ``message_length - 2`` for a payload).
    end = (
        start + field.size
        if isinstance(field.size, int) and not isinstance(field.size, bool)
        else _expression(field.size, message_length)
    )
    return start, end


def _inferred_range(field: FieldSpec, message_length: int) -> tuple[int, int]:
    start = _expression(field.offset, message_length)
    size = _expression(field.size, message_length)
    return start, start + size


def _message_for_type(spec: ProtocolSpec, type_value: int) -> MessageTypeSpec | None:
    for message in spec.message_types:
        if any(
            rule.mask is None and rule.value == bytes((type_value,)) for rule in message.match_rules
        ):
            return message
    return spec.message_types[0] if len(spec.message_types) == 1 else None


def _safe_ratio(numerator: int, denominator: int) -> float:
    return numerator / denominator if denominator else 0.0


def _framing_counts(dataset: GeneratedDataset) -> tuple[int, int, int]:
    candidates = infer_framing(dataset.stream)
    predicted = {(item.start, item.end) for item in candidates[0].frames} if candidates else set()
    expected = set(dataset.stream_ranges)
    return len(predicted & expected), len(predicted), len(expected)


def _cluster_purity(dataset: GeneratedDataset) -> float:
    result = cluster_samples(
        dataset.messages,
        config=ClusteringConfig(distance_threshold=InferenceConfig().clustering_distance_threshold),
    )
    correct = 0
    for cluster_id in set(result.assignments):
        labels = Counter(
            dataset.message_types[index]
            for index, assignment in enumerate(result.assignments)
            if assignment == cluster_id
        )
        correct += max(labels.values(), default=0)
    return _safe_ratio(correct, len(dataset.messages))


def _field_counts(dataset: GeneratedDataset, spec: ProtocolSpec) -> tuple[int, int, int, int, int]:
    predicted: set[tuple[int, int, int, int]] = set()
    expected: set[tuple[int, int, int, int]] = set()
    predicted_roles: dict[tuple[int, int, int, int], str] = {}
    expected_roles: dict[tuple[int, int, int, int], str] = {}
    for message, type_value in zip(dataset.messages, dataset.message_types, strict=True):
        length = len(message)
        inferred = _message_for_type(spec, type_value)
        if inferred is not None:
            for inferred_field in inferred.fields:
                start, end = _inferred_range(inferred_field, length)
                if 0 <= start < end <= length:
                    key = (type_value, length, start, end)
                    predicted.add(key)
                    predicted_roles[key] = inferred_field.role.value
        for truth_field in dataset.protocol.message_fields[type_value]:
            start, end = _truth_range(truth_field, length)
            if 0 <= start < end <= length:
                key = (type_value, length, start, end)
                expected.add(key)
                expected_roles[key] = truth_field.role
    matched = predicted & expected
    role_matches = sum(predicted_roles[key] == expected_roles[key] for key in matched)
    return len(matched), len(predicted), len(expected), role_matches, len(expected_roles)


def _load_generated_parser(path: Path, identity: int) -> ModuleType:
    module_name = f"_wireinfer_benchmark_parser_{identity}"
    module_spec = importlib.util.spec_from_file_location(module_name, path)
    if module_spec is None or module_spec.loader is None:
        raise RuntimeError(f"cannot import generated parser {path}")
    module = importlib.util.module_from_spec(module_spec)
    sys.modules[module_name] = module
    try:
        module_spec.loader.exec_module(module)
    finally:
        sys.modules.pop(module_name, None)
    return module


def _parser_counts(
    datasets: tuple[GeneratedDataset, ...], specs: tuple[ProtocolSpec, ...]
) -> tuple[int, int]:
    succeeded = 0
    attempted = 0
    with tempfile.TemporaryDirectory(prefix="wireinfer-benchmark-") as temporary:
        root = Path(temporary)
        for index, (dataset, spec) in enumerate(zip(datasets, specs, strict=True)):
            artifact = generate_python(spec, root / str(index))
            module = _load_generated_parser(artifact.path, index)
            parse_message = module.parse_message
            for message, valid in zip(dataset.messages, dataset.valid, strict=True):
                if not valid:
                    continue
                attempted += 1
                try:
                    parsed = parse_message(message)
                except (TypeError, ValueError):
                    continue
                if getattr(parsed, "raw", None) == message:
                    succeeded += 1
    return succeeded, attempted


def run_benchmark(*, seed: int = 20_260_820, sample_count: int = 48) -> BenchmarkResult:
    """Run the fixed-seed benchmark and calculate every metric from results and truth."""

    if isinstance(seed, bool) or not isinstance(seed, int) or seed < 0:
        raise ValueError("seed must be a non-negative integer")
    if isinstance(sample_count, bool) or not 12 <= sample_count <= 512:
        raise ValueError("sample_count must be an integer between 12 and 512")
    started = time.perf_counter()
    datasets = (
        generate_fixed_telemetry(seed, sample_count),
        generate_variable_sensor_frame(seed + 1, sample_count),
        generate_mixed_message_protocol(seed + 2, sample_count),
    )
    specs: list[ProtocolSpec] = []
    framing_matched = framing_predicted = framing_expected = 0
    noisy_matched = noisy_expected = 0
    clean_stream_bytes = noise_bytes = 0
    field_matched = field_predicted = field_expected = 0
    role_matched = role_expected = 0
    checksum_detected = 0
    warnings: list[str] = []

    for index, dataset in enumerate(datasets):
        matched, predicted, expected = _framing_counts(dataset)
        framing_matched += matched
        framing_predicted += predicted
        framing_expected += expected
        noisy = insert_stream_noise_ratio(
            dataset,
            seed=seed + 100 + index,
            byte_ratio=0.01,
            max_run=1,
        )
        noisy_match, _, noisy_truth = _framing_counts(noisy)
        noisy_matched += noisy_match
        noisy_expected += noisy_truth
        clean_stream_bytes += len(dataset.stream)
        noise_bytes += len(noisy.stream) - len(dataset.stream)

        inferred = infer(dataset.messages, InferenceConfig(seed=seed + index))
        if inferred.protocol_spec is None:  # pragma: no cover - API invariant
            raise RuntimeError("inference completed without a ProtocolSpec")
        specs.append(inferred.protocol_spec)
        warnings.extend(inferred.warnings)
        counts = _field_counts(dataset, inferred.protocol_spec)
        field_matched += counts[0]
        field_predicted += counts[1]
        field_expected += counts[2]
        role_matched += counts[3]
        role_expected += counts[4]
        checksum_detected += any(
            definition.algorithm == dataset.protocol.checksum_algorithm
            for definition in inferred.protocol_spec.checksum_definitions
        )

    parser_success, parser_attempted = _parser_counts(datasets, tuple(specs))
    purity = _cluster_purity(datasets[2])
    precision = _safe_ratio(field_matched, field_predicted)
    recall = _safe_ratio(field_matched, field_expected)
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    runtime = time.perf_counter() - started
    return BenchmarkResult(
        seed=seed,
        sample_count=sample_count,
        framing_precision=_safe_ratio(framing_matched, framing_predicted),
        framing_recall=_safe_ratio(framing_matched, framing_expected),
        noisy_frame_recall=_safe_ratio(noisy_matched, noisy_expected),
        noise_byte_ratio=_safe_ratio(noise_bytes, clean_stream_bytes),
        cluster_purity=purity,
        field_boundary_precision=precision,
        field_boundary_recall=recall,
        field_boundary_f1=f1,
        semantic_role_accuracy=_safe_ratio(role_matched, role_expected),
        checksum_detection_rate=_safe_ratio(checksum_detected, len(datasets)),
        generated_parser_success_rate=_safe_ratio(parser_success, parser_attempted),
        runtime_seconds=runtime,
        peak_sample_count=max(len(dataset.messages) for dataset in datasets),
        warnings=tuple(dict.fromkeys(warnings)),
    )


__all__ = ["BenchmarkResult", "run_benchmark"]
