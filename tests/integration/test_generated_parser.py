from __future__ import annotations

import importlib.util
import sys
from collections.abc import Callable
from pathlib import Path
from types import ModuleType

import pytest

from wireinfer import infer
from wireinfer.codegen import generate_python
from wireinfer.synthetic import (
    GeneratedDataset,
    generate_fixed_telemetry,
    generate_mixed_message_protocol,
    generate_variable_sensor_frame,
)


def _import_generated_parser(path: Path, module_name: str) -> ModuleType:
    module_spec = importlib.util.spec_from_file_location(module_name, path)
    assert module_spec is not None and module_spec.loader is not None
    module = importlib.util.module_from_spec(module_spec)
    sys.modules[module_name] = module
    module_spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(
    ("family", "factory", "count"),
    [
        ("fixed", generate_fixed_telemetry, 48),
        ("variable", generate_variable_sensor_frame, 48),
        ("mixed", generate_mixed_message_protocol, 60),
    ],
)
def test_inferred_python_parser_executes_on_all_valid_synthetic_messages(
    tmp_path: Path,
    family: str,
    factory: Callable[..., GeneratedDataset],
    count: int,
) -> None:
    dataset = factory(seed=0, count=count)
    result = infer(dataset.messages)
    assert result.protocol_spec is not None

    artifact = generate_python(result.protocol_spec, tmp_path / family)
    parser = _import_generated_parser(artifact.path, f"generated_{family}")

    for message in dataset.messages:
        decoded = parser.parse_message(message)
        assert decoded.raw == message

    truncated = dataset.messages[0][:-1]
    with pytest.raises(parser.ParseError):
        parser.parse_message(truncated)

    damaged = bytearray(dataset.messages[0])
    damaged[-1] ^= 0x01
    with pytest.raises(parser.ChecksumMismatchError):
        parser.parse_message(damaged)


def test_crc16_parser_uses_checksum_stored_endian_not_protocol_default(
    tmp_path: Path,
) -> None:
    dataset = generate_variable_sensor_frame(seed=0, count=36)
    result = infer(dataset.messages)
    assert result.protocol_spec is not None
    definition = result.protocol_spec.checksum_definitions[0]
    assert definition.stored_endian.value == "little"

    artifact = generate_python(result.protocol_spec, tmp_path)
    parser = _import_generated_parser(artifact.path, "generated_crc16_endian")
    decoded = parser.parse_message(dataset.messages[0])

    assert decoded.checksum == int.from_bytes(dataset.messages[0][-2:], "little")
    assert decoded.raw == dataset.messages[0]
