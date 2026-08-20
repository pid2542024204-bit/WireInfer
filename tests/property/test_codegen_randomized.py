from __future__ import annotations

import importlib.util
import sys
from collections.abc import Callable
from pathlib import Path
from types import ModuleType

import pytest

from wireinfer import InferenceConfig, infer
from wireinfer.codegen import generate_python
from wireinfer.synthetic import (
    GeneratedDataset,
    generate_fixed_telemetry,
    generate_mixed_message_protocol,
    generate_variable_sensor_frame,
)

DatasetFactory = Callable[..., GeneratedDataset]

_SEEDS = (0, 3, 5, 10)
_FAMILIES: tuple[tuple[str, DatasetFactory], ...] = (
    ("fixed", generate_fixed_telemetry),
    ("variable", generate_variable_sensor_frame),
    ("mixed", generate_mixed_message_protocol),
)


def _import_generated_parser(path: Path, module_name: str) -> ModuleType:
    module_spec = importlib.util.spec_from_file_location(module_name, path)
    assert module_spec is not None and module_spec.loader is not None
    module = importlib.util.module_from_spec(module_spec)
    sys.modules[module_name] = module
    module_spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("seed", _SEEDS)
@pytest.mark.parametrize(
    ("family", "factory"),
    _FAMILIES,
    ids=[family for family, _ in _FAMILIES],
)
def test_generated_python_parser_round_trips_and_rejects_damage(
    tmp_path: Path,
    family: str,
    factory: DatasetFactory,
    seed: int,
) -> None:
    dataset = factory(seed=seed, count=24)
    result = infer(dataset.messages, InferenceConfig(seed=70_000 + seed))
    assert result.protocol_spec is not None

    artifact = generate_python(result.protocol_spec, tmp_path / f"{family}_{seed}")
    module_name = f"generated_property_{family}_{seed}"
    parser = _import_generated_parser(artifact.path, module_name)
    try:
        for raw in dataset.valid_messages:
            decoded = parser.parse_message(raw)
            assert decoded.raw == raw

        truncated = dataset.valid_messages[0][:-1]
        with pytest.raises(parser.ParseError):
            parser.parse_message(truncated)

        damaged = bytearray(dataset.valid_messages[0])
        damaged[-1] ^= 0x01
        with pytest.raises(parser.ChecksumMismatchError):
            parser.parse_message(bytes(damaged))
    finally:
        sys.modules.pop(module_name, None)
