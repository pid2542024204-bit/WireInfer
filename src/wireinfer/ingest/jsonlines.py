"""Reader for JSON Lines message records."""

from __future__ import annotations

import json
import math
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from wireinfer.models import Sample

from .common import (
    DEFAULT_LIMITS,
    InputFormatError,
    InputLimitError,
    InputLimits,
    SampleAccumulator,
    decode_utf8,
    read_limited_file,
    require_samples,
)
from .hexlines import decode_hex_message

_STANDARD_KEYS = frozenset({"data", "timestamp", "direction", "flow", "metadata"})


def _reject_nonstandard_constant(value: str) -> None:
    raise ValueError(f"non-standard JSON numeric constant {value}")


def _enforce_json_structure_limits(
    value: Any,
    *,
    source: str,
    line: int,
    limits: InputLimits,
) -> None:
    stack: list[tuple[Any, int]] = [(value, 1)]
    seen = 0
    while stack:
        current, depth = stack.pop()
        seen += 1
        if seen > limits.max_json_values:
            raise InputLimitError(
                f"JSON record exceeds max_json_values={limits.max_json_values}",
                source=source,
                line=line,
                hint="Reduce metadata size or explicitly raise the JSON value limit",
            )
        if depth > limits.max_json_depth:
            raise InputLimitError(
                f"JSON nesting depth exceeds max_json_depth={limits.max_json_depth}",
                source=source,
                line=line,
                hint="Flatten nested metadata or explicitly raise the JSON depth limit",
            )
        if isinstance(current, Mapping):
            stack.extend((item, depth + 1) for item in current.values())
        elif isinstance(current, list):
            stack.extend((item, depth + 1) for item in current)


def _optional_string(record: Mapping[str, Any], key: str, *, source: str, line: int) -> str | None:
    value = record.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise InputFormatError(
            f"JSON field {key!r} must be a non-empty string or null",
            source=source,
            line=line,
            hint=f"Remove {key!r} or provide a descriptive string",
        )
    return value


def _timestamp(record: Mapping[str, Any], *, source: str, line: int) -> float | None:
    value = record.get("timestamp")
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise InputFormatError(
            "JSON field 'timestamp' must be a finite number or null",
            source=source,
            line=line,
            hint="Use Unix seconds such as 1720000000.125",
        )
    converted = float(value)
    if not math.isfinite(converted):
        raise InputFormatError(
            "JSON field 'timestamp' must be finite",
            source=source,
            line=line,
            hint="Replace NaN or infinity with a numeric timestamp or null",
        )
    return converted


def parse_json_lines(
    lines: Iterable[str],
    *,
    source: str = "<memory>",
    limits: InputLimits = DEFAULT_LIMITS,
) -> list[Sample]:
    accumulator = SampleAccumulator(source=source, limits=limits)
    for line_number, original in enumerate(lines, start=1):
        if not isinstance(original, str):
            raise TypeError("JSONL input must yield strings")
        if len(original) > limits.max_line_chars:
            raise InputLimitError(
                f"line length {len(original)} exceeds max_line_chars={limits.max_line_chars}",
                source=source,
                line=line_number,
                hint="Keep one bounded record per line or explicitly raise the line-length limit",
            )
        if not original.strip():
            continue
        try:
            record = json.loads(original, parse_constant=_reject_nonstandard_constant)
        except json.JSONDecodeError as exc:
            raise InputFormatError(
                f"invalid JSON at column {exc.colno}: {exc.msg}",
                source=source,
                line=line_number,
                hint="Provide one complete JSON object per line",
            ) from exc
        except (RecursionError, ValueError) as exc:
            raise InputFormatError(
                f"invalid or excessively nested JSON: {exc}",
                source=source,
                line=line_number,
                hint="Use standards-compliant JSON with a reasonably shallow object structure",
            ) from exc
        _enforce_json_structure_limits(
            record,
            source=source,
            line=line_number,
            limits=limits,
        )
        if not isinstance(record, Mapping):
            raise InputFormatError(
                "JSONL record must be an object",
                source=source,
                line=line_number,
                hint="Wrap message properties in an object containing a 'data' field",
            )
        if "data" not in record:
            raise InputFormatError(
                "JSONL record is missing required field 'data'",
                source=source,
                line=line_number,
                hint="Add a hexadecimal string in the 'data' field",
            )
        encoded = record["data"]
        if not isinstance(encoded, str):
            raise InputFormatError(
                "JSON field 'data' must be a hexadecimal string",
                source=source,
                line=line_number,
                hint="Encode bytes as hexadecimal, for example 'aa5501'",
            )
        raw = decode_hex_message(encoded, source=source, line=line_number, limits=limits)
        supplied_metadata = record.get("metadata", {})
        if not isinstance(supplied_metadata, Mapping):
            raise InputFormatError(
                "JSON field 'metadata' must be an object when provided",
                source=source,
                line=line_number,
                hint="Use key/value pairs or remove the metadata field",
            )
        metadata = dict(supplied_metadata)
        metadata["line"] = line_number
        extras = {key: value for key, value in record.items() if key not in _STANDARD_KEYS}
        if extras:
            metadata["extra_fields"] = extras
        accumulator.add(
            raw,
            timestamp=_timestamp(record, source=source, line=line_number),
            direction=_optional_string(record, "direction", source=source, line=line_number),
            flow=_optional_string(record, "flow", source=source, line=line_number),
            metadata=metadata,
            line=line_number,
        )
    require_samples(accumulator.samples, source=source, input_format="JSONL")
    return accumulator.samples


def load_json_lines(
    path: str | Path,
    *,
    limits: InputLimits = DEFAULT_LIMITS,
) -> list[Sample]:
    data, source = read_limited_file(path, limits)
    text = decode_utf8(data, source=source)
    return parse_json_lines(text.splitlines(), source=source, limits=limits)


load_jsonl = load_json_lines
