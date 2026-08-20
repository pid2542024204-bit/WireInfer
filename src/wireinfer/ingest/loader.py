"""Format dispatch for the bounded input readers."""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path

from wireinfer.models import Sample

from .binary import load_binary
from .common import (
    DEFAULT_LIMITS,
    IngestResult,
    InputFormatError,
    InputLimits,
    read_limited_file,
)
from .hexlines import load_hex_lines
from .jsonlines import load_json_lines
from .pcap import read_pcap


class InputFormat(StrEnum):
    AUTO = "auto"
    HEX_LINES = "hex-lines"
    JSONL = "jsonl"
    BINARY = "binary"
    PCAP = "pcap"


_SUFFIX_FORMATS = {
    ".hex": InputFormat.HEX_LINES,
    ".hexlines": InputFormat.HEX_LINES,
    ".jsonl": InputFormat.JSONL,
    ".ndjson": InputFormat.JSONL,
    ".bin": InputFormat.BINARY,
    ".raw": InputFormat.BINARY,
    ".pcap": InputFormat.PCAP,
    ".cap": InputFormat.PCAP,
}
_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
}


def detect_input_format(path: str | Path, *, limits: InputLimits = DEFAULT_LIMITS) -> InputFormat:
    """Detect unambiguous formats by magic or conventional file extension."""

    data, source = read_limited_file(path, limits)
    if data[:4] in _PCAP_MAGICS or data[:4] == b"\x0a\x0d\x0d\x0a":
        return InputFormat.PCAP
    detected = _SUFFIX_FORMATS.get(Path(path).suffix.lower())
    if detected is not None:
        return detected
    raise InputFormatError(
        "cannot determine input format from file magic or extension",
        source=source,
        hint="Pass an explicit format: hex-lines, jsonl, binary, or pcap",
    )


def read_input(
    path: str | Path,
    *,
    input_format: InputFormat | str = InputFormat.AUTO,
    limits: InputLimits = DEFAULT_LIMITS,
) -> IngestResult:
    try:
        selected = InputFormat(input_format)
    except ValueError as exc:
        choices = ", ".join(item.value for item in InputFormat if item is not InputFormat.AUTO)
        raise ValueError(f"unknown input format {input_format!r}; choose one of {choices}") from exc
    if selected is InputFormat.AUTO:
        selected = detect_input_format(path, limits=limits)
    if selected is InputFormat.PCAP:
        return read_pcap(path, limits=limits)
    if selected is InputFormat.HEX_LINES:
        samples = load_hex_lines(path, limits=limits)
    elif selected is InputFormat.JSONL:
        samples = load_json_lines(path, limits=limits)
    else:
        samples = load_binary(path, limits=limits)
    return IngestResult(
        samples=tuple(samples),
        warnings=(),
        input_format=selected.value,
        source=str(Path(path)),
    )


def load_input(
    path: str | Path,
    *,
    input_format: InputFormat | str = InputFormat.AUTO,
    limits: InputLimits = DEFAULT_LIMITS,
) -> list[Sample]:
    return list(read_input(path, input_format=input_format, limits=limits).samples)
