"""Reader for one-hexadecimal-message-per-line files."""

from __future__ import annotations

import string
from collections.abc import Iterable
from pathlib import Path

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

_HEX_DIGITS = frozenset(string.hexdigits)


def decode_hex_message(
    text: str,
    *,
    source: str,
    line: int,
    limits: InputLimits = DEFAULT_LIMITS,
) -> bytes:
    """Decode a single message, accepting whitespace and colon separators."""

    if len(text) > limits.max_line_chars:
        raise InputLimitError(
            f"line length {len(text)} exceeds max_line_chars={limits.max_line_chars}",
            source=source,
            line=line,
            hint="Split the message or explicitly raise the line-length limit",
        )
    invalid = next(
        (
            character
            for character in text
            if character not in _HEX_DIGITS and character != ":" and not character.isspace()
        ),
        None,
    )
    if invalid is not None:
        display = ascii(invalid)
        raise InputFormatError(
            f"invalid hexadecimal character {display}",
            source=source,
            line=line,
            hint="Use hexadecimal digits with optional spaces or colons",
        )
    compact = "".join(character for character in text if character in _HEX_DIGITS)
    if not compact:
        raise InputFormatError(
            "message data is empty after removing separators",
            source=source,
            line=line,
            hint="Provide at least one complete hexadecimal byte",
        )
    if len(compact) % 2:
        raise InputFormatError(
            f"odd number of hexadecimal digits ({len(compact)})",
            source=source,
            line=line,
            hint="Each byte needs exactly two hexadecimal digits",
        )
    raw = bytes.fromhex(compact)
    if len(raw) > limits.max_sample_bytes:
        raise InputLimitError(
            f"message size {len(raw)} bytes exceeds max_sample_bytes={limits.max_sample_bytes}",
            source=source,
            line=line,
            hint="Split the message or explicitly raise the per-message limit",
        )
    return raw


def parse_hex_lines(
    lines: Iterable[str],
    *,
    source: str = "<memory>",
    limits: InputLimits = DEFAULT_LIMITS,
) -> list[Sample]:
    """Normalize hexadecimal lines into :class:`~wireinfer.models.Sample` objects.

    Blank lines and lines beginning with ``#`` are ignored.  ``#`` also starts
    an inline comment after a message.
    """

    accumulator = SampleAccumulator(source=source, limits=limits)
    for line_number, original in enumerate(lines, start=1):
        if not isinstance(original, str):
            raise TypeError("hex-lines input must yield strings")
        if len(original) > limits.max_line_chars:
            raise InputLimitError(
                f"line length {len(original)} exceeds max_line_chars={limits.max_line_chars}",
                source=source,
                line=line_number,
                hint="Split the message or explicitly raise the line-length limit",
            )
        content, _, _comment = original.partition("#")
        if not content.strip():
            continue
        raw = decode_hex_message(content, source=source, line=line_number, limits=limits)
        accumulator.add(raw, line=line_number, metadata={"line": line_number})
    require_samples(accumulator.samples, source=source, input_format="hex-lines")
    return accumulator.samples


def load_hex_lines(
    path: str | Path,
    *,
    limits: InputLimits = DEFAULT_LIMITS,
) -> list[Sample]:
    data, source = read_limited_file(path, limits)
    text = decode_utf8(data, source=source)
    return parse_hex_lines(text.splitlines(), source=source, limits=limits)


# Common spelling retained for callers that mirror the module name.
load_hexlines = load_hex_lines
