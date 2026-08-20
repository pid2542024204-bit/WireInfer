"""Bounded readers for WireInfer's supported offline input formats."""

from .binary import load_binary, load_raw_binary, parse_binary
from .common import (
    DEFAULT_LIMITS,
    IngestError,
    IngestResult,
    InputFormatError,
    InputLimitError,
    InputLimits,
    UnsupportedCaptureError,
)
from .hexlines import decode_hex_message, load_hex_lines, load_hexlines, parse_hex_lines
from .jsonlines import load_json_lines, load_jsonl, parse_json_lines
from .loader import InputFormat, detect_input_format, load_input, read_input
from .pcap import load_pcap, parse_pcap, read_pcap

__all__ = [
    "DEFAULT_LIMITS",
    "IngestError",
    "IngestResult",
    "InputFormat",
    "InputFormatError",
    "InputLimitError",
    "InputLimits",
    "UnsupportedCaptureError",
    "decode_hex_message",
    "detect_input_format",
    "load_binary",
    "load_hex_lines",
    "load_hexlines",
    "load_input",
    "load_json_lines",
    "load_jsonl",
    "load_pcap",
    "load_raw_binary",
    "parse_binary",
    "parse_hex_lines",
    "parse_json_lines",
    "parse_pcap",
    "read_input",
    "read_pcap",
]
