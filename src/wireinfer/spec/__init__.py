"""Versioned :class:`~wireinfer.models.ProtocolSpec` interchange helpers.

The models package owns the in-memory representation.  This package owns the
public JSON contract, strict loading policy, and cross-reference validation.
"""

from .schema import (
    PROTOCOL_SPEC_SCHEMA,
    protocol_spec_schema,
    protocol_spec_schema_json,
)
from .serialize import dump_spec, dumps_spec, load_spec, loads_spec
from .validate import (
    SpecIssue,
    assert_valid_protocol_spec,
    inspect_protocol_spec,
    validate_protocol_spec,
    validate_spec,
)

__all__ = [
    "PROTOCOL_SPEC_SCHEMA",
    "SpecIssue",
    "assert_valid_protocol_spec",
    "dump_spec",
    "dumps_spec",
    "inspect_protocol_spec",
    "load_spec",
    "loads_spec",
    "protocol_spec_schema",
    "protocol_spec_schema_json",
    "validate_protocol_spec",
    "validate_spec",
]
