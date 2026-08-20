# WireInfer examples

These small, deterministic datasets were produced by WireInfer's public synthetic
generators. They are safe inputs for learning the CLI; they are not used as magic
constants or special cases by the inference code.

```bash
wireinfer inspect examples/telemetry/samples.hex --format hex-lines
wireinfer infer examples/thermostat/samples.jsonl \
  --format jsonl --output .artifacts/thermostat
wireinfer infer examples/mixed_messages/samples.hex \
  --format hex-lines --output .artifacts/mixed
```

- `telemetry` is `FixedTelemetry(seed=101, count=12)`.
- `thermostat` is `VariableSensorFrame(seed=202, count=12)` with example metadata.
- `mixed_messages` is `MixedMessageProtocol(seed=303, count=18)`.

For the complete generated reports, parsers, specification, and validation record,
run `wireinfer demo --output .artifacts/demo`.
