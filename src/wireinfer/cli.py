"""Command-line interface for WireInfer's bounded offline workflows."""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import shutil
import sys
import tempfile
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from types import ModuleType
from typing import Any, Final, cast

from wireinfer import __version__
from wireinfer.api import infer
from wireinfer.benchmark import BenchmarkResult, run_benchmark
from wireinfer.codegen import GeneratedArtifact, generate, generate_all
from wireinfer.config import InferenceConfig
from wireinfer.errors import WireInferError
from wireinfer.ingest import (
    DEFAULT_LIMITS,
    IngestError,
    IngestResult,
    InputFormat,
    InputLimits,
    read_input,
)
from wireinfer.inspection import InspectionSummary, inspect_result
from wireinfer.models import InferenceResult, ProtocolSpec, Sample
from wireinfer.report import render_html, render_markdown, render_terminal, write_report
from wireinfer.spec import dump_spec, load_spec
from wireinfer.synthetic import generate_variable_sensor_frame
from wireinfer.validation import ValidationLimits, ValidationReport, validate_samples

EXIT_OK: Final = 0
EXIT_CHECK_FAILED: Final = 1
EXIT_USAGE: Final = 2
EXIT_OPERATION_ERROR: Final = 3
EXIT_OUTPUT_CONFLICT: Final = 4
EXIT_INTERNAL_ERROR: Final = 70


class _OutputConflictError(RuntimeError):
    """A requested output mutation was unsafe or not explicitly authorized."""


class _CheckFailedError(RuntimeError):
    """A completed workflow failed its explicit acceptance checks."""


def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"expected an integer, got {value!r}") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError("value must be greater than zero")
    return parsed


def _non_negative_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"expected an integer, got {value!r}") from exc
    if parsed < 0:
        raise argparse.ArgumentTypeError("value must be zero or greater")
    return parsed


def _benchmark_sample_count(value: str) -> int:
    parsed = _positive_int(value)
    if not 12 <= parsed <= 512:
        raise argparse.ArgumentTypeError("benchmark sample count must be between 12 and 512")
    return parsed


def _demo_sample_count(value: str) -> int:
    parsed = _positive_int(value)
    if not 12 <= parsed <= 512:
        raise argparse.ArgumentTypeError("demo sample count must be between 12 and 512")
    return parsed


def _format_choices() -> tuple[str, ...]:
    return tuple(item.value for item in InputFormat)


def _add_format_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--format",
        dest="input_format",
        choices=_format_choices(),
        default=InputFormat.AUTO.value,
        help="input format (default: detect from magic or extension)",
    )


def _add_runtime_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="show additional bounded diagnostics",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="include the exception type in unexpected-error messages",
    )


def _add_overwrite_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="replace only the explicitly selected output directory",
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wireinfer",
        description=(
            "Infer binary protocols from local traffic and generate executable parsers. "
            "WireInfer never captures or transmits traffic."
        ),
    )
    parser.add_argument("--version", action="version", version=f"WireInfer {__version__}")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    inspect_parser = commands.add_parser(
        "inspect", help="summarize a local input without inferring a protocol"
    )
    inspect_parser.add_argument("input", type=Path, metavar="INPUT")
    _add_format_option(inspect_parser)
    inspect_parser.add_argument("--max-samples", type=_positive_int, default=100_000)
    _add_runtime_options(inspect_parser)
    inspect_parser.set_defaults(handler=_command_inspect)

    infer_parser = commands.add_parser(
        "infer", help="infer a ProtocolSpec and write reports and parser sources"
    )
    infer_parser.add_argument("input", type=Path, metavar="INPUT")
    _add_format_option(infer_parser)
    infer_parser.add_argument(
        "--output", type=Path, default=Path("wireinfer-output"), metavar="DIRECTORY"
    )
    infer_parser.add_argument("--max-samples", type=_positive_int, default=10_000)
    infer_parser.add_argument("--seed", type=_non_negative_int, default=0)
    infer_parser.add_argument("--direction", help="analyze only this direction label")
    infer_parser.add_argument("--flow", help="analyze only this flow label")
    infer_parser.add_argument(
        "--framing-hint",
        choices=("auto", "messages", "fixed", "sync", "length"),
        default="auto",
    )
    infer_parser.add_argument(
        "--byte-order-hint", choices=("auto", "little", "big"), default="auto"
    )
    infer_parser.add_argument(
        "--checksum-search", choices=("off", "fast", "standard"), default="standard"
    )
    _add_overwrite_option(infer_parser)
    _add_runtime_options(infer_parser)
    infer_parser.set_defaults(handler=_command_infer)

    validate_parser = commands.add_parser(
        "validate", help="parse local samples using an existing ProtocolSpec"
    )
    validate_parser.add_argument("spec", type=Path, metavar="SPEC")
    validate_parser.add_argument("input", type=Path, metavar="INPUT")
    _add_format_option(validate_parser)
    validate_parser.add_argument("--max-samples", type=_positive_int, default=100_000)
    validate_parser.add_argument("--json-output", type=Path, metavar="FILE")
    validate_parser.add_argument(
        "--overwrite", action="store_true", help="replace only --json-output when it exists"
    )
    _add_runtime_options(validate_parser)
    validate_parser.set_defaults(handler=_command_validate)

    generate_parser = commands.add_parser(
        "generate", help="generate checked parser source from a ProtocolSpec"
    )
    generate_parser.add_argument("spec", type=Path, metavar="SPEC")
    generate_parser.add_argument(
        "--target", choices=("python", "kaitai", "wireshark", "all"), default="all"
    )
    generate_parser.add_argument(
        "--output", type=Path, default=Path("generated"), metavar="DIRECTORY"
    )
    _add_overwrite_option(generate_parser)
    _add_runtime_options(generate_parser)
    generate_parser.set_defaults(handler=_command_generate)

    demo_parser = commands.add_parser(
        "demo", help="run the complete synthetic infer-report-generate-validate workflow"
    )
    demo_parser.add_argument(
        "--output", type=Path, default=Path(".artifacts/demo"), metavar="DIRECTORY"
    )
    demo_parser.add_argument("--seed", type=_non_negative_int, default=20_260_820)
    demo_parser.add_argument("--sample-count", type=_demo_sample_count, default=48)
    _add_overwrite_option(demo_parser)
    _add_runtime_options(demo_parser)
    demo_parser.set_defaults(handler=_command_demo)

    benchmark_parser = commands.add_parser(
        "benchmark", help="measure inference against seeded synthetic ground truth"
    )
    benchmark_parser.add_argument("--seed", type=_non_negative_int, default=20_260_820)
    benchmark_parser.add_argument("--sample-count", type=_benchmark_sample_count, default=48)
    benchmark_parser.add_argument("--json-output", type=Path, metavar="FILE")
    benchmark_parser.add_argument(
        "--overwrite", action="store_true", help="replace only --json-output when it exists"
    )
    _add_runtime_options(benchmark_parser)
    benchmark_parser.set_defaults(handler=_command_benchmark)
    return parser


def _input_limits(max_samples: int) -> InputLimits:
    return replace(DEFAULT_LIMITS, max_samples=max_samples)


def _validation_limits(max_samples: int) -> ValidationLimits:
    return ValidationLimits(
        max_samples=max_samples,
        max_sample_size=DEFAULT_LIMITS.max_sample_bytes,
        max_total_bytes=DEFAULT_LIMITS.max_total_bytes,
    )


def _json_text(value: Mapping[str, Any]) -> str:
    return (
        json.dumps(
            value,
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
            allow_nan=False,
        )
        + "\n"
    )


def _write_json(
    path: Path,
    value: Mapping[str, Any],
    *,
    overwrite: bool = False,
    protected_paths: Sequence[Path] = (),
) -> Path:
    resolved = path.absolute().resolve(strict=False)
    for protected in protected_paths:
        if resolved == protected.absolute().resolve(strict=False):
            raise _OutputConflictError(
                f"refusing to replace protected input/specification path {protected}"
            )
    return write_report(path, _json_text(value), overwrite=overwrite)


def _validate_output_target(
    target: Path,
    *,
    protected_paths: Sequence[Path] = (),
) -> Path:
    if not target.name or target.name in {".", ".."}:
        raise _OutputConflictError("output must name a dedicated directory")
    absolute = target.absolute()
    resolved = absolute.resolve(strict=False)
    anchor = Path(resolved.anchor)
    current = Path.cwd().resolve()
    if resolved in (anchor, current) or current.is_relative_to(resolved):
        raise _OutputConflictError(
            f"refusing broad output target {target}; choose a dedicated child directory"
        )
    for protected in protected_paths:
        protected_resolved = protected.absolute().resolve(strict=False)
        if protected_resolved == resolved or protected_resolved.is_relative_to(resolved):
            raise _OutputConflictError(
                f"refusing output directory {target} because it contains protected "
                f"input/specification path {protected}"
            )
    if absolute.is_symlink():
        raise _OutputConflictError(
            f"refusing symbolic-link output target {target}; choose a real directory path"
        )
    if resolved.exists() and not resolved.is_dir():
        raise _OutputConflictError(f"output target exists and is not a directory: {target}")
    return resolved


def _backup_name(target: Path) -> Path:
    descriptor, name = tempfile.mkstemp(
        dir=target.parent,
        prefix=f".{target.name}.backup-",
    )
    os.close(descriptor)
    placeholder = Path(name)
    placeholder.unlink()
    return placeholder


def _commit_staged_output(stage: Path, target: Path, *, overwrite: bool) -> None:
    if not target.exists():
        try:
            os.replace(stage, target)
        except OSError as exc:
            raise _OutputConflictError(f"cannot publish output directory {target}: {exc}") from exc
        return
    if not overwrite:
        raise _OutputConflictError(
            f"output directory already exists: {target}; pass --overwrite to replace it"
        )
    backup = _backup_name(target)
    os.replace(target, backup)
    try:
        os.replace(stage, target)
    except BaseException:
        os.replace(backup, target)
        raise
    shutil.rmtree(backup)


@contextmanager
def _staged_output(
    target: Path,
    *,
    overwrite: bool,
    protected_paths: Sequence[Path] = (),
) -> Iterator[tuple[Path, Path]]:
    absolute = _validate_output_target(target, protected_paths=protected_paths)
    if absolute.exists() and not overwrite:
        raise _OutputConflictError(
            f"output directory already exists: {target}; pass --overwrite to replace it"
        )
    absolute.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(
        tempfile.mkdtemp(
            dir=absolute.parent,
            prefix=f".{absolute.name}.staging-",
        )
    )
    committed = False
    try:
        yield stage, absolute
        _commit_staged_output(stage, absolute, overwrite=overwrite)
        committed = True
    finally:
        if not committed and stage.exists():
            shutil.rmtree(stage)


def _render_categories(entries: Sequence[Any], missing_count: int) -> str:
    values = [f"{entry.label}={entry.count}" for entry in entries]
    if missing_count:
        values.append(f"missing={missing_count}")
    return ", ".join(values) if values else "none"


def _inspection_text(summary: InspectionSummary, *, verbose: bool = False) -> str:
    lengths = summary.length_distribution
    common = ", ".join(f"{item.length}x{item.count}" for item in lengths.common) or "none"
    timestamps = summary.timestamps
    timestamp_range = (
        f"earliest={timestamps.earliest}, latest={timestamps.latest}, "
        f"span={timestamps.span_seconds}s"
        if timestamps.available_count
        else "range=unavailable"
    )
    lines = [
        "WireInfer input inspection",
        f"input format: {summary.input_format}",
        f"message count: {summary.message_count}",
        f"byte count: {summary.byte_count}",
        (
            "length distribution: "
            f"min={lengths.minimum}, mean={lengths.mean}, median={lengths.median}, "
            f"max={lengths.maximum}; common={common}"
        ),
        "directions: "
        + _render_categories(summary.directions.entries, summary.directions.missing_count),
        f"flows: {_render_categories(summary.flows.entries, summary.flows.missing_count)}",
        (
            f"timestamps: available={timestamps.available_count}, "
            f"missing={timestamps.missing_count}; {timestamp_range}"
        ),
        f"possible text ratio: {summary.possible_text_ratio:.4f}",
        (
            "basic entropy summary: "
            f"overall={summary.entropy.overall:.4f}, "
            f"per-sample min/mean/max={summary.entropy.per_sample_minimum:.4f}/"
            f"{summary.entropy.per_sample_mean:.4f}/"
            f"{summary.entropy.per_sample_maximum:.4f} bits/byte"
        ),
        "warnings:",
    ]
    lines.extend(f"- {warning}" for warning in summary.warnings)
    if not summary.warnings:
        lines.append("- none")
    if verbose:
        lines.extend(
            (
                "verbose bounded details:",
                (
                    "- length quantiles: "
                    f"p25={lengths.p25}, p75={lengths.p75}, "
                    f"distinct={lengths.distinct_count}, "
                    f"omitted={lengths.omitted_distinct_count}"
                ),
                (
                    "- direction labels: "
                    f"known={summary.directions.known_count}, "
                    f"distinct={summary.directions.distinct_count}, "
                    f"omitted={summary.directions.omitted_distinct_count}"
                ),
                (
                    "- flow labels: "
                    f"known={summary.flows.known_count}, "
                    f"distinct={summary.flows.distinct_count}, "
                    f"omitted={summary.flows.omitted_distinct_count}"
                ),
            )
        )
    return "\n".join(lines) + "\n"


def _command_inspect(arguments: argparse.Namespace) -> int:
    ingested = read_input(
        arguments.input,
        input_format=arguments.input_format,
        limits=_input_limits(arguments.max_samples),
    )
    print(_inspection_text(inspect_result(ingested), verbose=arguments.verbose), end="")
    return EXIT_OK


def _inference_config(arguments: argparse.Namespace) -> InferenceConfig:
    return InferenceConfig(
        seed=arguments.seed,
        max_samples=arguments.max_samples,
        framing_hint=arguments.framing_hint,
        byte_order_hint=arguments.byte_order_hint,
        checksum_search=arguments.checksum_search,
        direction=arguments.direction,
        flow=arguments.flow,
    )


def _write_inference_artifacts(
    stage: Path,
    ingested: IngestResult,
    config: InferenceConfig,
) -> tuple[InferenceResult, tuple[GeneratedArtifact, ...]]:
    result = infer(ingested.samples, config)
    if ingested.warnings:
        result = replace(
            result,
            warnings=tuple(dict.fromkeys((*ingested.warnings, *result.warnings))),
        )
    if result.protocol_spec is None:
        raise RuntimeError("inference completed without a ProtocolSpec")
    dump_spec(result.protocol_spec, stage / "spec.json")
    _write_json(stage / "result.json", result.to_dict())
    write_report(stage / "report.md", render_markdown(result))
    write_report(stage / "report.html", render_html(result))
    artifacts = generate_all(result.protocol_spec, stage / "generated")
    return result, artifacts


def _command_infer(arguments: argparse.Namespace) -> int:
    with _staged_output(
        arguments.output,
        overwrite=arguments.overwrite,
        protected_paths=(arguments.input,),
    ) as (stage, target):
        ingested = read_input(
            arguments.input,
            input_format=arguments.input_format,
            limits=_input_limits(arguments.max_samples),
        )
        result, artifacts = _write_inference_artifacts(
            stage,
            ingested,
            _inference_config(arguments),
        )
    if arguments.verbose:
        print(render_terminal(result), end="")
    spec = result.protocol_spec
    assert spec is not None
    print(
        f"Inference complete: {len(result.samples)} samples, "
        f"{len(spec.message_types)} message type(s)."
    )
    print(f"Wrote {4 + len(artifacts)} artifacts under {target}")
    return EXIT_OK


def _validation_text(report: ValidationReport, *, verbose: bool) -> str:
    coverage_values = tuple(report.field_coverage.values())
    mean_coverage = sum(coverage_values) / len(coverage_values) if coverage_values else 0.0
    lines = [
        f"WireInfer validation: {report.protocol_name}",
        f"parse success rate: {report.parse_success_rate:.4f} "
        f"({report.successful_samples}/{report.total_samples})",
        f"unconsumed bytes: {report.unconsumed_bytes}",
        f"length failures: {report.length_failures}",
        f"magic failures: {report.magic_failures}",
        f"checksum failures: {report.checksum_failures}",
        f"field coverage: mean={mean_coverage:.4f}",
        "outliers: " + (", ".join(map(str, report.outliers)) if report.outliers else "none"),
    ]
    if verbose:
        lines.append("field coverage details:")
        lines.extend(
            f"- {name}: {value:.4f}" for name, value in sorted(report.field_coverage.items())
        )
        for sample in report.sample_results:
            if sample.success:
                continue
            lines.append(f"sample {sample.sample_index} failures:")
            lines.extend(
                f"- {failure.kind.value}: {failure.message}" for failure in sample.failures
            )
    if report.warnings:
        lines.append("warnings:")
        lines.extend(f"- {warning}" for warning in report.warnings)
    return "\n".join(lines) + "\n"


def _command_validate(arguments: argparse.Namespace) -> int:
    spec = load_spec(arguments.spec)
    ingested = read_input(
        arguments.input,
        input_format=arguments.input_format,
        limits=_input_limits(arguments.max_samples),
    )
    report = validate_samples(
        spec,
        ingested.samples,
        limits=_validation_limits(arguments.max_samples),
    )
    if ingested.warnings:
        report = replace(report, warnings=ingested.warnings)
    if arguments.json_output is not None:
        try:
            _write_json(
                arguments.json_output,
                report.to_dict(),
                overwrite=arguments.overwrite,
                protected_paths=(arguments.spec, arguments.input),
            )
        except FileExistsError as exc:
            raise _OutputConflictError(str(exc)) from exc
    print(_validation_text(report, verbose=arguments.verbose), end="")
    return EXIT_OK if report.parse_success_rate == 1.0 else EXIT_CHECK_FAILED


def _generate_into(
    spec: ProtocolSpec,
    target_name: str,
    stage: Path,
) -> tuple[GeneratedArtifact, ...]:
    if target_name == "all":
        return generate_all(spec, stage)
    return (generate(spec, target_name, stage),)


def _command_generate(arguments: argparse.Namespace) -> int:
    spec = load_spec(arguments.spec)
    with _staged_output(
        arguments.output,
        overwrite=arguments.overwrite,
        protected_paths=(arguments.spec,),
    ) as (stage, target):
        artifacts = _generate_into(spec, arguments.target, stage)
    print(f"Generated {len(artifacts)} artifact(s) under {target}")
    for artifact in artifacts:
        relative = artifact.path.relative_to(stage)
        print(f"- {artifact.target.value}: {target / relative}")
        if arguments.verbose:
            for warning in artifact.warnings:
                print(f"  warning: {warning}")
    return EXIT_OK


def _write_hex_samples(path: Path, samples: Sequence[bytes]) -> None:
    content = "# Seeded WireInfer synthetic messages\n"
    content += "\n".join(message.hex() for message in samples) + "\n"
    write_report(path, content)


def _portable_demo_samples(ingested: IngestResult) -> IngestResult:
    samples = tuple(
        Sample(
            raw=sample.raw,
            source="samples.hex",
            index=sample.index,
            timestamp=sample.timestamp,
            direction=sample.direction,
            flow=sample.flow,
            stream_offset=sample.stream_offset,
            metadata=sample.metadata,
        )
        for sample in ingested.samples
    )
    return IngestResult(samples, ingested.warnings, ingested.input_format, "samples.hex")


def _load_generated_module(path: Path) -> ModuleType:
    module_name = "_wireinfer_demo_generated_parser"
    module_spec = importlib.util.spec_from_file_location(module_name, path)
    if module_spec is None or module_spec.loader is None:
        raise RuntimeError(f"cannot load generated Python parser {path.name}")
    module = importlib.util.module_from_spec(module_spec)
    sys.modules[module_name] = module
    previous_bytecode_setting = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        module_spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = previous_bytecode_setting
        sys.modules.pop(module_name, None)
    return module


def _validate_generated_parser(
    artifact: GeneratedArtifact,
    messages: Sequence[bytes],
) -> Mapping[str, Any]:
    module = _load_generated_module(artifact.path)
    parse_message = cast(Callable[[bytes], Any], module.parse_message)
    succeeded = 0
    failures: list[str] = []
    for index, message in enumerate(messages):
        try:
            parsed = parse_message(message)
        except (TypeError, ValueError) as exc:
            failures.append(f"sample {index}: {type(exc).__name__}: {exc}")
            continue
        if getattr(parsed, "raw", None) != message:
            failures.append(f"sample {index}: parser did not preserve the raw frame")
            continue
        succeeded += 1
    first = messages[0]
    truncated_rejected = False
    if len(first) > 1:
        try:
            parse_message(first[:-1])
        except (TypeError, ValueError):
            truncated_rejected = True
    corrupted = first[:-1] + bytes((first[-1] ^ 0x01,))
    checksum_rejected = False
    try:
        parse_message(corrupted)
    except (TypeError, ValueError):
        checksum_rejected = True
    return {
        "attempted": len(messages),
        "succeeded": succeeded,
        "success_rate": succeeded / len(messages) if messages else 0.0,
        "truncated_rejected": truncated_rejected,
        "checksum_corruption_rejected": checksum_rejected,
        "failures": failures,
    }


def _command_demo(arguments: argparse.Namespace) -> int:
    with _staged_output(arguments.output, overwrite=arguments.overwrite) as (stage, target):
        dataset = generate_variable_sensor_frame(arguments.seed, arguments.sample_count)
        samples_path = stage / "samples.hex"
        _write_hex_samples(samples_path, dataset.messages)
        ingested = _portable_demo_samples(
            read_input(
                samples_path,
                input_format=InputFormat.HEX_LINES,
                limits=_input_limits(arguments.sample_count),
            )
        )
        config = InferenceConfig(seed=arguments.seed, max_samples=arguments.sample_count)
        result, artifacts = _write_inference_artifacts(stage, ingested, config)
        assert result.protocol_spec is not None
        validation = validate_samples(
            result.protocol_spec,
            ingested.samples,
            limits=_validation_limits(arguments.sample_count),
        )
        python_artifact = next(
            artifact for artifact in artifacts if artifact.target.value == "python"
        )
        parser_validation = _validate_generated_parser(python_artifact, dataset.valid_messages)
        demo_validation: dict[str, Any] = {
            "protocol_validation": validation.to_dict(),
            "generated_python_parser": dict(parser_validation),
        }
        _write_json(stage / "validation.json", demo_validation)
        if validation.parse_success_rate != 1.0:
            raise _CheckFailedError(
                "demo inferred ProtocolSpec did not validate every generated sample "
                f"({validation.parse_success_rate:.4f})"
            )
        if (
            parser_validation["success_rate"] != 1.0
            or not parser_validation["truncated_rejected"]
            or not parser_validation["checksum_corruption_rejected"]
        ):
            raise _CheckFailedError("demo generated Python parser failed its acceptance checks")
    if arguments.verbose:
        print(render_terminal(result), end="")
    print(
        f"Demo complete: {arguments.sample_count} seeded synthetic samples inferred, "
        "reported, generated, and validated."
    )
    print(f"Result directory: {target}")
    return EXIT_OK


def _command_benchmark(arguments: argparse.Namespace) -> int:
    result: BenchmarkResult = run_benchmark(
        seed=arguments.seed,
        sample_count=arguments.sample_count,
    )
    if arguments.json_output is not None:
        try:
            _write_json(
                arguments.json_output,
                result.to_dict(),
                overwrite=arguments.overwrite,
            )
        except FileExistsError as exc:
            raise _OutputConflictError(str(exc)) from exc
    if arguments.verbose:
        print(
            f"benchmark configuration: seed={result.seed}, "
            f"sample_count={result.sample_count} per family"
        )
    print(result.to_text(), end="")
    return EXIT_OK if result.acceptance_passed else EXIT_CHECK_FAILED


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a stable process status without leaking tracebacks."""

    parser = _build_parser()
    arguments: argparse.Namespace | None = None
    try:
        arguments = parser.parse_args(argv)
        handler = cast(Callable[[argparse.Namespace], int], arguments.handler)
        return handler(arguments)
    except _CheckFailedError as exc:
        print(f"wireinfer: acceptance check failed: {exc}", file=sys.stderr)
        return EXIT_CHECK_FAILED
    except _OutputConflictError as exc:
        print(f"wireinfer: output conflict: {exc}", file=sys.stderr)
        return EXIT_OUTPUT_CONFLICT
    except (IngestError, WireInferError, ValueError, OSError) as exc:
        print(f"wireinfer: {exc}", file=sys.stderr)
        return EXIT_OPERATION_ERROR
    except KeyboardInterrupt:
        print("wireinfer: interrupted", file=sys.stderr)
        return 130
    except Exception as exc:  # pragma: no cover - defensive CLI boundary
        detail = f"{type(exc).__name__}: {exc}" if getattr(arguments, "debug", False) else str(exc)
        print(f"wireinfer: internal error: {detail}", file=sys.stderr)
        return EXIT_INTERNAL_ERROR


if __name__ == "__main__":  # pragma: no cover - exercised by installed entry point
    raise SystemExit(main())
