from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

import wireinfer.cli as cli
from wireinfer.benchmark import run_benchmark
from wireinfer.synthetic import generate_fixed_telemetry


def _write_hex(path: Path, messages: tuple[bytes, ...]) -> None:
    path.write_text("\n".join(message.hex() for message in messages) + "\n", encoding="utf-8")


def test_top_level_help_lists_every_required_command(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        cli.main(["--help"])

    assert caught.value.code == 0
    output = capsys.readouterr().out
    for command in ("inspect", "infer", "validate", "generate", "demo", "benchmark"):
        assert command in output


def test_inspect_prints_every_required_summary(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    source = tmp_path / "samples.hex"
    source.write_text("41424344\n4100\n", encoding="utf-8")

    status = cli.main(["inspect", str(source), "--format", "hex-lines"])

    assert status == cli.EXIT_OK
    output = capsys.readouterr().out
    for label in (
        "input format:",
        "message count:",
        "byte count:",
        "length distribution:",
        "directions:",
        "flows:",
        "timestamps:",
        "possible text ratio:",
        "basic entropy summary:",
        "warnings:",
    ):
        assert label in output

    assert cli.main(["inspect", str(source), "--format", "hex-lines", "--verbose"]) == 0
    assert "verbose bounded details:" in capsys.readouterr().out


def test_infer_validate_generate_and_overwrite_policy(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    dataset = generate_fixed_telemetry(seed=8101, count=18)
    source = tmp_path / "samples.hex"
    output = tmp_path / "inferred"
    generated = tmp_path / "regenerated"
    neighbor = tmp_path / "keep.txt"
    _write_hex(source, dataset.messages)
    neighbor.write_text("preserve me", encoding="utf-8")

    arguments = [
        "infer",
        str(source),
        "--format",
        "hex-lines",
        "--output",
        str(output),
        "--seed",
        "8101",
    ]
    assert cli.main(arguments) == cli.EXIT_OK
    capsys.readouterr()

    required = (
        "spec.json",
        "result.json",
        "report.md",
        "report.html",
        "generated/python/parser.py",
        "generated/kaitai/inferred_protocol.ksy",
        "generated/wireshark/inferred_protocol.lua",
    )
    for relative in required:
        assert (output / relative).is_file(), relative
    result_document = json.loads((output / "result.json").read_text(encoding="utf-8"))
    assert result_document["sample_count"] == 18

    assert cli.main(arguments) == cli.EXIT_OUTPUT_CONFLICT
    assert "output conflict" in capsys.readouterr().err

    (output / "stale.txt").write_text("remove on explicit replace", encoding="utf-8")
    assert cli.main([*arguments, "--overwrite"]) == cli.EXIT_OK
    capsys.readouterr()
    assert not (output / "stale.txt").exists()
    assert neighbor.read_text(encoding="utf-8") == "preserve me"

    assert (
        cli.main(
            [
                "validate",
                str(output / "spec.json"),
                str(source),
                "--format",
                "hex-lines",
            ]
        )
        == cli.EXIT_OK
    )
    validation_output = capsys.readouterr().out
    assert "parse success rate: 1.0000" in validation_output
    assert "checksum failures: 0" in validation_output

    assert (
        cli.main(
            [
                "generate",
                str(output / "spec.json"),
                "--target",
                "all",
                "--output",
                str(generated),
            ]
        )
        == cli.EXIT_OK
    )
    capsys.readouterr()
    assert (generated / "python" / "parser.py").is_file()
    assert (generated / "kaitai" / "inferred_protocol.ksy").is_file()
    assert (generated / "wireshark" / "inferred_protocol.lua").is_file()


def test_overwrite_never_replaces_a_directory_containing_input_or_spec(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    dataset = generate_fixed_telemetry(seed=8102, count=18)
    protected_root = tmp_path / "protected"
    protected_root.mkdir()
    source = protected_root / "samples.hex"
    _write_hex(source, dataset.messages)

    infer_arguments = [
        "infer",
        str(source),
        "--format",
        "hex-lines",
        "--output",
        str(protected_root),
        "--overwrite",
    ]
    assert cli.main(infer_arguments) == cli.EXIT_OUTPUT_CONFLICT
    assert source.is_file()
    assert "protected input/specification" in capsys.readouterr().err

    safe_output = tmp_path / "safe-output"
    safe_arguments = [*infer_arguments[:-3], "--output", str(safe_output)]
    assert cli.main(safe_arguments) == cli.EXIT_OK
    capsys.readouterr()
    spec_path = safe_output / "spec.json"
    original_spec = spec_path.read_bytes()

    assert (
        cli.main(
            [
                "generate",
                str(spec_path),
                "--output",
                str(safe_output),
                "--overwrite",
            ]
        )
        == cli.EXIT_OUTPUT_CONFLICT
    )
    assert spec_path.read_bytes() == original_spec
    capsys.readouterr()

    assert (
        cli.main(
            [
                "validate",
                str(spec_path),
                str(source),
                "--format",
                "hex-lines",
                "--json-output",
                str(spec_path),
                "--overwrite",
            ]
        )
        == cli.EXIT_OUTPUT_CONFLICT
    )
    assert spec_path.read_bytes() == original_spec


def test_demo_completes_real_closed_loop(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    output = tmp_path / "demo"
    requested_output = tmp_path / "phantom" / ".." / "demo"

    status = cli.main(
        [
            "demo",
            "--output",
            str(requested_output),
            "--seed",
            "7301",
            "--sample-count",
            "18",
        ]
    )

    assert status == cli.EXIT_OK
    assert "Demo complete" in capsys.readouterr().out
    assert not (tmp_path / "phantom").exists()
    validation = json.loads((output / "validation.json").read_text(encoding="utf-8"))
    assert validation["protocol_validation"]["parse_success_rate"] == 1.0
    assert validation["generated_python_parser"]["success_rate"] == 1.0
    assert validation["generated_python_parser"]["truncated_rejected"] is True
    assert validation["generated_python_parser"]["checksum_corruption_rejected"] is True
    result = json.loads((output / "result.json").read_text(encoding="utf-8"))
    assert {sample["source"] for sample in result["samples"]} == {"samples.hex"}
    assert not any("staging" in sample["source"] for sample in result["samples"])


def test_demo_rejects_too_few_samples_and_maps_acceptance_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as caught:
        cli.main(["demo", "--sample-count", "4", "--output", str(tmp_path / "small")])
    assert caught.value.code == cli.EXIT_USAGE
    capsys.readouterr()

    def fail_acceptance(_: object) -> int:
        raise cli._CheckFailedError("synthetic acceptance regression")

    monkeypatch.setattr(cli, "_command_demo", fail_acceptance)
    assert cli.main(["demo", "--output", str(tmp_path / "failed")]) == cli.EXIT_CHECK_FAILED
    assert "acceptance check failed" in capsys.readouterr().err


def test_benchmark_reports_measured_values_and_fails_a_missed_gate(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    measured = run_benchmark(seed=7001, sample_count=24)
    monkeypatch.setattr(cli, "run_benchmark", lambda **_: measured)

    assert (
        cli.main(["benchmark", "--seed", "7001", "--sample-count", "24", "--verbose"])
        == cli.EXIT_OK
    )
    output = capsys.readouterr().out
    assert "benchmark configuration: seed=7001, sample_count=24 per family" in output
    assert "framing precision: 1.0000" in output
    assert "generated parser success rate: 1.0000" in output
    assert "acceptance: PASS" in output

    failed = replace(measured, framing_precision=0.5)
    monkeypatch.setattr(cli, "run_benchmark", lambda **_: failed)
    assert (
        cli.main(["benchmark", "--seed", "7001", "--sample-count", "24"]) == cli.EXIT_CHECK_FAILED
    )
    assert "acceptance: FAIL" in capsys.readouterr().out


def test_bad_input_is_actionable_and_never_prints_a_traceback(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    source = tmp_path / "broken.hex"
    source.write_text("aa:zz\n", encoding="utf-8")

    status = cli.main(["inspect", str(source), "--format", "hex-lines"])

    assert status == cli.EXIT_OPERATION_ERROR
    error = capsys.readouterr().err
    assert str(source) in error
    assert "invalid hexadecimal character" in error
    assert "Traceback" not in error
