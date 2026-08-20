from __future__ import annotations

from dataclasses import replace
from html.parser import HTMLParser
from pathlib import Path

import pytest

from wireinfer.models import (
    AlternativeHypothesis,
    ByteOrder,
    ByteRange,
    ChecksumDefinition,
    Evidence,
    EvidenceLevel,
    FieldRole,
    FieldSpec,
    Finding,
    FramingKind,
    FramingSpec,
    InferenceResult,
    MatchRule,
    MessageTypeSpec,
    ProtocolSpec,
    Sample,
)
from wireinfer.report import (
    ReportLimits,
    render_html,
    render_markdown,
    render_terminal,
    write_report,
)


class _TagCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        del attrs
        self.tags.append(tag)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        del attrs
        self.tags.append(tag)


def _protocol() -> ProtocolSpec:
    fields = (
        FieldSpec(
            "magic",
            FieldRole.MAGIC,
            0,
            1,
            constant=b"\xaa",
            confidence=1.0,
            evidence_refs=("ev-magic",),
            description="fixed <prefix>",
        ),
        FieldSpec(
            "message_type",
            FieldRole.MESSAGE_TYPE,
            1,
            1,
            data_type="uint8",
            confidence=0.6,
            evidence_refs=("ev-type",),
            alternatives=("enum|candidate",),
        ),
        FieldSpec(
            "unknown_payload",
            FieldRole.UNKNOWN,
            2,
            1,
            confidence=0.1,
            alternatives=("payload",),
        ),
        FieldSpec(
            "checksum",
            FieldRole.CHECKSUM,
            3,
            1,
            data_type="uint8",
            checksum_ref="frame_sum",
            confidence=0.95,
        ),
    )
    return ProtocolSpec(
        protocol_name='<script>alert("protocol")</script>|Example',
        byte_order=ByteOrder.BIG,
        framing=FramingSpec(
            kind=FramingKind.FIXED_LENGTH,
            fixed_size=4,
            sync_word=b"\xaa",
            confidence=0.95,
        ),
        message_types=(
            MessageTypeSpec(
                name="status|message",
                match_rules=(MatchRule(0, b"\xaa"),),
                fields=fields,
                fixed_size=4,
                confidence=0.9,
                limitations=("message <limit>",),
            ),
        ),
        checksum_definitions=(
            ChecksumDefinition(
                "frame_sum",
                "sum8",
                "checksum",
                "[0:3]",
                parameters={"note": "<img src=x onerror=alert(1)>"},
                matched_samples=8,
                failed_samples=1,
                confidence=0.9,
            ),
        ),
        confidence=0.85,
        evidence_references={
            "ev-magic": "constant prefix in every sample </style><script>bad()</script>",
            "ev-type": "low-cardinality value | cluster association",
        },
        generator_compatibility={
            "python": True,
            "kaitai<script>": False,
            "wireshark": True,
        },
        limitations=("unknown <svg onload=bad()> semantics",),
    )


def _result(*, sample_count: int = 3) -> InferenceResult:
    samples: list[Sample] = []
    for index in range(sample_count):
        raw = bytes((0xAA, 0x01, index % 256, (0xAB + index) % 256))
        if index == sample_count - 1 and sample_count > 3:
            raw = b"SECRET-OMITTED-PAYLOAD"
        samples.append(
            Sample(
                raw,
                "capture\x1b[31m\u202e<script>.hex",
                index,
                timestamp=float(index),
                direction="tx|north",
                flow="device<one>",
            )
        )
    finding = Finding(
        kind="magic<script>",
        value_hypothesis={"value": "<b>aa</b>"},
        confidence=0.9,
        score_components={"stability": 1.0, "prefix": 0.8},
        supporting_evidence=(
            Evidence(
                "observed </li><script>alert(1)</script>",
                EvidenceLevel.DERIVED_MEASUREMENT,
                sample_indices=(0, 1),
                details={"unsafe": "<iframe src=x>"},
            ),
        ),
        contradicting_evidence=(Evidence("sample <2> differed", sample_indices=(2,)),),
        alternative_hypotheses=(
            AlternativeHypothesis("constant|padding", 0.4, "position <is> ambiguous"),
        ),
        sample_coverage=2 / 3,
        byte_range=ByteRange(0, 1),
        warnings=("finding <warning>",),
    )
    return InferenceResult(
        samples=tuple(samples),
        findings=(finding,),
        protocol_spec=_protocol(),
        warnings=("run <script>warning()</script>",),
        metrics={"coverage|metric": 0.75, "note": "<object>unsafe</object>"},
        clusters=({"cluster_id": "status<script>", "outliers": [2]},),
    )


def test_renderers_include_required_sections_and_all_fields() -> None:
    result = _result()
    terminal = render_terminal(result)
    markdown = render_markdown(result)
    html = render_html(result)

    for field_name in ("magic", "message_type", "unknown_payload", "checksum"):
        assert field_name in terminal
        assert field_name.replace("_", r"\_") in markdown
        assert field_name in html

    assert "INPUT SUMMARY" in terminal
    assert "GENERATOR COMPATIBILITY" in terminal
    assert "## Input summary" in markdown
    assert "## Anomalies" in markdown
    assert 'id="input-summary"' in html
    assert 'id="checksums"' in html
    assert 'id="compatibility"' in html
    assert 'id="anomalies"' in html
    assert 'id="limitations"' in html
    assert html.count('class="field-segment ') == 4
    assert '<span class="badge certain">certain</span>' in html
    assert '<span class="badge possible">possible</span>' in html
    assert '<span class="badge unknown">unknown</span>' in html
    assert "frame_sum" in html
    assert "outlier sample indices" in html


def test_static_field_bar_is_ordered_by_byte_offset() -> None:
    result = _result()
    assert result.protocol_spec is not None
    message_type = result.protocol_spec.message_types[0]
    reversed_message = replace(message_type, fields=tuple(reversed(message_type.fields)))
    reversed_spec = replace(result.protocol_spec, message_types=(reversed_message,))
    document = render_html(replace(result, protocol_spec=reversed_spec))

    positions = [
        document.index(f"<strong>{name}</strong>")
        for name in ("magic", "message_type", "unknown_payload", "checksum")
    ]
    assert positions == sorted(positions)


def test_html_escapes_untrusted_content_and_has_no_remote_assets() -> None:
    document = render_html(_result())
    parser = _TagCollector()
    parser.feed(document)

    assert "<!doctype html>" in document
    assert "Content-Security-Policy" in document
    assert "<style>" in document
    assert "http://" not in document
    assert "https://" not in document
    assert "<script" not in document.casefold()
    assert "<img" not in document.casefold()
    assert "<svg" not in document.casefold()
    assert "<iframe" not in document.casefold()
    assert "<object" not in document.casefold()
    assert not {"script", "img", "svg", "iframe", "object"}.intersection(parser.tags)
    assert "&lt;script&gt;" in document
    assert "&lt;img src=x onerror=alert(1)&gt;" in document
    assert "No remote assets or backend are required" in document


def test_markdown_is_issue_safe_and_terminal_neutralizes_controls() -> None:
    result = _result()
    markdown = render_markdown(result)
    terminal = render_terminal(result)

    assert "<script>" not in markdown
    assert "&lt;script&gt;" in markdown
    assert r"\|Example" in markdown
    assert r"\x1b" in terminal
    assert "\x1b" not in terminal
    assert r"\u202e" in terminal
    assert "\u202e" not in terminal


def test_sample_previews_are_bounded_and_omitted_payload_is_not_embedded() -> None:
    result = _result(sample_count=6)
    limits = ReportLimits(sample_previews=2, sample_preview_bytes=2)
    outputs = (
        render_terminal(result, limits=limits),
        render_markdown(result, limits=limits),
        render_html(result, limits=limits),
    )
    secret_hex = b"SECRET-OMITTED-PAYLOAD".hex()

    for output in outputs:
        assert "6" in output
        assert "4 additional samples omitted" in output
        assert secret_hex not in output
        assert "53454352" not in output
        assert "aa01" in output


def test_detail_limits_disclose_omissions() -> None:
    result = _result()
    limits = ReportLimits(findings=0, evidence_per_finding=0, sample_previews=0)
    terminal = render_terminal(result, limits=limits)
    markdown = render_markdown(result, limits=limits)
    html = render_html(result, limits=limits)

    assert "1 additional findings omitted" in terminal
    assert "1 additional findings omitted" in markdown
    assert "1 additional findings omitted" in html
    assert "3 additional samples omitted" in terminal


def test_empty_result_renders_without_claiming_a_specification() -> None:
    result = InferenceResult(samples=(), findings=())
    assert "No ProtocolSpec was produced" in render_terminal(result)
    assert "No ProtocolSpec was produced" in render_markdown(result)
    assert "No ProtocolSpec was produced" in render_html(result)


def test_write_report_refuses_overwrite_and_can_replace_atomically(tmp_path: Path) -> None:
    target = tmp_path / "nested" / "report.html"
    assert write_report(target, "first\n") == target
    assert target.read_text(encoding="utf-8") == "first\n"

    with pytest.raises(FileExistsError, match="overwrite=True"):
        write_report(target, "second\n")
    assert target.read_text(encoding="utf-8") == "first\n"

    assert write_report(target, "second\n", overwrite=True) == target
    assert target.read_text(encoding="utf-8") == "second\n"
    assert not list(target.parent.glob(".*.tmp"))


def test_write_report_validates_parent_and_target(tmp_path: Path) -> None:
    missing = tmp_path / "missing" / "report.md"
    with pytest.raises(FileNotFoundError, match="create_parents=True"):
        write_report(missing, "report", create_parents=False)
    with pytest.raises(IsADirectoryError, match="directory"):
        write_report(tmp_path, "report", overwrite=True)
    with pytest.raises(TypeError, match="text"):
        write_report(tmp_path / "bad", b"bytes")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"sample_previews": -1},
        {"findings": -1},
        {"sample_preview_bytes": 0},
        {"value_chars": 0},
    ],
)
def test_report_limits_reject_invalid_values(kwargs: dict[str, int]) -> None:
    with pytest.raises(ValueError):
        ReportLimits(**kwargs)


def test_renderers_require_an_inference_result() -> None:
    with pytest.raises(TypeError, match="InferenceResult"):
        render_terminal(object())  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="InferenceResult"):
        render_markdown(object())  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="InferenceResult"):
        render_html(object())  # type: ignore[arg-type]
