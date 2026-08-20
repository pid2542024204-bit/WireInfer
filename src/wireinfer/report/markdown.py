"""GitHub-Issue-friendly Markdown report rendering."""

from __future__ import annotations

from wireinfer.models import InferenceResult

from .common import (
    ReportLimits,
    collect_anomalies,
    display_value,
    evidence_text,
    field_certainty,
    field_range,
    finding_range,
    format_named_values,
    limited_items,
    markdown_text,
    omitted_sample_count,
    ordered_fields,
    resolve_limits,
    resolved_field_evidence,
    sample_previews,
    summarize_input,
)


def render_markdown(result: InferenceResult, *, limits: ReportLimits | None = None) -> str:
    """Render bounded Markdown that can be pasted directly into a GitHub Issue."""

    if not isinstance(result, InferenceResult):
        raise TypeError("result must be an InferenceResult")
    resolved = resolve_limits(limits)
    summary = summarize_input(result, resolved)
    spec = result.protocol_spec

    def safe(value: str) -> str:
        return markdown_text(value, max_chars=resolved.value_chars)

    title = safe(spec.protocol_name) if spec is not None else "Inference result"
    lines = [
        f"# WireInfer report: {title}",
        "",
        "> Confidence values are explainable ranking scores, not calibrated probabilities.",
        "",
        "## Input summary",
        "",
        "| Measurement | Value |",
        "| --- | ---: |",
        f"| Samples | {summary.sample_count} |",
        f"| Bytes | {summary.total_bytes} |",
        f"| Minimum length | {summary.minimum_length} |",
        f"| Mean length | {summary.mean_length:.2f} |",
        f"| Maximum length | {summary.maximum_length} |",
        f"| Timestamped samples | {summary.timestamped_samples} |",
        f"| Printable-byte ratio | {summary.printable_ratio:.1%} |",
        "",
    ]
    distribution = (
        ", ".join(f"{length}x{count}" for length, count in summary.length_distribution) or "none"
    )
    if summary.omitted_length_buckets:
        distribution += f", +{summary.omitted_length_buckets} buckets"
    lines.append(f"Length distribution: {distribution}")
    lines.append("")
    for label, values, omitted in (
        ("Sources", summary.sources, summary.omitted_sources),
        ("Directions", summary.directions, summary.omitted_directions),
        ("Flows", summary.flows, summary.omitted_flows),
    ):
        rendered = ", ".join(safe(value) for value in values) or "none"
        if omitted:
            rendered += f", +{omitted} more"
        lines.append(f"- {label}: {rendered}")

    lines.extend(("", "### Sample previews", ""))
    previews = sample_previews(result, resolved)
    if previews:
        lines.extend(
            (
                "| Index | Source | Length | Direction | Flow | Hex preview |",
                "| ---: | --- | ---: | --- | --- | --- |",
            )
        )
        for preview in previews:
            suffix = f" … +{preview.omitted_bytes} bytes" if preview.omitted_bytes else ""
            lines.append(
                f"| {preview.index} | {safe(preview.source)} | {preview.length} | "
                f"{safe(preview.direction or '—')} | {safe(preview.flow or '—')} | "
                f"{preview.hex_bytes}{suffix} |"
            )
    else:
        lines.append("No sample bodies included.")
    omitted_samples = omitted_sample_count(result, resolved)
    if omitted_samples:
        lines.extend(("", f"_{omitted_samples} additional samples omitted from previews._"))

    lines.extend(("", "## Protocol specification", ""))
    if spec is None:
        lines.append("No ProtocolSpec was produced.")
    else:
        lines.extend(
            (
                f"- Schema version: {safe(spec.schema_version)}",
                f"- Byte order: {spec.byte_order.value}",
                f"- Framing: {spec.framing.kind.value} ({spec.framing.confidence:.3f})",
                f"- Protocol confidence: {spec.confidence:.3f}",
            )
        )
        message_types, omitted_types = limited_items(spec.message_types, resolved.message_types)
        for message_type in message_types:
            lines.extend(("", f"### Message type: {safe(message_type.name)}", ""))
            size = (
                str(message_type.fixed_size)
                if message_type.fixed_size is not None
                else safe(message_type.size_expression or "unresolved")
            )
            lines.append(f"Size: {size}; confidence: {message_type.confidence:.3f}")
            fields, omitted_fields = limited_items(
                ordered_fields(message_type.fields), resolved.fields_per_message_type
            )
            layout = " | ".join(
                f"{field_range(field)} {safe(field.name)} ({field.role.value})" for field in fields
            )
            lines.extend(("", f"Byte layout: {layout or 'none'}", ""))
            lines.extend(
                (
                    "| Range | Field | Role | Evidence class | Confidence | Evidence | "
                    "Alternatives |",
                    "| --- | --- | --- | --- | ---: | --- | --- |",
                )
            )
            for field in fields:
                field_evidence = resolved_field_evidence(
                    field, spec.evidence_references, max_chars=resolved.value_chars
                )
                visible_field_evidence, omitted_field_evidence = limited_items(
                    field_evidence, resolved.evidence_per_finding
                )
                rendered_evidence = (
                    "; ".join(
                        safe(field_evidence_item) for field_evidence_item in visible_field_evidence
                    )
                    or "—"
                )
                if omitted_field_evidence:
                    rendered_evidence += f"; +{omitted_field_evidence} omitted"
                field_alternatives, omitted_field_alternatives = limited_items(
                    field.alternatives, resolved.alternatives_per_finding
                )
                rendered_alternatives = (
                    ", ".join(safe(field_alternative) for field_alternative in field_alternatives)
                    or "—"
                )
                if omitted_field_alternatives:
                    rendered_alternatives += f"; +{omitted_field_alternatives} omitted"
                lines.append(
                    f"| {safe(field_range(field))} | {safe(field.name)} | {field.role.value} | "
                    f"{field_certainty(field)} | {field.confidence:.3f} | "
                    f"{rendered_evidence} | {rendered_alternatives} |"
                )
            if omitted_fields:
                lines.extend(("", f"_{omitted_fields} additional fields omitted._"))
        if omitted_types:
            lines.extend(("", f"_{omitted_types} additional message types omitted._"))

    lines.extend(("", "## Findings", ""))
    findings, omitted_findings = limited_items(result.findings, resolved.findings)
    if not findings:
        lines.append("None.")
    for finding in findings:
        lines.extend(
            (
                f"### {safe(finding.kind)} — {safe(finding_range(finding))}",
                "",
                f"- Confidence: {finding.confidence:.3f}",
                f"- Sample coverage: {finding.sample_coverage:.1%}",
                "- Hypothesis: "
                + safe(display_value(finding.value_hypothesis, max_chars=resolved.value_chars)),
            )
        )
        components, omitted_components = format_named_values(
            finding.score_components,
            limit=resolved.summary_items,
            max_chars=resolved.value_chars,
        )
        if components:
            lines.append(
                "- Score components: "
                + ", ".join(f"{safe(name)}={safe(value)}" for name, value in components)
            )
        if omitted_components:
            lines.append(f"- {omitted_components} score components omitted")
        supporting, omitted_supporting = limited_items(
            finding.supporting_evidence, resolved.evidence_per_finding
        )
        if supporting:
            lines.append("- Supporting evidence:")
            lines.extend(
                f"  - {safe(evidence_text(item, resolved.value_chars))}" for item in supporting
            )
        if omitted_supporting:
            lines.append(f"  - {omitted_supporting} evidence items omitted")
        contradictions, omitted_contradictions = limited_items(
            finding.contradicting_evidence, resolved.evidence_per_finding
        )
        if contradictions:
            lines.append("- Contradicting evidence:")
            lines.extend(
                f"  - {safe(evidence_text(item, resolved.value_chars))}" for item in contradictions
            )
        if omitted_contradictions:
            lines.append(f"  - {omitted_contradictions} contradictions omitted")
        alternative_hypotheses, omitted_alternatives = limited_items(
            finding.alternative_hypotheses, resolved.alternatives_per_finding
        )
        if alternative_hypotheses:
            lines.append("- Alternatives:")
            lines.extend(
                f"  - {safe(alternative.hypothesis)} ({alternative.confidence:.3f}): "
                f"{safe(alternative.reason)}"
                for alternative in alternative_hypotheses
            )
        if omitted_alternatives:
            lines.append(f"  - {omitted_alternatives} alternatives omitted")
        if finding.warnings:
            lines.append("- Warnings:")
            lines.extend(f"  - {safe(item)}" for item in finding.warnings[: resolved.summary_items])
        lines.append("")
    if omitted_findings:
        lines.append(f"_{omitted_findings} additional findings omitted._")

    lines.extend(("## Checksums", ""))
    if spec is None or not spec.checksum_definitions:
        lines.append("None declared.")
    else:
        lines.extend(
            (
                "| Name | Algorithm | Field | Covered range | Matches | Failures | Confidence |",
                "| --- | --- | --- | --- | ---: | ---: | ---: |",
            )
        )
        checksums, omitted_checksums = limited_items(
            spec.checksum_definitions, resolved.summary_items
        )
        for checksum in checksums:
            lines.append(
                f"| {safe(checksum.name)} | {safe(checksum.algorithm)} | "
                f"{safe(checksum.field_name)} | {safe(checksum.covered_range)} | "
                f"{checksum.matched_samples} | {checksum.failed_samples} | "
                f"{checksum.confidence:.3f} |"
            )
        if omitted_checksums:
            lines.extend(("", f"_{omitted_checksums} checksum definitions omitted._"))

    lines.extend(("", "## Generator compatibility", ""))
    if spec is None or not spec.generator_compatibility:
        lines.append("Not evaluated.")
    else:
        for target, supported in sorted(spec.generator_compatibility.items()):
            lines.append(f"- {safe(target)}: {'supported' if supported else 'not supported'}")

    lines.extend(("", "## Anomalies", ""))
    anomalies, omitted_anomalies = limited_items(collect_anomalies(result), resolved.anomalies)
    if not anomalies:
        lines.append("None reported.")
    lines.extend(f"- {safe(item)}" for item in anomalies)
    if omitted_anomalies:
        lines.append(f"- {omitted_anomalies} anomalies omitted")

    lines.extend(("", "## Limitations and warnings", ""))
    limitations = list(spec.limitations if spec is not None else ())
    if spec is not None:
        for message_type in spec.message_types:
            limitations.extend(
                f"{message_type.name}: {limitation}" for limitation in message_type.limitations
            )
    warnings = [
        *result.warnings,
        *(warning for finding in result.findings for warning in finding.warnings),
    ]
    combined = [
        *(f"Limitation: {item}" for item in limitations),
        *(f"Warning: {item}" for item in warnings),
    ]
    visible, omitted = limited_items(combined, resolved.anomalies)
    if not visible:
        lines.append("None reported.")
    lines.extend(f"- {safe(item)}" for item in visible)
    if omitted:
        lines.append(f"- {omitted} limitations or warnings omitted")

    lines.extend(("", "## Run measurements", ""))
    metrics, omitted_metrics = format_named_values(
        result.metrics, limit=resolved.summary_items, max_chars=resolved.value_chars
    )
    if not metrics:
        lines.append("None reported.")
    lines.extend(f"- {safe(name)}: {safe(value)}" for name, value in metrics)
    if omitted_metrics:
        lines.append(f"- {omitted_metrics} measurements omitted")
    return "\n".join(lines).rstrip() + "\n"
