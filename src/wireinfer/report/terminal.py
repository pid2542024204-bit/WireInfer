"""Plain-text terminal report rendering with no optional dependencies."""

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
    omitted_sample_count,
    ordered_fields,
    resolve_limits,
    resolved_field_evidence,
    sample_previews,
    summarize_input,
    terminal_text,
)


def render_terminal(result: InferenceResult, *, limits: ReportLimits | None = None) -> str:
    """Render a bounded, ANSI-free text report suitable for a terminal or log."""

    if not isinstance(result, InferenceResult):
        raise TypeError("result must be an InferenceResult")
    resolved = resolve_limits(limits)
    summary = summarize_input(result, resolved)
    spec = result.protocol_spec

    def safe(value: str) -> str:
        return terminal_text(value, max_chars=resolved.value_chars)

    title = safe(spec.protocol_name) if spec is not None else "Inference result"
    lines = [
        f"WireInfer report: {title}",
        "Confidence is an explainable ranking score, not a calibrated probability.",
        "",
        "INPUT SUMMARY",
        f"  Samples: {summary.sample_count}",
        f"  Bytes: {summary.total_bytes}",
        (
            "  Lengths: "
            f"min={summary.minimum_length}, mean={summary.mean_length:.2f}, "
            f"max={summary.maximum_length}"
        ),
        f"  Timestamped samples: {summary.timestamped_samples}",
        f"  Printable-byte ratio: {summary.printable_ratio:.1%}",
    ]
    distribution = (
        ", ".join(f"{length}x{count}" for length, count in summary.length_distribution) or "none"
    )
    if summary.omitted_length_buckets:
        distribution += f", +{summary.omitted_length_buckets} length buckets"
    lines.append(f"  Length distribution: {distribution}")
    for label, values, omitted in (
        ("Sources", summary.sources, summary.omitted_sources),
        ("Directions", summary.directions, summary.omitted_directions),
        ("Flows", summary.flows, summary.omitted_flows),
    ):
        rendered = ", ".join(safe(value) for value in values) or "none"
        if omitted:
            rendered += f", +{omitted} more"
        lines.append(f"  {label}: {rendered}")

    previews = sample_previews(result, resolved)
    lines.extend(("", "SAMPLE PREVIEWS"))
    if not previews:
        lines.append("  None included.")
    for preview in previews:
        omitted_bytes = f" (+{preview.omitted_bytes} bytes)" if preview.omitted_bytes else ""
        context = ", ".join(
            value
            for value in (
                f"direction={safe(preview.direction)}" if preview.direction else "",
                f"flow={safe(preview.flow)}" if preview.flow else "",
            )
            if value
        )
        context = f", {context}" if context else ""
        lines.append(
            f"  #{preview.index} {safe(preview.source)}: {preview.length} bytes{context}; "
            f"{preview.hex_bytes}{omitted_bytes}"
        )
    omitted_samples = omitted_sample_count(result, resolved)
    if omitted_samples:
        lines.append(f"  {omitted_samples} additional samples omitted from previews.")

    lines.extend(("", "PROTOCOL SPECIFICATION"))
    if spec is None:
        lines.append("  No ProtocolSpec was produced.")
    else:
        lines.extend(
            (
                f"  Schema version: {safe(spec.schema_version)}",
                f"  Byte order: {spec.byte_order.value}",
                f"  Framing: {spec.framing.kind.value} (confidence {spec.framing.confidence:.3f})",
                f"  Protocol confidence: {spec.confidence:.3f}",
            )
        )
        message_types, omitted_types = limited_items(spec.message_types, resolved.message_types)
        for message_type in message_types:
            size = (
                str(message_type.fixed_size)
                if message_type.fixed_size is not None
                else safe(message_type.size_expression or "unresolved")
            )
            lines.append(
                f"  Message type {safe(message_type.name)}: size={size}, "
                f"confidence={message_type.confidence:.3f}"
            )
            fields, omitted_fields = limited_items(
                ordered_fields(message_type.fields), resolved.fields_per_message_type
            )
            for field in fields:
                certainty = field_certainty(field)
                line = (
                    f"    {field_range(field)} {safe(field.name)}: {field.role.value}, "
                    f"{certainty}, confidence={field.confidence:.3f}"
                )
                if field.description:
                    line += f"; {safe(field.description)}"
                lines.append(line)
                field_evidence = resolved_field_evidence(
                    field, spec.evidence_references, max_chars=resolved.value_chars
                )
                visible_field_evidence, omitted_field_evidence = limited_items(
                    field_evidence, resolved.evidence_per_finding
                )
                for field_evidence_item in visible_field_evidence:
                    lines.append(f"      evidence: {safe(field_evidence_item)}")
                if omitted_field_evidence:
                    lines.append(f"      {omitted_field_evidence} evidence references omitted.")
                if field.alternatives:
                    field_alternatives, omitted_field_alternatives = limited_items(
                        field.alternatives, resolved.alternatives_per_finding
                    )
                    lines.append(
                        "      alternatives: "
                        + ", ".join(safe(alternative) for alternative in field_alternatives)
                    )
                    if omitted_field_alternatives:
                        lines.append(
                            f"      {omitted_field_alternatives} field alternatives omitted."
                        )
            if omitted_fields:
                lines.append(f"    {omitted_fields} additional fields omitted.")
        if omitted_types:
            lines.append(f"  {omitted_types} additional message types omitted.")

    lines.extend(("", "FINDINGS"))
    findings, omitted_findings = limited_items(result.findings, resolved.findings)
    if not findings:
        lines.append("  None.")
    for finding in findings:
        lines.append(
            f"  {safe(finding.kind)} {safe(finding_range(finding))}: "
            f"confidence={finding.confidence:.3f}, coverage={finding.sample_coverage:.1%}"
        )
        lines.append(
            "    hypothesis: "
            + safe(display_value(finding.value_hypothesis, max_chars=resolved.value_chars))
        )
        components, omitted_components = format_named_values(
            finding.score_components,
            limit=resolved.summary_items,
            max_chars=resolved.value_chars,
        )
        if components:
            lines.append(
                "    scores: "
                + ", ".join(f"{safe(name)}={safe(value)}" for name, value in components)
            )
        if omitted_components:
            lines.append(f"    {omitted_components} score components omitted.")
        supporting_evidence, omitted_evidence = limited_items(
            finding.supporting_evidence, resolved.evidence_per_finding
        )
        for supporting_item in supporting_evidence:
            lines.append(
                f"    evidence: {safe(evidence_text(supporting_item, resolved.value_chars))}"
            )
        if omitted_evidence:
            lines.append(f"    {omitted_evidence} supporting evidence items omitted.")
        contradictions, omitted_contradictions = limited_items(
            finding.contradicting_evidence, resolved.evidence_per_finding
        )
        for contradiction in contradictions:
            lines.append(
                f"    contradiction: {safe(evidence_text(contradiction, resolved.value_chars))}"
            )
        if omitted_contradictions:
            lines.append(f"    {omitted_contradictions} contradictions omitted.")
        alternative_hypotheses, omitted_alternatives = limited_items(
            finding.alternative_hypotheses, resolved.alternatives_per_finding
        )
        for alternative in alternative_hypotheses:
            lines.append(
                f"    alternative: {safe(alternative.hypothesis)} "
                f"({alternative.confidence:.3f}) — {safe(alternative.reason)}"
            )
        if omitted_alternatives:
            lines.append(f"    {omitted_alternatives} alternatives omitted.")
        for warning in finding.warnings[: resolved.summary_items]:
            lines.append(f"    warning: {safe(warning)}")
    if omitted_findings:
        lines.append(f"  {omitted_findings} additional findings omitted.")

    lines.extend(("", "CHECKSUMS"))
    if spec is None or not spec.checksum_definitions:
        lines.append("  None declared.")
    else:
        checksums, omitted_checksums = limited_items(
            spec.checksum_definitions, resolved.summary_items
        )
        for checksum in checksums:
            lines.append(
                f"  {safe(checksum.name)}: {safe(checksum.algorithm)}, "
                f"field={safe(checksum.field_name)}, range={safe(checksum.covered_range)}, "
                f"matched={checksum.matched_samples}, failed={checksum.failed_samples}, "
                f"confidence={checksum.confidence:.3f}"
            )
        if omitted_checksums:
            lines.append(f"  {omitted_checksums} checksum definitions omitted.")

    lines.extend(("", "GENERATOR COMPATIBILITY"))
    if spec is None or not spec.generator_compatibility:
        lines.append("  Not evaluated.")
    else:
        compatibility, omitted_compatibility = format_named_values(
            spec.generator_compatibility,
            limit=resolved.summary_items,
            max_chars=resolved.value_chars,
        )
        for target, supported in compatibility:
            lines.append(f"  {safe(target)}: {safe(supported)}")
        if omitted_compatibility:
            lines.append(f"  {omitted_compatibility} targets omitted.")

    lines.extend(("", "ANOMALIES"))
    anomalies, omitted_anomalies = limited_items(collect_anomalies(result), resolved.anomalies)
    if not anomalies:
        lines.append("  None reported.")
    for anomaly in anomalies:
        lines.append(f"  - {safe(anomaly)}")
    if omitted_anomalies:
        lines.append(f"  {omitted_anomalies} anomalies omitted.")

    lines.extend(("", "LIMITATIONS AND WARNINGS"))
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
        *(f"limitation: {item}" for item in limitations),
        *(f"warning: {item}" for item in warnings),
    ]
    visible, omitted = limited_items(combined, resolved.anomalies)
    if not visible:
        lines.append("  None reported.")
    for item in visible:
        lines.append(f"  - {safe(item)}")
    if omitted:
        lines.append(f"  {omitted} limitations or warnings omitted.")

    metrics, omitted_metrics = format_named_values(
        result.metrics, limit=resolved.summary_items, max_chars=resolved.value_chars
    )
    lines.extend(("", "RUN MEASUREMENTS"))
    if not metrics:
        lines.append("  None reported.")
    for name, value in metrics:
        lines.append(f"  {safe(name)}: {safe(value)}")
    if omitted_metrics:
        lines.append(f"  {omitted_metrics} measurements omitted.")
    return "\n".join(lines) + "\n"
