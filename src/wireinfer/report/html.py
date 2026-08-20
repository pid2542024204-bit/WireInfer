"""Self-contained, escaped HTML report rendering."""

from __future__ import annotations

from collections.abc import Callable, Sequence

from wireinfer.models import FieldSpec, InferenceResult, MessageTypeSpec

from .common import (
    ReportLimits,
    collect_anomalies,
    display_value,
    evidence_text,
    field_certainty,
    field_range,
    finding_range,
    format_named_values,
    html_text,
    limited_items,
    omitted_sample_count,
    ordered_fields,
    resolve_limits,
    resolved_field_evidence,
    sample_previews,
    summarize_input,
)

_STYLE = """
:root { color-scheme: light dark; --bg: #f7f8fa; --panel: #fff; --text: #1f2937;
  --muted: #5f6b7a; --line: #d8dee8; --accent: #2357a6; --certain: #237a45;
  --possible: #b36b00; --unknown: #687386; --danger: #a52a2a; }
@media (prefers-color-scheme: dark) { :root { --bg: #11151b; --panel: #1b222c;
  --text: #e8edf5; --muted: #aab4c3; --line: #394454; --accent: #8bb9ff;
  --certain: #65c889; --possible: #f0b35a; --unknown: #a4adbb; --danger: #ff9292; } }
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text); font: 15px/1.5 system-ui,
  -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
main { width: min(1180px, calc(100% - 2rem)); margin: 1rem auto 4rem; }
header, section, article { background: var(--panel); border: 1px solid var(--line);
  border-radius: 10px; padding: 1rem; margin: 0 0 1rem; overflow-wrap: anywhere; }
h1, h2, h3, h4 { line-height: 1.2; margin-top: 0; }
h2 { border-bottom: 1px solid var(--line); padding-bottom: .45rem; }
.muted { color: var(--muted); }
.notice { border-left: 4px solid var(--accent); padding: .65rem .85rem; background: var(--bg); }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: .65rem; }
.metric { border: 1px solid var(--line); border-radius: 7px; padding: .65rem; }
.metric strong { display: block; font-size: 1.15rem; }
table { width: 100%; border-collapse: collapse; margin: .5rem 0 1rem; }
th, td { border: 1px solid var(--line); text-align: left; padding: .45rem; vertical-align: top; }
th { background: var(--bg); }
.scroll { overflow-x: auto; }
.field-bar { display: flex; min-height: 74px; border: 1px solid var(--line); border-radius: 7px;
  overflow: hidden; margin: .75rem 0 1rem; background: var(--bg); }
.field-segment { min-width: 66px; flex-basis: 0; padding: .45rem;
  border-right: 1px solid var(--panel);
  display: flex; flex-direction: column; justify-content: center; }
.field-segment:last-child { border-right: 0; }
.field-segment.certain { background: color-mix(in srgb, var(--certain) 22%, var(--panel)); }
.field-segment.possible { background: color-mix(in srgb, var(--possible) 22%, var(--panel)); }
.field-segment.unknown { background: color-mix(in srgb, var(--unknown) 22%, var(--panel)); }
.field-segment small { color: var(--muted); }
.badge { display: inline-block; border: 1px solid currentColor; border-radius: 999px;
  padding: .08rem .42rem; font-size: .82rem; white-space: nowrap; }
.badge.certain { color: var(--certain); }
.badge.possible { color: var(--possible); }
.badge.unknown { color: var(--unknown); }
.badge.no { color: var(--danger); }
.finding { border-left: 4px solid var(--accent); }
.finding ul, .compact { margin: .35rem 0; padding-left: 1.25rem; }
code { background: var(--bg); border: 1px solid var(--line); border-radius: 4px;
  padding: .08rem .3rem; }
.hex { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; word-break: break-all; }
.empty { color: var(--muted); font-style: italic; }
footer { color: var(--muted); text-align: center; }
@media print { :root { color-scheme: light; } body { background: #fff; } main { width: 100%; }
  header, section, article { break-inside: avoid; box-shadow: none; } }
"""


def _field_bar(
    message_type: MessageTypeSpec,
    fields: Sequence[FieldSpec],
    safe: Callable[[str], str],
) -> str:
    if not fields:
        return '<p class="empty">No fields included in this view.</p>'
    segments: list[str] = []
    for field in fields:
        certainty = field_certainty(field)
        weight = field.size if isinstance(field.size, int) else 1
        label = f"{field.name}, {field.role.value}, {field_range(field)}"
        segments.append(
            f'<div class="field-segment {certainty}" style="flex-grow:{weight}" '
            f'aria-label="{safe(label)}">'
            f"<strong>{safe(field.name)}</strong>"
            f"<small>{safe(field_range(field))}</small>"
            f"<small>{field.role.value}</small>"
            "</div>"
        )
    size = (
        str(message_type.fixed_size)
        if message_type.fixed_size is not None
        else message_type.size_expression or "dynamic or unresolved"
    )
    return (
        f'<p class="muted">Byte layout; declared size: {safe(size)}. '
        "Widths are relative when statically known.</p>"
        f'<div class="field-bar" role="img" '
        f'aria-label="Field byte layout for {safe(message_type.name)}">'
        + "".join(segments)
        + "</div>"
    )


def render_html(result: InferenceResult, *, limits: ReportLimits | None = None) -> str:
    """Render a bounded single-file HTML report with no scripts or remote assets."""

    if not isinstance(result, InferenceResult):
        raise TypeError("result must be an InferenceResult")
    resolved = resolve_limits(limits)
    summary = summarize_input(result, resolved)
    spec = result.protocol_spec

    def safe(value: str) -> str:
        return html_text(value, max_chars=resolved.value_chars)

    protocol_name = safe(spec.protocol_name) if spec is not None else "Inference result"
    parts = [
        "<!doctype html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        "style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">",
        f"<title>WireInfer report: {protocol_name}</title>",
        f"<style>{_STYLE}</style>",
        "</head>",
        "<body><main>",
        "<header>",
        f"<h1>WireInfer report: {protocol_name}</h1>",
        '<p class="notice">Confidence is an explainable heuristic ranking score, not a '
        "calibrated probability. Review alternatives, contradictions, validation failures, and "
        "unknown bytes before relying on a generated parser.</p>",
        "</header>",
        '<section id="input-summary"><h2>Input summary</h2>',
        '<div class="grid">',
        f'<div class="metric"><span>Samples</span><strong>{summary.sample_count}</strong></div>',
        f'<div class="metric"><span>Total bytes</span><strong>{summary.total_bytes}</strong></div>',
        '<div class="metric"><span>Message length</span>'
        f"<strong>{summary.minimum_length}-{summary.maximum_length}</strong>"
        f"<small>mean {summary.mean_length:.2f}</small></div>",
        '<div class="metric"><span>Printable-byte ratio</span>'
        f"<strong>{summary.printable_ratio:.1%}</strong></div>",
        '<div class="metric"><span>Timestamped</span>'
        f"<strong>{summary.timestamped_samples}</strong></div>",
        "</div>",
    ]
    distribution = (
        ", ".join(f"{length}x{count}" for length, count in summary.length_distribution) or "none"
    )
    if summary.omitted_length_buckets:
        distribution += f", +{summary.omitted_length_buckets} buckets"
    parts.append(f"<p><strong>Length distribution:</strong> {distribution}</p>")
    parts.append('<ul class="compact">')
    for label, values, omitted in (
        ("Sources", summary.sources, summary.omitted_sources),
        ("Directions", summary.directions, summary.omitted_directions),
        ("Flows", summary.flows, summary.omitted_flows),
    ):
        rendered = ", ".join(safe(value) for value in values) or "none"
        if omitted:
            rendered += f", +{omitted} more"
        parts.append(f"<li><strong>{label}:</strong> {rendered}</li>")
    parts.append("</ul><h3>Bounded sample previews</h3>")
    previews = sample_previews(result, resolved)
    if previews:
        parts.append(
            '<div class="scroll"><table><thead><tr><th>Index</th><th>Source</th>'
            "<th>Length</th><th>Direction</th><th>Flow</th><th>Hex preview</th>"
            "</tr></thead><tbody>"
        )
        for preview in previews:
            suffix = f" … +{preview.omitted_bytes} bytes" if preview.omitted_bytes else ""
            parts.append(
                f"<tr><td>{preview.index}</td><td>{safe(preview.source)}</td>"
                f"<td>{preview.length}</td><td>{safe(preview.direction or '—')}</td>"
                f"<td>{safe(preview.flow or '—')}</td>"
                f'<td class="hex">{preview.hex_bytes}{suffix}</td></tr>'
            )
        parts.append("</tbody></table></div>")
    else:
        parts.append('<p class="empty">No sample bodies included.</p>')
    omitted_samples = omitted_sample_count(result, resolved)
    if omitted_samples:
        parts.append(
            f'<p class="muted">{omitted_samples} additional samples omitted from previews. '
            "Aggregate counts still include them.</p>"
        )
    parts.append("</section>")

    parts.append('<section id="protocol"><h2>Protocol and message types</h2>')
    if spec is None:
        parts.append('<p class="empty">No ProtocolSpec was produced.</p>')
    else:
        parts.extend(
            (
                '<div class="grid">',
                '<div class="metric"><span>Schema</span>'
                f"<strong>{safe(spec.schema_version)}</strong></div>",
                '<div class="metric"><span>Byte order</span>'
                f"<strong>{spec.byte_order.value}</strong></div>",
                '<div class="metric"><span>Framing</span>'
                f"<strong>{spec.framing.kind.value}</strong>"
                f"<small>confidence {spec.framing.confidence:.3f}</small></div>",
                '<div class="metric"><span>Protocol confidence</span>'
                f"<strong>{spec.confidence:.3f}</strong></div>",
                "</div>",
                '<p><span class="badge certain">Certain / high evidence</span> '
                '<span class="badge possible">Possible</span> '
                '<span class="badge unknown">Unknown</span></p>',
                '<p class="muted">Categories are presentation bands: “certain” means a heuristic '
                "score of at least 0.80, not statistical certainty.</p>",
            )
        )
        message_types, omitted_types = limited_items(spec.message_types, resolved.message_types)
        for message_type in message_types:
            parts.append(
                f'<article class="message-type"><h3>{safe(message_type.name)}</h3>'
                f"<p>Confidence: {message_type.confidence:.3f}</p>"
            )
            fields, omitted_fields = limited_items(
                ordered_fields(message_type.fields), resolved.fields_per_message_type
            )
            parts.append(_field_bar(message_type, fields, safe))
            parts.append(
                '<div class="scroll"><table class="fields"><thead><tr><th>Range</th>'
                "<th>Field</th><th>Role</th><th>Evidence class</th><th>Confidence</th>"
                "<th>Evidence</th><th>Alternatives / description</th></tr></thead><tbody>"
            )
            for field in fields:
                certainty = field_certainty(field)
                field_evidence = resolved_field_evidence(
                    field, spec.evidence_references, max_chars=resolved.value_chars
                )
                visible_field_evidence, omitted_field_evidence = limited_items(
                    field_evidence, resolved.evidence_per_finding
                )
                evidence_html = (
                    "<br>".join(
                        safe(field_evidence_item) for field_evidence_item in visible_field_evidence
                    )
                    or "—"
                )
                if omitted_field_evidence:
                    evidence_html += f"<br>+{omitted_field_evidence} omitted"
                field_alternatives, omitted_field_alternatives = limited_items(
                    field.alternatives, resolved.alternatives_per_finding
                )
                rendered_alternatives = (
                    ", ".join(safe(field_alternative) for field_alternative in field_alternatives)
                    or "—"
                )
                if omitted_field_alternatives:
                    rendered_alternatives += f"; +{omitted_field_alternatives} omitted"
                description = (
                    f"<br><small>{safe(field.description)}</small>" if field.description else ""
                )
                parts.append(
                    f"<tr><td>{safe(field_range(field))}</td><td>{safe(field.name)}</td>"
                    f"<td>{field.role.value}</td>"
                    f'<td><span class="badge {certainty}">{certainty}</span></td>'
                    f"<td>{field.confidence:.3f}</td><td>{evidence_html}</td>"
                    f"<td>{rendered_alternatives}{description}</td></tr>"
                )
            parts.append("</tbody></table></div>")
            if omitted_fields:
                parts.append(
                    f'<p class="muted">{omitted_fields} additional fields omitted from '
                    "this view.</p>"
                )
            if message_type.limitations:
                parts.append("<h4>Message-type limitations</h4><ul>")
                parts.extend(f"<li>{safe(item)}</li>" for item in message_type.limitations)
                parts.append("</ul>")
            parts.append("</article>")
        if omitted_types:
            parts.append(f'<p class="muted">{omitted_types} additional message types omitted.</p>')
    parts.append("</section>")

    parts.append('<section id="findings"><h2>Evidence-backed findings</h2>')
    findings, omitted_findings = limited_items(result.findings, resolved.findings)
    if not findings:
        parts.append('<p class="empty">No findings reported.</p>')
    for finding in findings:
        parts.append(
            f'<article class="finding"><h3>{safe(finding.kind)} — '
            f"{safe(finding_range(finding))}</h3>"
            f"<p><strong>Confidence:</strong> {finding.confidence:.3f}; "
            f"<strong>sample coverage:</strong> {finding.sample_coverage:.1%}</p>"
            "<p><strong>Hypothesis:</strong> "
            f"{safe(display_value(finding.value_hypothesis, max_chars=resolved.value_chars))}</p>"
        )
        components, omitted_components = format_named_values(
            finding.score_components,
            limit=resolved.summary_items,
            max_chars=resolved.value_chars,
        )
        if components:
            parts.append("<h4>Score components</h4><ul>")
            parts.extend(f"<li>{safe(name)}: {safe(value)}</li>" for name, value in components)
            if omitted_components:
                parts.append(f"<li>{omitted_components} components omitted</li>")
            parts.append("</ul>")
        supporting, omitted_supporting = limited_items(
            finding.supporting_evidence, resolved.evidence_per_finding
        )
        parts.append("<h4>Supporting evidence</h4><ul>")
        parts.extend(
            f"<li>{safe(evidence_text(item, resolved.value_chars))}</li>" for item in supporting
        )
        if omitted_supporting:
            parts.append(f"<li>{omitted_supporting} evidence items omitted</li>")
        parts.append("</ul>")
        contradictions, omitted_contradictions = limited_items(
            finding.contradicting_evidence, resolved.evidence_per_finding
        )
        if contradictions or omitted_contradictions:
            parts.append("<h4>Contradicting evidence</h4><ul>")
            parts.extend(
                f"<li>{safe(evidence_text(item, resolved.value_chars))}</li>"
                for item in contradictions
            )
            if omitted_contradictions:
                parts.append(f"<li>{omitted_contradictions} contradictions omitted</li>")
            parts.append("</ul>")
        alternative_hypotheses, omitted_alternatives = limited_items(
            finding.alternative_hypotheses, resolved.alternatives_per_finding
        )
        if alternative_hypotheses or omitted_alternatives:
            parts.append("<h4>Alternative hypotheses</h4><ul>")
            parts.extend(
                f"<li>{safe(alternative.hypothesis)} ({alternative.confidence:.3f}): "
                f"{safe(alternative.reason)}</li>"
                for alternative in alternative_hypotheses
            )
            if omitted_alternatives:
                parts.append(f"<li>{omitted_alternatives} alternatives omitted</li>")
            parts.append("</ul>")
        if finding.warnings:
            parts.append("<h4>Finding warnings</h4><ul>")
            parts.extend(
                f"<li>{safe(item)}</li>" for item in finding.warnings[: resolved.summary_items]
            )
            parts.append("</ul>")
        parts.append("</article>")
    if omitted_findings:
        parts.append(f'<p class="muted">{omitted_findings} additional findings omitted.</p>')
    parts.append("</section>")

    parts.append('<section id="checksums"><h2>Checksum candidates and definitions</h2>')
    if spec is None or not spec.checksum_definitions:
        parts.append('<p class="empty">None declared.</p>')
    else:
        checksums, omitted_checksums = limited_items(
            spec.checksum_definitions, resolved.summary_items
        )
        parts.append(
            '<div class="scroll"><table><thead><tr><th>Name</th><th>Algorithm</th>'
            "<th>Field</th><th>Covered range</th><th>Parameters</th><th>Matches</th>"
            "<th>Failures</th><th>Confidence</th></tr></thead><tbody>"
        )
        for checksum in checksums:
            parameters = safe(display_value(checksum.parameters, max_chars=resolved.value_chars))
            parts.append(
                f"<tr><td>{safe(checksum.name)}</td><td>{safe(checksum.algorithm)}</td>"
                f"<td>{safe(checksum.field_name)}</td><td>{safe(checksum.covered_range)}</td>"
                f"<td>{parameters}</td><td>{checksum.matched_samples}</td>"
                f"<td>{checksum.failed_samples}</td><td>{checksum.confidence:.3f}</td></tr>"
            )
        parts.append("</tbody></table></div>")
        if omitted_checksums:
            parts.append(f'<p class="muted">{omitted_checksums} checksums omitted.</p>')
    parts.append("</section>")

    parts.append('<section id="compatibility"><h2>Generator compatibility</h2>')
    if spec is None or not spec.generator_compatibility:
        parts.append('<p class="empty">Not evaluated.</p>')
    else:
        parts.append("<ul>")
        for target, supported in sorted(spec.generator_compatibility.items()):
            badge = "certain" if supported else "no"
            label = "supported" if supported else "not supported"
            parts.append(f'<li>{safe(target)}: <span class="badge {badge}">{label}</span></li>')
        parts.append("</ul>")
    parts.append("</section>")

    parts.append('<section id="anomalies"><h2>Anomalies and outliers</h2>')
    anomalies, omitted_anomalies = limited_items(collect_anomalies(result), resolved.anomalies)
    if not anomalies:
        parts.append('<p class="empty">None reported.</p>')
    else:
        parts.append("<ul>")
        parts.extend(f"<li>{safe(item)}</li>" for item in anomalies)
        if omitted_anomalies:
            parts.append(f"<li>{omitted_anomalies} anomalies omitted</li>")
        parts.append("</ul>")
    parts.append("</section>")

    parts.append('<section id="limitations"><h2>Limitations and warnings</h2>')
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
        parts.append('<p class="empty">None reported.</p>')
    else:
        parts.append("<ul>")
        parts.extend(f"<li>{safe(item)}</li>" for item in visible)
        if omitted:
            parts.append(f"<li>{omitted} limitations or warnings omitted</li>")
        parts.append("</ul>")
    parts.append("</section>")

    parts.append('<section id="measurements"><h2>Run measurements</h2>')
    metrics, omitted_metrics = format_named_values(
        result.metrics, limit=resolved.summary_items, max_chars=resolved.value_chars
    )
    if not metrics:
        parts.append('<p class="empty">None reported.</p>')
    else:
        parts.append("<ul>")
        parts.extend(f"<li>{safe(name)}: {safe(value)}</li>" for name, value in metrics)
        if omitted_metrics:
            parts.append(f"<li>{omitted_metrics} measurements omitted</li>")
        parts.append("</ul>")
    parts.extend(
        (
            "</section>",
            "<footer>Generated locally by WireInfer. No remote assets or backend are "
            "required.</footer>",
            "</main></body></html>",
        )
    )
    return "\n".join(parts) + "\n"
