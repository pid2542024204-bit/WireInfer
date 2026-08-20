# Limitations and safe interpretation

Last updated: 2026-08-20

## Release-evidence state

The `0.1.0` implementation, local integrated gates, quantitative benchmark, coverage, built-artifact smoke test, and documentation checks are complete and recorded in `docs/PROGRESS.md`. The repository contains the required four-cell GitHub Actions workflow; the local ledger does not claim a hosted run that was not observed.

## Inference is not proof

Binary samples often admit several valid explanations. A two-byte value can be an integer, counter, length, flags, timestamp fragment, or random payload. Repetition can arise by chance. Correlation does not establish semantic meaning.

WireInfer therefore ranks hypotheses, exposes alternatives and contradictions, and retains unknown bytes. Confidence is an explainable heuristic score, not a calibrated probability or a guarantee. Human review, domain knowledge, additional diverse captures, and validation on held-out traffic remain necessary.

## Data requirements and bias

- Too few or nearly identical messages cannot reveal fields that never vary.
- Missing message types cannot be inferred.
- Capture ordering can be misleading; merged flows can disguise or invent counter patterns.
- Corruption, truncation, loss, retransmission, or timestamp errors reduce evidence.
- Highly regular payload data can accidentally resemble constants, text, counters, or short checksums.
- Samples used for inference are not independent validation data.

Use multiple operations, values, directions, flows, sizes, and held-out samples when authorized and practical.

## Supported protocol boundary

`v0.1.0` focuses on unencrypted, uncompressed formats with fixed-length framing or a stable header and conventional length field. It does not promise:

- encryption breaking, key recovery, credential extraction, or authentication bypass;
- arbitrary compression recognition;
- complete TCP application state-machine reconstruction;
- automatic deep or recursive TLV/nested structure recovery;
- bit-level semantic recovery beyond explicitly supported flags;
- floating-point, BCD, variable integers, custom text encodings, or proprietary time epochs without strong evidence;
- causality, physical units, or business names for numeric values.

Unsupported or weakly supported regions remain `payload` or `unknown`.

## Input-format limits

### Hex-lines and JSONL

Each record represents one message, so these formats cannot recover original stream boundaries that were lost before input. JSON numbers may lose timestamp precision if producers already rounded them. Syntax and configurable size/count limits are enforced.

### Raw binary

Framing search is finite: fixed lengths, 1–4 byte sync words, length fields near the front with widths 1/2/4 and common endian/length interpretations. Escaping/byte stuffing, interleaved channels, delimiter quoting, complex state-dependent lengths, or very long/noisy prefixes can fall outside the search.

### PCAP

PCAP support is classic PCAP with Ethernet (`DLT_EN10MB`), IPv4, UDP, and TCP. PCAPNG is explicitly rejected. IPv6, non-Ethernet link types, IP fragments, truncated datagrams, malformed transport headers, and unsupported protocols are skipped or rejected with warnings/errors.

Each non-empty UDP payload is a message sample. TCP is reconstructed independently for each direction: sequence-numbered segments are reordered, identical overlaps are deduplicated, and gaps, conflicting overlaps, or ambiguous wrap split the result into separate contiguous runs. Missing bytes are never invented. Each unresolved run is framed independently and the resulting samples retain source stream offsets, flow, direction, and TCP transport. If independent streams select different framing parameters, the shared spec uses the highest-ranked candidate and reports the disagreement.

This is not a full TCP stack: acknowledgements/window state, connection epochs, IP fragment reassembly, and application sessions are not recovered. WireInfer does not decrypt TLS or other protected payloads and never captures live traffic.

## Algorithmic limits

### Framing

Short streams can make several frame sizes score equally. A frequent payload sequence can look like a sync word. Corruption can cause a length walk to desynchronize. Multiple top candidates are intentionally retained.

### Clustering and alignment

Distance and representative clustering are heuristic. Gradual schema evolution can form arbitrary boundaries; rare true types can be labeled outliers; variable payload can dominate structural similarity. Pairwise alignment is quadratic in message length, so configured length/cell/sample budgets may reject or sample large data. The end-to-end pipeline shares one aggregate alignment-cell budget across groups; a later or oversized group can skip alignment with an explicit warning and then rely on absolute-offset/semantic boundary evidence.

### Field boundaries

Adjacent fields that always co-vary or never change cannot be reliably separated. Alignment gaps can reflect payload changes rather than schema boundaries. Byte-oriented inference may miss packed bitfields.

### Semantics

Low-cardinality integers can resemble enums; ordered integers can resemble counters; plausible epochs can occur by chance; printable random bytes can resemble text. WireInfer does not invent physical labels. Timestamp results remain candidates unless evidence is strong. Counter evidence follows supplied order after optional CLI filtering; it does not automatically partition every API input by flow.

Multi-byte numeric values are not decoded when both field and protocol byte order remain unresolved. An explicitly raw numeric hypothesis remains bytes; choosing an explicit numeric data type requests a known endian and can turn validation/generation into an error. This is conservative by design.

### Checksums

Search is limited to named 8/16-bit algorithms, bounded ranges, endian choices, and common parameters. Custom CRCs, nonstandard coverage, seeded/stateful checks, cryptographic MACs, checksums embedded away from searched regions, or algorithms wider than supported may not be found. Small checksums can match by chance, especially on few samples.

## Generator limits

Generators support declared ProtocolSpec subsets:

- Python output is the most expressive target but is still a passive bounded parser, not a session engine.
- Kaitai Struct cannot represent every dynamic or validation relationship in every supported compiler version.
- Wireshark Lua reassembly hints require an expressible known length and do not implement arbitrary application state.

Generation fails or warns on unsupported constructs; it must not silently flatten them. Generated source is a reviewable starting point, not a security audit. Run generated-parser tests on valid, truncated, malformed-length, and checksum-corrupt samples before deployment.

## Scale and resource limits

Input bytes, sample count, message size, total bytes, pair comparisons, alignment cells, representatives, checksum candidates, and report previews are bounded. Limits prevent accidental resource exhaustion, so a large valid capture may require deliberate configuration or representative preprocessing. Raising limits can increase CPU and memory substantially and does not guarantee better inference.

## Reports and specifications

HTML reports are local and self-contained but may summarize samples rather than embed them all. A report can contain authorized traffic-derived values; treat it and generated code according to the sensitivity of the input.

ProtocolSpec 1.0 loading is intentionally strict: unknown schema versions, duplicate or unknown members, malformed byte markers, unsafe expressions, and dangling references are rejected. No migration is provided in `0.1.0`. Dynamic layouts are checked against each sample; passing static validation does not prove that every possible runtime value preserves complete coverage.

Protocol fields with role `unknown` and explicit raw representations are preserved as bytes, but that alone does not make a spec forward-compatible with an evolving real protocol. Generators support different feature subsets and rerun capability checks on every spec.

## Safety and ethics

WireInfer only supports passive, authorized analysis. It does not provide live capture, device discovery, packet transmission, mutation, injection, exploitation, key recovery, authentication bypass, or product-specific attack logic. Users are responsible for ownership, authorization, privacy, contractual restrictions, export rules, and applicable law.

## No warranty of protocol correctness

The Apache License 2.0 provides the software on an “AS IS” basis. A successful parse or checksum match does not establish that a protocol interpretation is complete or safe for safety-critical, medical, industrial-control, financial, or security enforcement use.
