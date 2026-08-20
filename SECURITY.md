# Security policy

## Supported versions

The `0.1.x` line and the development branch receive security fixes. Final release-gate evidence for the current `0.1.0` tree is recorded in `docs/PROGRESS.md`; this policy describes the implemented security boundary and does not claim an unobserved hosted release.

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |
| Development branch | Yes |
| `< 0.1` | No |

## Reporting a vulnerability

Please do not post exploit details, sensitive captures, credentials, or identifying traffic in a public issue.

Use the repository host's private vulnerability-reporting feature if it is enabled. If no private channel is shown, open a minimal public issue that contains no sensitive technical detail and asks the maintainers to establish a private channel. Include full reproduction details only after that channel is confirmed.

A useful private report contains:

- the affected version, commit, platform, and Python version;
- the input format and smallest synthetic or redacted reproducer;
- expected and observed behavior;
- security impact and whether the issue is reachable through CLI, library, report, spec, or generated code;
- relevant stack traces with local paths, tokens, captures, and identities removed;
- any suggested mitigation.

Do not send real confidential traffic when a synthetic reproducer can demonstrate the issue. Maintainers will acknowledge and triage reports as capacity permits; the project does not promise a response or disclosure SLA.

## Intended security boundary

WireInfer is a passive offline analysis tool. It is designed to:

- read only local files explicitly supplied by the user;
- parse bytes and JSON as data without executing them;
- reject duplicate/unknown ProtocolSpec members and unsupported schema versions;
- interpret only the documented bounded expression grammar, never `eval` or `exec`;
- enforce configurable input, sample, alignment, comparison, search, and report limits;
- create outputs only at an explicit path and refuse overwrite by default;
- escape untrusted content in HTML, Markdown, Python, YAML, and Lua contexts;
- generate parsers with bounds checks and optional validation;
- preserve unknown bytes rather than guessing them away.

WireInfer does not live-capture, open device/network connections, transmit or mutate packets, discover targets, bypass authentication, recover keys or credentials, generate exploits, or contain product-specific attack logic. Generated parsers are passive parsers and validators.

Classic PCAP support is limited to offline Ethernet/IPv4 UDP and TCP. It does not open a capture interface. UDP payloads are retained as messages; TCP is reconstructed independently per direction and split at gaps or conflicting overlaps. Missing bytes are never invented. PCAPNG, IPv6, non-Ethernet link types, and IP-fragment reassembly are outside the `0.1.0` parser boundary.

## Threat model

Input files and ProtocolSpec files may be malformed or adversarial. Relevant risks include:

- excessive memory/CPU through huge records, quadratic alignment, candidate explosion, or checksum search;
- parser crashes or integer/offset mistakes on truncated frames;
- path traversal or accidental overwrite through names and output paths;
- injection into self-contained HTML or generated Python/YAML/Lua;
- unsafe dynamic expression evaluation or deserialization;
- silent numeric reinterpretation when byte order is unresolved;
- local-data disclosure in reports, errors, logs, fixtures, or CI artifacts;
- incorrect generated parsers caused by ambiguous inference.

Security fixes should preserve early size checks, bounded algorithms, strict versioned deserialization, restricted declarative expressions, context-aware escaping, non-destructive output policy, typed errors, complete unknown-byte coverage, conservative unknown-endian handling, and explicit generator capability checks.

## Operational guidance

- Analyze only traffic you own or are explicitly authorized to inspect.
- Work on copies and keep sensitive inputs/output outside public repositories.
- Use restrictive filesystem permissions appropriate to the data.
- Review findings and generated code before using them in another system.
- Validate on held-out samples and enable checksum checks where appropriate.
- Treat explicitly numeric multi-byte fields with unknown endian as unresolved; use an explicit raw representation when byte preservation is intended.
- Do not raise resource limits on an untrusted file without an isolated environment and monitoring.
- Treat reports and generated code as sensitive if their source traffic is sensitive.

WireInfer is not a sandbox. Although it must never execute input content, run untrusted analysis with ordinary OS isolation and least privilege.

## Out-of-scope reports

Requests to add unauthorized interception, active probing, injection, exploitation, credential extraction, authentication bypass, decryption/key recovery, or evasion are outside the project. Incorrect inference without a security consequence is normally a correctness issue, but it is still valuable when accompanied by an authorized synthetic reproducer.

## Dependencies and releases

The runtime is standard-library-first. Development and build dependencies are not imported by installed runtime paths. Dependency additions require provenance, license, maintenance, and security review. Release artifacts must be built by documented commands, tested after installation, and accompanied by an accurate changelog; no private input data belongs in an artifact.
