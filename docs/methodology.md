
# Audit Methodology

This document describes the process used to produce the reports in `reports/`.

## Pipeline

Four scanners are run in parallel against each target, each covering a different class of finding:

| Scanner    | Category                  | What it catches                                                    |
| ---------- | ------------------------- | ------------------------------------------------------------------ |
| TruffleHog | Secrets                   | Verified vs. unverified credential leaks in git history and source |
| Gitleaks   | Secrets                   | Pattern-based secret detection across the codebase                 |
| Semgrep    | SAST                      | Insecure code patterns (injection, weak crypto, misconfiguration)  |
| Trivy      | Dependencies / containers | Known CVEs in dependencies, container misconfigurations            |

Running all four in parallel, rather than relying on a single tool, exists specifically to cross-validate findings — a real secret flagged by only one scanner is treated with more scrutiny than one confirmed by two independent tools with different detection logic.

## Triage Classification

Every raw finding is manually reviewed and classified into one of four categories before being written into a report. Automated scanners produce a large amount of noise, especially secret detectors on codebases with test fixtures, vendored dependencies, or minified JS — the classification step is where actual analysis happens.

- **Confirmed** — verified as a real, exploitable issue (e.g., an active credential, a reachable injection point).
- **Investigate** — plausible and worth flagging, but requires more context to confirm exploitability (e.g., a code pattern that's only dangerous if the input is externally controlled).
- **Contextual** — technically matches the rule but is expected/intentional given the target (e.g., an SSH brute-force training rig where failed logins are the point).
- **Likely False Positive** — matches the scanner's pattern but is not a real issue (test fixtures, lock-file hashes, vendored library docstrings).

Only **Confirmed** and **Investigate** findings carry real weight in a report's risk summary; **Contextual** and **Likely False Positive** findings are documented for transparency (so the noise rate is visible) but excluded from the risk breakdown.

## Severity Assignment

Severity combines the scanner's own rating (when available, e.g., a CVE's CVSS-derived severity) with manual context specific to the target — the same vulnerability class can be Critical in one codebase and Low in another depending on what surface it's reachable from. Where a CVE exists, it's cited directly; where the finding is original (not covered by an existing CVE), that's stated explicitly in the report rather than implied.

## Reporting

Each report follows the same structure: per-finding detail (type, scanner, file/line, status, risk), followed by a summary table with total findings, false-positive rate, and a prioritized (P0–P3) remediation list. Consistency across reports is intentional — it makes the noise-reduction rate and finding severity comparable across different targets.

## Scope Limitations

This methodology covers **static analysis only**. No dynamic testing, live exploitation, or runtime behavior analysis is performed. Findings marked "Confirmed" are confirmed via code-level review, not via proof-of-concept exploitation against a running instance — reports state this explicitly and recommend dynamic validation before treating any finding as fully proven in a production context.
