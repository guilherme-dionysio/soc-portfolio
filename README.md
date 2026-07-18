# SOC Portfolio

Hands-on security engineering work: static analysis audits, detection engineering (Sigma & Splunk), and incident response playbooks — built as part of my transition into Blue Team / SOC roles.

## About

This is my personal cybersecurity study portfolio, built while I transition into Blue Team / SOC roles. It documents real, hands-on work — audit findings, detection rules mapped to MITRE ATT&CK, and IR playbooks — rather than just theory.

Everything here reflects my own learning process, so it's a work in progress by nature. Feel free to use, adapt, or learn from any of it if it's useful to your own studies.

## Structure

```
├── reports/            # Static security audits (4-tool pipeline)
├── detections/
│   ├── sigma/           # Vendor-agnostic detection rules (Sigma format)
│   └── splunk/          # Splunk SPL detection queries
├── playbooks/           # Incident response playbooks
├── study-notes/         # Structured notes on attack techniques
├── tools/                # Audit automation scripts
├── docs/                 # Methodology
├── lab-setup/            # Lab environment documentation
└── evidence/              # Supporting evidence for findings
```

## Audit Methodology

Static analysis pipeline combining four scanners to cross-validate findings and reduce noise:

| Scanner    | Purpose                                       |
| ---------- | --------------------------------------------- |
| TruffleHog | Secret detection (verified vs unverified)     |
| Gitleaks   | Secret detection (pattern-based)              |
| Semgrep    | Static code analysis (SAST)                   |
| Trivy      | Dependency & container vulnerability scanning |

Every finding is manually triaged into one of four categories — **Confirmed**, **Investigate**, **Contextual**, or **Likely False Positive** — before being included in a report. See `docs/methodology.md` for the full process.

## Highlights

- **[Audit Reports](./reports)** — full findings, risk breakdown, and prioritized remediation for each target
- **[Detection Rules](./detections)** — Sigma rules with MITRE ATT&CK mapping (SSH brute force, suspicious PowerShell, web shell activity) plus Splunk SPL equivalents
- **[IR Playbooks](./playbooks)** — brute-force detection, phishing response, forensic triage basics
