# Study Notes

Personal technical reference notes — vulnerability/threat classes, how
they're exploited, how to detect them, and how to mitigate them. Written in
English to double as interview prep for international SOC roles.

Unlike `playbooks/` (scenario-driven, "here's what to do when X happens"),
this folder is **knowledge-driven**: the mechanics behind each threat class,
independent of any single incident scenario.

## Index

| Note | Covers |
|---|---|
| [brute-force-credential-attacks.md](./brute-force-credential-attacks.md) | Brute force, password spraying, credential stuffing — detection (Splunk) and mitigation |
| [phishing-social-engineering.md](./phishing-social-engineering.md) | Phishing variants, BEC, AitM credential theft — detection (Splunk) and mitigation |
| [malware-basic-static-analysis.md](./malware-basic-static-analysis.md) | Static analysis workflow, tooling, malicious API indicators, SOC escalation path |

Each note follows the same structure: **What it is → How it's exploited →
Detection → Mitigation → MITRE ATT&CK mapping → References**, so any future
addition should match this format.

## A note on accuracy
Initial research drafts for these notes were generated with AI assistance
(Gemini) and reviewed/fact-checked against primary sources (attack.mitre.org,
NIST, CISA) before being finalized — technical IDs in particular (MITRE
ATT&CK sub-techniques, CVEs) are never trusted without verification.