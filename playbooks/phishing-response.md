
# Playbook: Phishing Response

**MITRE ATT&CK:** T1566 (Phishing) · T1566.001 (Spearphishing Attachment) · T1566.002 (Spearphishing Link)
**Severity:** Medium–Critical (depends on whether credentials or payloads were delivered)
**Detection sources:** `detections/splunk/phishing-indicators.spl` · `study-notes/phishing-social-engineering.md`

## Overview

Covers the response process from the moment a phishing email is reported or detected — whether by a user report, an email-gateway alert, or a proactive Splunk search over mail/proxy logs — through containment and user communication.

## Detection Sources

- **User reports** — the highest-volume and often fastest detection source; treat every report as valid until triaged, even if most turn out benign.
- **Splunk correlation** (`phishing-indicators.spl`) — searches mail and web-proxy logs for indicators such as newly registered lookalike domains, suspicious attachment types, and outbound requests to known phishing infrastructure.

## Triage Steps

1. **Isolate the sample** — retrieve the original email (headers included) without forwarding it in a way that re-triggers links/attachments. Use a sandboxed environment for any detonation.
2. **Analyze headers** — check `Return-Path`, `Received` chain, and `SPF`/`DKIM`/`DMARC` results for spoofing indicators.
3. **Analyze the payload:**
   - **Link-based:** resolve the URL in a sandboxed/isolated browser or via a URL reputation service — do not visit directly from a production endpoint.
   - **Attachment-based:** static analysis first (see `study-notes/malware-basic-static-analysis.md`) before any dynamic detonation.
4. **Determine blast radius** — search mail logs for the same sender/subject/attachment hash sent to other recipients in the organization.
5. **Check for engagement** — did any recipient click the link, enter credentials, or open the attachment? This determines whether the response is "block and educate" or "assume compromise."

## Containment

- Block the sender domain/IP and any malicious URLs at the email gateway / proxy level.
- Purge the message from all mailboxes it reached (not just the reporter's).
- If credentials were entered on a phishing page: force password reset and revoke active sessions immediately, treat as a confirmed compromise.
- If an attachment was executed: escalate to endpoint containment (isolate host, follow `playbooks/forensic-triage-basics.md`).

## Eradication & Recovery

- Rotate any credentials confirmed or suspected to be exposed.
- Confirm no persistence mechanism was established on affected endpoints (scheduled tasks, registry run keys, new local accounts).
- Restore affected mailboxes/endpoints from clean state if malware execution is confirmed.

## Communication

- Notify affected users directly — avoid organization-wide alerts that tip off the sender the campaign was detected, unless the scale requires broad containment messaging.
- Provide a short, specific description of what to look for (sender, subject line pattern) rather than generic "be careful with email" messaging.

## Lessons Learned / Hardening

- Track recurring lures/themes over time — attackers often reuse infrastructure and templates across campaigns.
- Feed confirmed malicious domains/hashes back into detection rules and any available threat-intel blocklists.

## References

- [MITRE ATT&amp;CK T1566](https://attack.mitre.org/techniques/T1566/)
- `study-notes/phishing-social-engineering.md`
