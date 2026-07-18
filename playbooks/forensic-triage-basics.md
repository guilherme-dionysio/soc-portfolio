
# Playbook: Forensic Triage Basics

**MITRE ATT&CK:** Applicable across most tactics — this playbook is the general first-response procedure once a host is suspected compromised, regardless of initial vector.
**Severity:** High (assume compromise until ruled out)

## Overview

The first 15–30 minutes after a host is flagged as potentially compromised determine whether evidence survives and whether the incident stays contained. This playbook covers initial triage — not full disk forensics — with the goal of quickly answering: *is this real, how bad is it, and does it need to spread further before we can stop it?*

## Golden Rules

1. **Do not power off the machine** — this destroys volatile memory (RAM), which often holds the most useful evidence (running processes, network connections, decrypted artifacts, injected code).
2. **Isolate, don't disconnect blindly** — prefer network isolation (VLAN quarantine, EDR isolation feature) over pulling the cable, which can trigger anti-forensic behavior in some malware and definitely kills any live remote collection capability.
3. **Document as you go** — timestamps, commands run, and analyst notes. Chain of custody matters even in an internal-only investigation.

## Triage Steps

### 1. Establish scope

- What alerted (EDR, SIEM correlation, user report)?
- What's the suspected initial access vector (phishing, brute force, exposed service)?
- Is this host isolated, or does it have access to other high-value systems?

### 2. Volatile data collection (before anything else)

- Running processes and parent/child relationships (watch for `cmd.exe`/`powershell.exe` spawned from unexpected parents — see `detections/sigma/webshell-detection.yml` and `detections/sigma/suspicious-powershell.yml` for the patterns being watched for)
- Active network connections and listening ports
- Logged-in users and active sessions
- Loaded modules / DLLs on suspicious processes

### 3. Static evidence collection

- Relevant log sources (auth logs, web server logs, EDR telemetry) for the affected time window
- File system timestamps (MAC times) around the suspected compromise window
- Any dropped files or suspicious binaries — hash them before analysis (see `study-notes/malware-basic-static-analysis.md` for the static-analysis process before any dynamic detonation)

### 4. Build a timeline

- Correlate initial access → execution → persistence attempts → lateral movement indicators, in that order.
- Cross-reference against detection rules that already exist in this repo (`detections/`) — if the activity matches a known pattern, triage moves faster.

## Containment Decision

| Confidence                   | Action                                                                     |
| ---------------------------- | -------------------------------------------------------------------------- |
| Confirmed malicious activity | Isolate host immediately, preserve volatile data first if not already done |
| Suspicious but unconfirmed   | Increase monitoring, restrict outbound access, continue investigation      |
| Likely false positive        | Document reasoning, close out, feed back into detection tuning             |

## Lessons Learned / Hardening

- Every triage should end with a note on whether the *detection* worked as intended — slow detection is itself a finding worth fixing.
- False positives should be fed back into the relevant Sigma/Splunk rule's `falsepositives` field, not just dismissed.

## References

- `study-notes/malware-basic-static-analysis.md`
- `detections/sigma/` (all rules — cross-reference indicators found here)
