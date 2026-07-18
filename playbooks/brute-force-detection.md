
# Playbook: Brute Force Detection & Response

**MITRE ATT&CK:** T1110.001 (Password Guessing) · T1110.003 (Password Spraying)
**Severity:** Medium–High (depends on target account privilege)
**Detection sources:** `detections/sigma/ssh-brute-force.yml` · `detections/splunk/failed-logins.spl`

## Overview

Detects repeated authentication failures from a single source against SSH (or other exposed auth services), consistent with a brute-force or credential-stuffing attempt. The detection logic flags more than 5 failed attempts from the same source IP within a 1-minute window.

## Detection Logic

- **Sigma rule** matches `sshd` log entries containing `Failed password`, `Invalid user`, or `authentication failure`, correlated by `src_ip`.
- **Splunk equivalent** (`failed-logins.spl`) runs the same correlation directly against ingested auth logs for environments using Splunk as the SIEM.
- Threshold: `count() by src_ip > 5` within `timeframe: 1m`. Tunable — high-traffic environments may need a higher threshold or a longer window to reduce noise.

## Triage Steps

1. **Confirm the alert is not a known false positive** — check the source IP against:
   - Internal vulnerability scanners / monitoring tools with scheduled auth checks
   - Known misconfigured automation scripts (see `falsepositives` field in the Sigma rule)
2. **Identify the target account(s)** — is it a single user or spray across multiple usernames? Spray patterns (T1110.003) indicate a more deliberate, distributed attack.
3. **Check for a successful login following the failures** — this is the highest-priority pivot. A burst of failures followed by one success is the strongest signal of a successful brute-force compromise.
4. **Geolocate / reputation-check the source IP** — internal IP suggests lateral movement or a misconfigured host; external IP suggests opportunistic scanning or targeted attack.

## Containment

- If no successful login followed: block the source IP at the firewall/WAF level, monitor for retry from adjacent IPs (rotation is common).
- If a successful login followed: escalate immediately — treat the account as compromised (see `playbooks/forensic-triage-basics.md`), force password reset, and revoke active sessions/tokens for that account.

## Eradication & Recovery

- Reset credentials for any targeted account with a subsequent successful login.
- Enforce or verify MFA is enabled on the affected account and, ideally, service-wide.
- If SSH is exposed to the internet, evaluate moving to key-based auth only and/or restricting access via bastion host / VPN.

## Lessons Learned / Hardening

- Rate-limit or fail2ban-style lockout on repeated auth failures reduces the window for successful brute force.
- Alert on the *first* successful login after a failure burst — this is a higher-fidelity signal than the failure count alone.

## References

- [MITRE ATT&amp;CK T1110.001](https://attack.mitre.org/techniques/T1110/001/)
- [MITRE ATT&amp;CK T1110.003](https://attack.mitre.org/techniques/T1110/003/)
- `study-notes/brute-force-credential-attacks.md`
