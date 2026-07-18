# Brute Force / Credential Attacks

## What it is
Credential attacks systematically target authentication mechanisms to gain
unauthorized access. They differ in execution, targeting, and stealth:

- **Brute Force (traditional):** high volume of password attempts against a
  single account. Easily triggers account lockout policies.
- **Password Spraying:** one common password tested across many accounts,
  low frequency per account, designed to stay under lockout thresholds.
- **Credential Stuffing:** automated testing of username/password pairs
  leaked from previous breaches, relying on password reuse across services.

## How it's exploited
1. **Reconnaissance** — enumerate valid usernames via OSINT (LinkedIn,
   corporate sites) or leaky login interfaces (e.g. O365 enumeration).
2. **Infrastructure setup** — proxy rotation (residential proxies, Tor, VPNs)
   to defeat IP-based rate limiting.
3. **Execution** — automated, multi-threaded authentication attempts, often
   with deliberate jitter/delay to bypass defenses.
4. **Post-exploitation** — capture session tokens/cookies for lateral
   movement or exfiltration.

**Common tooling:** Hydra, Medusa, Ncrack (network auth cracking); Burp Suite
Intruder (web app, Pitchfork/Battering Ram payloads); OpenBullet/SilverBullet
(credential stuffing automation); CrackMapExec/NetExec (internal AD spraying).

## Detection

**Log sources:**
- Windows Security: `EventID=4625` (failed logon), `EventID=4624` (success)
- Linux/Unix: `/var/log/auth.log` or `/var/log/secure`
- Cloud identity: Entra ID SigninLogs, Okta System Logs, AWS CloudTrail

**Splunk query:** see `detections/splunk/failed-logins.spl`

**Key indicator:** multiple failures from one source followed by a success
within a short window — for password spraying, flip the grouping to look for
one source hitting many distinct usernames (`dc(TargetUser)` high, low
attempts per user).

## Mitigation

| Type | Controls |
|---|---|
| **Preventive** | MFA (FIDO2/WebAuthn or number-matching push) on all entry points; progressive throttling instead of hard lockouts (avoids DoS); IP reputation/geo-blocking for known malicious hosts and Tor exits; breached-password denylists (e.g. HaveIBeenPwned API, Entra Password Protection) |
| **Detective** | UEBA for anomalous geolocation/device/impossible travel; continuous SIEM alerting for high-frequency failures and low-and-slow spraying patterns |
| **Responsive** | SOAR-automated IP isolation / session termination / forced password reset on confirmed compromise; revoke active OAuth tokens and sessions on escalation |

## MITRE ATT&CK mapping
**Tactics:** Credential Access (TA0006), Initial Access (TA0001)
**Technique:** Brute Force (T1110)

| Sub-technique | Name |
|---|---|
| T1110.001 | Password Guessing |
| T1110.002 | Password Cracking |
| T1110.003 | Password Spraying |
| T1110.004 | Credential Stuffing |

## References
- MITRE ATT&CK — [T1110 Brute Force](https://attack.mitre.org/techniques/T1110/)
- NIST SP 800-63B — Digital Identity Guidelines, Authentication and Lifecycle Management
- CISA Insights — Defending Against Password Spraying Attacks