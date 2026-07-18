# Phishing & Social Engineering

## What it is
Social engineering weaponizes human psychology to manipulate targets into
revealing information, executing actions, or running payloads. Phishing is
the dominant initial access vector across modern threat landscapes.

**Variants:**
- **Bulk/Mass Phishing** — untargeted, high-volume, relies on trapping a
  small fraction of indiscriminate victims.
- **Spear Phishing** — targeted at a specific individual/org, built on OSINT
  for credibility.
- **Whaling** — spear phishing aimed at executives (CEO/CFO/board), targets
  high-privilege access or large financial transfers.
- **Vishing** — voice-based, often impersonating IT support or authorities
  to extract MFA codes/OTPs.
- **Smishing** — SMS/messaging-app delivery, exploits weaker mobile security
  tooling and higher inherent trust.
- **Business Email Compromise (BEC)** — spoofed/compromised corporate
  accounts used for financial fraud or data theft; frequently text-only,
  no malware or links involved.

## How it's exploited

`OSINT & Pretexting → Infrastructure Setup → Delivery & Bypass → Post-Click Execution`

1. **Pretexting** — profiling via LinkedIn, corporate filings, breach data
   to build a believable scenario (e.g. fake IT migration, HR policy update).
2. **Infrastructure setup** — typosquatting/combosquatting/IDN homograph
   domains; correctly configured SPF/DKIM/DMARC on attacker domains for
   deliverability; hijacked legacy servers or purchased compromised
   accounts to inherit domain reputation.
3. **Delivery** — abusing trusted cloud hosting (SharePoint, OneDrive,
   Google Drive) for payloads; HTML smuggling (client-side JS blob
   assembly); conditional redirectors that show sandboxes benign content
   while serving the real page to targets.
4. **Post-click execution** — credential harvesting via replica login pages;
   **Adversary-in-the-Middle (AitM)** reverse proxies that capture both
   credentials and active session cookies, defeating standard MFA; malware
   execution via macros, malicious PDFs, LNK files, or ISO/VHD containers
   triggering `cmd.exe` / `powershell.exe` / `wscript.exe`.

**Tooling (defensive awareness):** GoPhish (legitimate red-team/awareness
campaigns), Evilginx2/3 (AitM reverse proxy, session token capture),
Modlishka/Muraena (alternative AitM engines), King Phisher (campaign
simulation toolkit).

## Detection

**Log/data sources:**
- Email gateway (SEG): Proofpoint, Mimecast, Defender for O365, Cisco
  IronPort — sender, recipient, subject, attachment_hash, spf_result,
  dkim_result
- Proxy/DNS: Zscaler, Palo Alto, CoreDNS, InfoBlox — url, domain, domain_age
- EDR process telemetry: CrowdStrike, Defender for Endpoint, SentinelOne —
  parent_process_name, process_name, command_line

**Splunk query:** see `detections/splunk/phishing-indicators.spl`

## Mitigation

| Type | Controls |
|---|---|
| **Preventive** | Strict DMARC (`p=reject`) + SPF/DKIM enforcement; phishing-resistant MFA (FIDO2/WebAuthn, Windows Hello for Business) to neutralize AitM token theft; block/flag domains registered <30 days; Content Disarm & Reconstruction (CDR) on attachments |
| **Detective** | Monitor for silent inbox-rule creation (auto-forward to external, auto-delete) as a BEC indicator; continuous lookalike-domain/certificate monitoring; NLP-based impersonation detection (urgency, executive spoofing patterns) |
| **Responsive** | API-driven cluster purge of identical phishing messages (Graph API/Workspace API); instant session/token revocation if AitM credential theft confirmed; automated EDR host isolation on suspicious post-click execution |

## MITRE ATT&CK mapping

**Technique — Phishing (T1566)** — Tactic: Initial Access (TA0001)

| Sub-technique | Name |
|---|---|
| T1566.001 | Spearphishing Attachment |
| T1566.002 | Spearphishing Link |
| T1566.003 | Spearphishing via Service |
| T1566.004 | Spearphishing Voice *(covers vishing)* |

**Reconnaissance (TA0043) — Gather Victim Identity Information (T1589)**
| T1589.001 | Credentials |
| T1589.002 | Email Addresses |

**Resource Development (TA0042)**
| T1585.002 | Establish Accounts: Email Accounts |
| T1586.002 | Compromise Accounts: Email Accounts |
| T1583.001 | Acquire Infrastructure: Domains |

## References
- MITRE ATT&CK — [T1566 Phishing](https://attack.mitre.org/techniques/T1566/)
- CISA — Capacity Enhancement Guide: Preventing and Mitigating BEC
- NIST SP 800-177 — Trustworthy Email Technical Guidance (SPF/DKIM/DMARC)