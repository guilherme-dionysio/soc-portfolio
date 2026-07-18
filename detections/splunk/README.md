
# Splunk Detections

SPL (Search Processing Language) queries for use directly in Splunk, functionally equivalent to the vendor-agnostic rules in `../sigma/` — kept separate because SPL syntax and field names are Splunk-specific and don't translate 1:1 through automated Sigma conversion in every environment.

## Files

| Query                       | Detects                                                             | Sigma equivalent                 |
| --------------------------- | ------------------------------------------------------------------- | -------------------------------- |
| `failed-logins.spl`       | Repeated authentication failures from a single source (brute force) | `../sigma/ssh-brute-force.yml` |
| `phishing-indicators.spl` | Mail/proxy log indicators of phishing activity                      | —                               |

## Usage

These queries assume standard Splunk field extraction for auth and mail logs (`src_ip`, `user`, `sourcetype`). Adjust field names to match your environment's data model (e.g. Splunk Common Information Model) before deploying — field names will vary depending on the log source and any CIM normalization in place.

## Related

See `playbooks/brute-force-detection.md` and `playbooks/phishing-response.md` for the response process once one of these queries fires.
