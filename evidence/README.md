
# Evidence

Supporting material for findings documented in `reports/` and detection rules in `detections/` — screenshots, sanitized log excerpts, and scanner output referenced by finding ID (e.g. `F-03`) where a report benefits from visual or raw-log confirmation beyond the written description.

## Guidelines for anything added here

- **No real secrets, ever** — even for intentionally vulnerable/test targets, redact or truncate any value that resembles a credential, token, or key before committing.
- **Reference the finding ID** — name files so they map back to the report they support, e.g. `juice-shop-f03-sqli-request.png`, `test-keys-f02-canary-verification.txt`.
- **Sanitize before committing** — strip hostnames, internal IPs, or any identifying detail not relevant to the finding itself.

This folder currently has no evidence files committed yet — it exists as the designated location for future audits where raw output adds value beyond the written report.
