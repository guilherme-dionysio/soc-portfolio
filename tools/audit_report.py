#!/usr/bin/env python3
"""
audit_report.py — Static analysis report generator with noise suppression.

Finding statuses:
  CONFIRMED   — Tool verified the finding (trufflehog Verified:True, CVEs from Trivy)
  LIKELY_FP   — Pattern matches known false positive signatures
  CONTEXTUAL  — Finding is real but expected for this codebase's architecture
  INVESTIGATE — Unverified, not suppressed, needs manual review
"""

import json
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# False-positive suppression rules
# ---------------------------------------------------------------------------

# Gitleaks: patterns in matched content that indicate FP
_GL_FP_CONTENT_PATTERNS = [
    re.compile(r"tokenizer\.ggml\.", re.I),
    re.compile(r"token_embd", re.I),
    re.compile(r"token_types?\.", re.I),
    re.compile(r"blk\.\d+\.", re.I),          # ggml tensor names
    re.compile(r"ze_intel_gpu\d+\.dll", re.I), # Intel OneAPI DLL name
]

# Gitleaks: file paths that are known-safe data files
_GL_FP_FILE_PATTERNS = [
    re.compile(r"/convert/testdata/", re.I),
    re.compile(r"\.json$", re.I),
    re.compile(r"gpu_windows\.go$", re.I),
    re.compile(r"gpu\.go$", re.I),
    re.compile(r"ggml_test\.go$", re.I),
]

# TruffleHog: content patterns that are documentation examples
_TH_FP_CONTENT_PATTERNS = [
    re.compile(r"username:password@host\.com", re.I),
    re.compile(r"example\.com", re.I),
]

# TruffleHog: paths that are stdlib/venv artifacts
_TH_FP_FILE_PATTERNS = [
    re.compile(r"site-packages/", re.I),
    re.compile(r"/venv/", re.I),
    re.compile(r"__pycache__", re.I),
    re.compile(r"\.pyc$", re.I),
]

# Semgrep rule IDs that are CONTEXTUAL (expected in CGO/systems code)
_SEMGREP_CONTEXTUAL_RULES = {
    "go.lang.security.audit.unsafe.use-of-unsafe-block",
}

# Semgrep rule IDs that are worth investigating
_SEMGREP_INVESTIGATE_RULES = {
    "go.lang.security.audit.crypto.math_random.math-random-used",
    "go.lang.security.audit.crypto.missing-ssl-minversion.missing-ssl-minversion",
    "go.lang.security.audit.crypto.use_of_weak_crypto.use-of-md5",
    "go.lang.security.audit.database.string-formatted-query.string-formatted-query",
    "go.lang.security.decompression_bomb.potential-dos-via-decompression-bomb",
    "go.lang.security.reverseproxy-director.reverseproxy-director",
    "go.lang.security.audit.net.use-tls.use-tls",
    "c.lang.security.use-after-free.use-after-free",
    "c.lang.security.insecure-use-string-copy-fn.insecure-use-string-copy-fn",
    "dockerfile.security.missing-user-entrypoint.missing-user-entrypoint",
    "dockerfile.security.missing-user.missing-user",
}


def _is_gitleaks_fp(item: dict) -> bool:
    match = item.get("Match", "")
    file_ = item.get("File", "")
    for p in _GL_FP_CONTENT_PATTERNS:
        if p.search(match):
            return True
    for p in _GL_FP_FILE_PATTERNS:
        if p.search(file_):
            return True
    return False


def _is_trufflehog_fp(item: dict) -> tuple[bool, bool]:
    """Returns (is_fp, is_verified)."""
    det = item.get("SourceMetadata", {}).get("Data", {})
    file_info = det.get("Git", det.get("Filesystem", {}))
    file_ = file_info.get("file", "")
    raw = item.get("Raw", "")
    verified = bool(item.get("Verified", False))

    for p in _TH_FP_FILE_PATTERNS:
        if p.search(file_):
            return True, verified
    for p in _TH_FP_CONTENT_PATTERNS:
        if p.search(raw):
            return True, verified
    return False, verified


# ---------------------------------------------------------------------------
# Parsers
# ---------------------------------------------------------------------------

STATUS_CONFIRMED  = "CONFIRMED"
STATUS_LIKELY_FP  = "LIKELY_FP"
STATUS_CONTEXTUAL = "CONTEXTUAL"
STATUS_INVESTIGATE = "INVESTIGATE"


def parse_gitleaks(data: Any) -> list[dict]:
    if not isinstance(data, list):
        return []
    findings = []
    for item in data:
        is_fp = _is_gitleaks_fp(item)
        status = STATUS_LIKELY_FP if is_fp else STATUS_INVESTIGATE
        match_raw = item.get("Match", "")
        findings.append({
            "tool": "gitleaks",
            "severity": "HIGH",
            "status": status,
            "title": item.get("RuleID", "Secret Detected"),
            "description": item.get("Description", ""),
            "file": item.get("File", ""),
            "line": item.get("StartLine", ""),
            "match": (match_raw[:80] + "...") if len(match_raw) > 80 else match_raw,
            "commit": item.get("Commit", "")[:8] if item.get("Commit") else "",
        })
    return findings


def parse_trufflehog(data: Any) -> list[dict]:
    if not isinstance(data, list):
        return []
    findings = []
    for item in data:
        is_fp, verified = _is_trufflehog_fp(item)
        if is_fp:
            status = STATUS_LIKELY_FP
        elif verified:
            status = STATUS_CONFIRMED
        else:
            status = STATUS_INVESTIGATE

        det = item.get("SourceMetadata", {}).get("Data", {})
        file_info = det.get("Git", det.get("Filesystem", {}))
        raw = item.get("Raw", "")
        findings.append({
            "tool": "trufflehog",
            "severity": "CRITICAL" if verified else "HIGH",
            "status": status,
            "title": item.get("DetectorName", "Secret Detected"),
            "description": f"Verified: {verified}",
            "file": file_info.get("file", ""),
            "line": file_info.get("line", ""),
            "match": (raw[:80] + "...") if len(raw) > 80 else raw,
            "commit": det.get("Git", {}).get("commit", "")[:8],
        })
    return findings


def parse_semgrep(data: Any) -> list[dict]:
    if not isinstance(data, dict):
        return []
    findings = []
    SEV_MAP = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}
    for item in data.get("results", []):
        meta = item.get("extra", {}).get("metadata", {})
        sev_raw = item.get("extra", {}).get("severity", "WARNING").upper()
        sev = SEV_MAP.get(sev_raw, sev_raw)
        rule_id = item.get("check_id", "")

        if rule_id in _SEMGREP_CONTEXTUAL_RULES:
            status = STATUS_CONTEXTUAL
        elif rule_id in _SEMGREP_INVESTIGATE_RULES:
            status = STATUS_INVESTIGATE
        else:
            status = STATUS_INVESTIGATE  # unknown rules: investigate

        findings.append({
            "tool": "semgrep",
            "severity": sev,
            "status": status,
            "title": rule_id.split(".")[-1].replace("-", " ").title(),
            "description": item.get("extra", {}).get("message", ""),
            "file": item.get("path", ""),
            "line": item.get("start", {}).get("line", ""),
            "match": item.get("extra", {}).get("lines", "")[:120],
            "rule_id": rule_id,
            "cwe": meta.get("cwe", []),
        })
    return findings


def parse_trivy(data: Any) -> list[dict]:
    if not isinstance(data, dict):
        return []
    findings = []
    for result in data.get("Results", []):
        target = result.get("Target", "")
        for vuln in result.get("Vulnerabilities", []):
            findings.append({
                "tool": "trivy",
                "severity": vuln.get("Severity", "UNKNOWN"),
                "status": STATUS_CONFIRMED,  # CVE database match = confirmed
                "title": vuln.get("VulnerabilityID", ""),
                "description": vuln.get("Title", vuln.get("Description", ""))[:200],
                "file": target,
                "line": "",
                "match": f"{vuln.get('PkgName','')} {vuln.get('InstalledVersion','')} → fix: {vuln.get('FixedVersion','no fix')}",
                "references": vuln.get("References", [])[:2],
                "rule_id": "",
                "commit": "",
            })
    return findings


# ---------------------------------------------------------------------------
# Deduplication
# ---------------------------------------------------------------------------

def deduplicate(findings: list[dict]) -> list[dict]:
    seen = set()
    out = []
    for f in findings:
        key = (f["tool"], f["title"], str(f.get("file", "")), str(f.get("line", "")))
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


# ---------------------------------------------------------------------------
# HTML generation
# ---------------------------------------------------------------------------

SEV_ORDER  = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
SEV_COLOR  = {"CRITICAL": "#ff4757", "HIGH": "#ff6b35", "MEDIUM": "#ffa502",
              "LOW": "#2ed573", "UNKNOWN": "#747d8c"}
SEV_BG     = {"CRITICAL": "#2d0a0a", "HIGH": "#2d1a0a", "MEDIUM": "#2d280a",
              "LOW": "#0a2d12", "UNKNOWN": "#1a1a2d"}

STATUS_META = {
    STATUS_CONFIRMED:   ("✅ CONFIRMED",   "#2ed573", "Verified finding — requires action"),
    STATUS_INVESTIGATE: ("🔍 INVESTIGATE", "#ffa502", "Unverified — manual review needed"),
    STATUS_CONTEXTUAL:  ("ℹ️ CONTEXTUAL",  "#58a6ff", "Expected for this codebase architecture"),
    STATUS_LIKELY_FP:   ("🚫 LIKELY FP",   "#747d8c", "Pattern matches known false positive"),
}


def _esc(s: str) -> str:
    return str(s).replace("&","&amp;").replace("<","&lt;").replace(">","&gt;").replace('"',"&quot;")


def finding_card(f: dict) -> str:
    sev = f.get("severity", "UNKNOWN")
    status = f.get("status", STATUS_INVESTIGATE)
    color = SEV_COLOR.get(sev, "#747d8c")
    bg    = SEV_BG.get(sev, "#1a1a2d")

    s_label, s_color, s_tip = STATUS_META.get(status, STATUS_META[STATUS_INVESTIGATE])

    # Dim FP and contextual cards
    opacity = "0.45" if status in (STATUS_LIKELY_FP, STATUS_CONTEXTUAL) else "1"

    match_html = ""
    if f.get("match"):
        match_html = f'<pre class="code-snippet">{_esc(f["match"])}</pre>'

    meta_parts = []
    if f.get("file"):
        line = f":{f['line']}" if f.get("line") else ""
        meta_parts.append(f'<span>📄 {_esc(str(f["file"]))}{line}</span>')
    if f.get("commit"):
        meta_parts.append(f'<span>🔀 {_esc(f["commit"])}</span>')
    if f.get("rule_id"):
        meta_parts.append(f'<span>🔖 {_esc(f["rule_id"])}</span>')

    refs_html = ""
    if f.get("references"):
        links = " ".join(f'<a href="{r}" target="_blank">↗</a>' for r in f["references"])
        refs_html = f'<div class="refs">References: {links}</div>'

    cwe_html = ""
    if f.get("cwe"):
        cwes = ", ".join(f.get("cwe", [])[:3]) if isinstance(f["cwe"], list) else str(f["cwe"])
        if cwes:
            cwe_html = f'<span class="tag">CWE: {_esc(cwes)}</span>'

    return f"""
<div class="finding-card" style="border-left:3px solid {color}; background:{bg}; opacity:{opacity}">
  <div class="finding-header">
    <span class="finding-title">{_esc(f.get("title",""))}</span>
    <div style="display:flex;gap:8px;align-items:center">
      <span class="status-badge" style="color:{s_color};border-color:{s_color}" title="{s_tip}">{s_label}</span>
      <span class="badge" style="background:{color}">{sev}</span>
    </div>
  </div>
  <div class="finding-meta">{'  '.join(meta_parts)}</div>
  <p class="finding-desc">{_esc(f.get("description",""))}</p>
  {cwe_html}
  {match_html}
  {refs_html}
</div>"""


def build_html(all_findings: list[dict], meta: dict) -> str:
    tools = ["gitleaks", "trufflehog", "semgrep", "trivy"]

    # Stats — split by status for accurate picture
    actionable = [f for f in all_findings
                  if f.get("status") in (STATUS_CONFIRMED, STATUS_INVESTIGATE)]
    noise      = [f for f in all_findings
                  if f.get("status") in (STATUS_LIKELY_FP, STATUS_CONTEXTUAL)]

    sev_counts = {s: 0 for s in SEV_ORDER}
    for f in actionable:
        sev_counts[f.get("severity","UNKNOWN")] = sev_counts.get(f.get("severity","UNKNOWN"),0) + 1

    risk_level = ("CRITICAL" if sev_counts["CRITICAL"] > 0 else
                  "HIGH"     if sev_counts["HIGH"] > 0 else
                  "MEDIUM"   if sev_counts["MEDIUM"] > 0 else
                  "LOW"      if sev_counts["LOW"] > 0 else "CLEAN")
    risk_color = SEV_COLOR.get(risk_level, "#2ed573")

    # Per-tool counts (actionable only for the main badge)
    tool_actionable = {t: sum(1 for f in actionable if f["tool"]==t) for t in tools}
    tool_noise      = {t: sum(1 for f in noise      if f["tool"]==t) for t in tools}
    tool_total      = {t: sum(1 for f in all_findings if f["tool"]==t) for t in tools}

    # --- Summary cards (actionable severity breakdown)
    summary_cards = ""
    for sev in ["CRITICAL","HIGH","MEDIUM","LOW"]:
        count = sev_counts.get(sev, 0)
        c = SEV_COLOR[sev]
        summary_cards += f"""
        <div class="summary-card" style="border-top:3px solid {c}">
          <div class="summary-count" style="color:{c}">{count}</div>
          <div class="summary-label">{sev}</div>
        </div>"""

    # --- Tool cards
    tool_cards = ""
    for tool in tools:
        a = tool_actionable[tool]
        n = tool_noise[tool]
        t = tool_total[tool]
        c = "#ff4757" if a > 0 else "#2ed573"
        noise_note = f'<div class="tool-noise">{n} suppressed</div>' if n > 0 else ""
        tool_cards += f"""
        <div class="tool-card">
          <div class="tool-name">{tool}</div>
          <div class="tool-count" style="color:{c}">{a}</div>
          <div class="tool-label">actionable</div>
          {noise_note}
        </div>"""

    # --- Tabs with filter buttons
    tabs_html = ""
    panels_html = ""
    for i, tool in enumerate(tools):
        tool_findings = sorted(
            [f for f in all_findings if f["tool"] == tool],
            key=lambda x: (
                0 if x.get("status") == STATUS_CONFIRMED  else
                1 if x.get("status") == STATUS_INVESTIGATE else
                2 if x.get("status") == STATUS_CONTEXTUAL  else 3,
                SEV_ORDER.get(x.get("severity","UNKNOWN"), 99)
            )
        )
        count_act = tool_actionable[tool]
        active = "active" if i == 0 else ""
        badge_color = "#ff4757" if count_act > 0 else "#2ed573"
        tabs_html += f"""
        <button class="tab-btn {active}" onclick="switchTab('{tool}')">
          {tool.upper()}
          <span class="tab-count" style="background:{badge_color}">{count_act}</span>
        </button>"""

        cards_html = ""
        if tool_findings:
            for f in tool_findings:
                cards_html += finding_card(f)
        else:
            cards_html = '<div class="empty-state">✅ No findings from this scanner</div>'

        panels_html += f"""
        <div id="tab-{tool}" class="tab-panel {active}">
          {cards_html}
        </div>"""

    # --- Status legend
    legend_html = ""
    for status, (label, color, tip) in STATUS_META.items():
        legend_html += f'<span class="legend-item" title="{tip}" style="border-color:{color};color:{color}">{label}</span>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Security Audit — {_esc(meta['repo'])}</title>
<style>
  :root {{
    --bg:#0d1117; --surface:#161b22; --surface2:#21262d;
    --border:#30363d; --text:#e6edf3; --muted:#8b949e; --accent:#58a6ff;
  }}
  *{{box-sizing:border-box;margin:0;padding:0}}
  body{{background:var(--bg);color:var(--text);font-family:'Segoe UI',system-ui,sans-serif;line-height:1.6}}
  .header{{background:var(--surface);border-bottom:1px solid var(--border);padding:24px 40px;display:flex;align-items:center;justify-content:space-between}}
  .header h1{{font-size:1.4rem;font-weight:600}}
  .header h1 span{{color:var(--accent)}}
  .risk-badge{{padding:6px 16px;border-radius:20px;font-weight:700;font-size:.85rem;background:{risk_color}22;color:{risk_color};border:1px solid {risk_color}}}
  .meta{{color:var(--muted);font-size:.85rem;margin-top:4px}}
  .container{{max-width:1200px;margin:0 auto;padding:32px 40px}}
  .summary-grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:16px;margin-bottom:32px}}
  .summary-card{{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:20px;text-align:center}}
  .summary-count{{font-size:2.5rem;font-weight:700}}
  .summary-label{{color:var(--muted);font-size:.8rem;text-transform:uppercase;letter-spacing:.05em;margin-top:4px}}
  .tool-grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:24px}}
  .tool-card{{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:16px;text-align:center}}
  .tool-name{{font-size:.8rem;text-transform:uppercase;color:var(--muted);letter-spacing:.05em}}
  .tool-count{{font-size:1.8rem;font-weight:700;margin:4px 0}}
  .tool-label{{font-size:.75rem;color:var(--muted)}}
  .tool-noise{{font-size:.7rem;color:#747d8c;margin-top:2px}}
  .legend{{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:24px}}
  .legend-item{{font-size:.75rem;padding:3px 10px;border-radius:12px;border:1px solid;font-weight:600}}
  .tabs{{display:flex;gap:4px;border-bottom:1px solid var(--border);margin-bottom:24px}}
  .tab-btn{{background:transparent;border:none;color:var(--muted);padding:10px 18px;cursor:pointer;font-size:.9rem;border-bottom:2px solid transparent;transition:all .2s;display:flex;align-items:center;gap:8px}}
  .tab-btn:hover{{color:var(--text)}}
  .tab-btn.active{{color:var(--accent);border-bottom-color:var(--accent)}}
  .tab-count{{padding:2px 8px;border-radius:12px;font-size:.75rem;font-weight:600}}
  .tab-panel{{display:none}}
  .tab-panel.active{{display:block}}
  .finding-card{{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:16px 20px;margin-bottom:12px;transition:opacity .2s}}
  .finding-header{{display:flex;justify-content:space-between;align-items:center;margin-bottom:8px}}
  .finding-title{{font-weight:600;font-size:.95rem}}
  .badge{{padding:3px 10px;border-radius:12px;font-size:.75rem;font-weight:700;color:#fff}}
  .status-badge{{padding:3px 10px;border-radius:12px;font-size:.72rem;font-weight:700;border:1px solid;background:transparent}}
  .finding-meta{{color:var(--muted);font-size:.8rem;margin-bottom:8px;display:flex;gap:16px;flex-wrap:wrap}}
  .finding-desc{{font-size:.875rem;color:var(--muted);margin-bottom:8px}}
  .tag{{display:inline-block;background:var(--surface2);border:1px solid var(--border);border-radius:4px;font-size:.72rem;padding:2px 6px;color:var(--muted);margin-bottom:6px}}
  .code-snippet{{background:#0d1117;border:1px solid var(--border);border-radius:6px;padding:10px 14px;font-size:.8rem;overflow-x:auto;font-family:'JetBrains Mono','Fira Code',monospace;color:#a5d6ff;margin-top:8px;white-space:pre-wrap;word-break:break-all}}
  .refs{{font-size:.8rem;color:var(--muted);margin-top:8px}}
  .refs a{{color:var(--accent);text-decoration:none}}
  .empty-state{{text-align:center;padding:48px;color:var(--muted);font-size:1rem}}
  .section-title{{font-size:1rem;font-weight:600;color:var(--muted);text-transform:uppercase;letter-spacing:.08em;margin-bottom:16px}}
  .noise-info{{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:16px 20px;margin-bottom:24px;font-size:.85rem;color:var(--muted)}}
  .noise-info strong{{color:var(--text)}}
  .filter-bar{{display:flex;gap:8px;margin-bottom:16px;flex-wrap:wrap}}
  .filter-btn{{background:transparent;border:1px solid var(--border);color:var(--muted);padding:4px 12px;border-radius:12px;cursor:pointer;font-size:.8rem;transition:all .2s}}
  .filter-btn:hover,.filter-btn.active{{border-color:var(--accent);color:var(--accent)}}
  @media(max-width:768px){{
    .summary-grid,.tool-grid{{grid-template-columns:repeat(2,1fr)}}
    .container{{padding:20px}}
  }}
</style>
</head>
<body>
<div class="header">
  <div>
    <h1>🔐 Security Audit — <span>{_esc(meta['repo'])}</span></h1>
    <div class="meta">{meta['timestamp']} · {len(actionable)} actionable / {len(all_findings)} total · {_esc(meta['target'])}</div>
  </div>
  <div class="risk-badge">RISK: {risk_level}</div>
</div>
<div class="container">

  <div class="noise-info">
    <strong>{len(all_findings)} raw findings</strong> from 4 scanners →
    <strong style="color:#2ed573">{len(actionable)} actionable</strong> after suppressing
    <strong>{len(noise)} noise findings</strong>
    ({sum(1 for f in noise if f["status"]==STATUS_LIKELY_FP)} likely false positives,
     {sum(1 for f in noise if f["status"]==STATUS_CONTEXTUAL)} contextual/expected patterns).
    Suppressed findings remain visible below at reduced opacity.
  </div>

  <div class="section-title">Severity Breakdown (Actionable Only)</div>
  <div class="summary-grid">{summary_cards}</div>

  <div class="section-title">By Scanner</div>
  <div class="tool-grid">{tool_cards}</div>

  <div class="section-title">Legend</div>
  <div class="legend">{legend_html}</div>

  <div class="section-title">Findings</div>
  <div class="tabs">{tabs_html}</div>

  <div class="filter-bar">
    <button class="filter-btn active" onclick="filterStatus(null, this)">All</button>
    <button class="filter-btn" onclick="filterStatus('CONFIRMED', this)">✅ Confirmed only</button>
    <button class="filter-btn" onclick="filterStatus('INVESTIGATE', this)">🔍 Investigate</button>
    <button class="filter-btn" onclick="filterStatus('hide-noise', this)">Hide noise</button>
  </div>

  {panels_html}
</div>
<script>
function switchTab(name) {{
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.getElementById('tab-' + name).classList.add('active');
  document.querySelectorAll('.tab-btn').forEach(b => {{
    if (b.textContent.trim().toLowerCase().startsWith(name)) b.classList.add('active');
  }});
}}
function filterStatus(status, btn) {{
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('.finding-card').forEach(card => {{
    const sb = card.querySelector('.status-badge');
    if (!sb) return;
    const cardStatus = sb.textContent.trim();
    if (!status) {{
      card.style.display = '';
    }} else if (status === 'hide-noise') {{
      const isNoise = cardStatus.includes('LIKELY FP') || cardStatus.includes('CONTEXTUAL');
      card.style.display = isNoise ? 'none' : '';
    }} else {{
      const matches = cardStatus.includes(status);
      card.style.display = matches ? '' : 'none';
    }}
  }});
}}
</script>
</body>
</html>"""


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    if len(sys.argv) < 2:
        print("Usage: audit_report.py <audit_output_dir>")
        sys.exit(1)
    out_dir = Path(sys.argv[1])
    if not out_dir.exists():
        print(f"Error: directory not found: {out_dir}", file=sys.stderr)
        sys.exit(1)

    all_findings: list[dict] = []
    loaders = [
        ("gitleaks.json",         parse_gitleaks),
        ("gitleaks_history.json", parse_gitleaks),
        ("trufflehog.json",       parse_trufflehog),
        ("semgrep.json",          parse_semgrep),
        ("trivy.json",            parse_trivy),
    ]
    for filename, parser in loaders:
        path = out_dir / filename
        if path.exists():
            try:
                with open(path) as f:
                    data = json.load(f)
                all_findings.extend(parser(data))
            except Exception as e:
                print(f"Warning: could not parse {filename}: {e}", file=sys.stderr)

    all_findings = deduplicate(all_findings)

    actionable_count = sum(1 for f in all_findings
                           if f.get("status") in (STATUS_CONFIRMED, STATUS_INVESTIGATE))

    dir_name = out_dir.name
    parts = dir_name.split("_", 2)
    repo_name = parts[2] if len(parts) >= 3 else dir_name
    meta = {
        "repo":      repo_name,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "target":    str(out_dir),
    }

    html = build_html(all_findings, meta)
    report_path = out_dir / "report.html"
    report_path.write_text(html, encoding="utf-8")

    print(f"Report:     {report_path}")
    print(f"Total raw:  {len(all_findings)}")
    print(f"Actionable: {actionable_count}")
    print(f"Suppressed: {len(all_findings) - actionable_count}")

if __name__ == "__main__":
    main()
