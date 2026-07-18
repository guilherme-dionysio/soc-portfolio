#!/usr/bin/env python3
"""
log_analyzer.py
---------------
Parses auth and web server logs to detect suspicious patterns
commonly investigated in SOC environments.

Detects: brute force attempts, port scanning, directory traversal,
         suspicious user agents, 4xx/5xx spikes, after-hours logins.

Supports: Linux auth.log, Apache/Nginx access logs

Usage:
    python3 log_analyzer.py --auth /var/log/auth.log
    python3 log_analyzer.py --web /var/log/nginx/access.log
    python3 log_analyzer.py --auth auth.log --web access.log --json
"""

import re
import sys
import json
import argparse
from pathlib import Path
from datetime import datetime
from collections import defaultdict
from dataclasses import dataclass, field


# ---------------------------------------------------------------------------
# Thresholds — tune these to your environment
# ---------------------------------------------------------------------------

BRUTE_FORCE_THRESHOLD   = 5    # failed logins from same IP within log window
SCAN_THRESHOLD          = 20   # distinct ports or 404s from same IP
ERROR_SPIKE_THRESHOLD   = 50   # total 4xx/5xx from same IP


# ---------------------------------------------------------------------------
# Patterns
# ---------------------------------------------------------------------------

# auth.log: "Failed password for root from 192.168.1.1 port 22"
AUTH_FAILED_RE = re.compile(
    r"(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>[\d:]+).*"
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)"
)

# auth.log: "Accepted password for user from 192.168.1.1 port 22"
AUTH_SUCCESS_RE = re.compile(
    r"(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>[\d:]+).*"
    r"Accepted \w+ for (?P<user>\S+) from (?P<ip>[\d.]+)"
)

# Apache/Nginx combined log format
WEB_LOG_RE = re.compile(
    r'(?P<ip>[\d.]+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+) \S+" (?P<status>\d+) (?P<size>\d+)'
    r'(?: "(?P<referer>[^"]*)" "(?P<agent>[^"]*)")?'
)

SUSPICIOUS_AGENTS = [
    "sqlmap", "nikto", "nmap", "masscan", "zgrab",
    "dirbuster", "gobuster", "wfuzz", "hydra", "curl/",
    "python-requests", "nuclei", "metasploit",
]

TRAVERSAL_PATTERNS = ["../", "..%2f", "%2e%2e", "etc/passwd", "etc/shadow"]

AFTER_HOURS = range(0, 6)  # midnight to 6am


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class Alert:
    category: str
    severity: str
    source_ip: str
    detail: str
    count: int = 1


@dataclass
class AnalysisResult:
    alerts: list[Alert] = field(default_factory=list)
    auth_stats: dict = field(default_factory=dict)
    web_stats: dict = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Auth log analysis
# ---------------------------------------------------------------------------

def analyze_auth_log(path: Path) -> tuple[list[Alert], dict]:
    alerts = []
    failed: dict[str, list[str]]   = defaultdict(list)   # ip -> [users]
    success: dict[str, list[str]]  = defaultdict(list)

    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError as e:
        print(f"[!] Cannot read {path}: {e}")
        return alerts, {}

    for line in lines:
        m = AUTH_FAILED_RE.search(line)
        if m:
            failed[m.group("ip")].append(m.group("user"))
            continue

        m = AUTH_SUCCESS_RE.search(line)
        if m:
            success[m.group("ip")].append(m.group("user"))

            # After-hours successful login
            try:
                hour = int(m.group("time").split(":")[0])
                if hour in AFTER_HOURS:
                    alerts.append(Alert(
                        category="After-Hours Login",
                        severity="medium",
                        source_ip=m.group("ip"),
                        detail=f"Successful login as '{m.group('user')}' at {m.group('time')}",
                    ))
            except (ValueError, IndexError):
                pass

    # Brute force detection
    for ip, users in failed.items():
        if len(users) >= BRUTE_FORCE_THRESHOLD:
            alerts.append(Alert(
                category="Brute Force Attack",
                severity="high",
                source_ip=ip,
                detail=f"{len(users)} failed login attempts targeting users: {', '.join(set(users))}",
                count=len(users),
            ))

    # Brute force → success (credential stuffing indicator)
    for ip in set(failed) & set(success):
        alerts.append(Alert(
            category="Brute Force Followed by Success",
            severity="critical",
            source_ip=ip,
            detail=f"IP had {len(failed[ip])} failures then logged in as: {', '.join(set(success[ip]))}",
        ))

    stats = {
        "total_failed_ips": len(failed),
        "total_failed_attempts": sum(len(v) for v in failed.values()),
        "total_success_ips": len(success),
    }

    return alerts, stats


# ---------------------------------------------------------------------------
# Web log analysis
# ---------------------------------------------------------------------------

def analyze_web_log(path: Path) -> tuple[list[Alert], dict]:
    alerts = []
    not_found: dict[str, int]   = defaultdict(int)   # ip -> 404 count
    errors: dict[str, int]      = defaultdict(int)   # ip -> 4xx/5xx count
    status_counts: dict[str, int] = defaultdict(int)

    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError as e:
        print(f"[!] Cannot read {path}: {e}")
        return alerts, {}

    for line in lines:
        m = WEB_LOG_RE.search(line)
        if not m:
            continue

        ip     = m.group("ip")
        path_  = m.group("path").lower()
        status = m.group("status")
        agent  = (m.group("agent") or "").lower()

        status_counts[status] += 1

        # Error tracking
        if status.startswith(("4", "5")):
            errors[ip] += 1
        if status == "404":
            not_found[ip] += 1

        # Directory traversal
        if any(p in path_ for p in TRAVERSAL_PATTERNS):
            alerts.append(Alert(
                category="Path Traversal Attempt",
                severity="high",
                source_ip=ip,
                detail=f"Suspicious path: {m.group('path')}",
            ))

        # Suspicious user agents (scanner tools)
        for tool in SUSPICIOUS_AGENTS:
            if tool in agent:
                alerts.append(Alert(
                    category="Scanner / Attack Tool Detected",
                    severity="high",
                    source_ip=ip,
                    detail=f"User-Agent matched '{tool}': {m.group('agent')}",
                ))
                break

    # Scanning behavior (many 404s)
    for ip, count in not_found.items():
        if count >= SCAN_THRESHOLD:
            alerts.append(Alert(
                category="Directory Scanning",
                severity="medium",
                source_ip=ip,
                detail=f"{count} requests returned 404 — likely directory brute-force",
                count=count,
            ))

    # Error spike
    for ip, count in errors.items():
        if count >= ERROR_SPIKE_THRESHOLD:
            alerts.append(Alert(
                category="Error Rate Spike",
                severity="medium",
                source_ip=ip,
                detail=f"{count} error responses (4xx/5xx) from this IP",
                count=count,
            ))

    stats = {
        "status_code_distribution": dict(status_counts),
        "top_error_ips": sorted(errors.items(), key=lambda x: x[1], reverse=True)[:5],
    }

    return alerts, stats


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

SEVERITY_COLOR = {
    "critical": "\033[91m",
    "high":     "\033[93m",
    "medium":   "\033[94m",
    "low":      "\033[97m",
}
RESET = "\033[0m"


def print_report(result: AnalysisResult) -> None:
    summary = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for a in result.alerts:
        summary[a.severity] += 1

    print("\n" + "=" * 65)
    print("  LOG ANALYZER — RESULTS")
    print("=" * 65)
    print(f"  Total alerts : {len(result.alerts)}")
    print(f"  Critical: {summary['critical']}  High: {summary['high']}  "
          f"Medium: {summary['medium']}  Low: {summary['low']}")

    if result.auth_stats:
        print(f"\n  Auth Stats:")
        for k, v in result.auth_stats.items():
            print(f"    {k}: {v}")

    if result.web_stats:
        print(f"\n  Web Stats:")
        dist = result.web_stats.get("status_code_distribution", {})
        for code, count in sorted(dist.items()):
            print(f"    HTTP {code}: {count}")

    print("=" * 65)

    if not result.alerts:
        print("\n  ✅ No suspicious activity detected.\n")
        return

    for severity in ("critical", "high", "medium", "low"):
        group = [a for a in result.alerts if a.severity == severity]
        if not group:
            continue

        color = SEVERITY_COLOR[severity]
        print(f"\n{color}[{severity.upper()}]{RESET}")
        print("-" * 65)

        # Deduplicate by category + ip
        seen = set()
        for a in group:
            key = (a.category, a.source_ip)
            if key in seen:
                continue
            seen.add(key)
            print(f"  [{a.category}]")
            print(f"  Source IP : {a.source_ip}")
            print(f"  Detail    : {a.detail}")
            print()


def export_json(result: AnalysisResult, output_path: Path) -> None:
    data = {
        "total_alerts": len(result.alerts),
        "auth_stats": result.auth_stats,
        "web_stats": result.web_stats,
        "alerts": [vars(a) for a in result.alerts],
    }
    output_path.write_text(json.dumps(data, indent=2))
    print(f"[+] JSON report saved to: {output_path}")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="SOC Log Analyzer — detects suspicious patterns in auth and web logs"
    )
    parser.add_argument("--auth", type=Path, help="Path to auth.log file")
    parser.add_argument("--web",  type=Path, help="Path to Apache/Nginx access log")
    parser.add_argument("--json", action="store_true", help="Export results to JSON")
    args = parser.parse_args()

    if not args.auth and not args.web:
        parser.print_help()
        sys.exit(1)

    result = AnalysisResult()

    if args.auth:
        print(f"[*] Analyzing auth log: {args.auth}")
        alerts, stats = analyze_auth_log(args.auth)
        result.alerts.extend(alerts)
        result.auth_stats = stats

    if args.web:
        print(f"[*] Analyzing web log: {args.web}")
        alerts, stats = analyze_web_log(args.web)
        result.alerts.extend(alerts)
        result.web_stats = stats

    print_report(result)

    if args.json:
        export_json(result, Path("log_analysis_report.json"))


if __name__ == "__main__":
    main()
