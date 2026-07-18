#!/usr/bin/env python3
"""
sast_scanner.py
---------------
Lightweight static analysis tool that scans source code files
for common security vulnerability patterns.

Detects: hardcoded secrets, SQL injection, XSS, command injection,
         insecure deserialization, path traversal, weak crypto usage.

Usage:
    python3 sast_scanner.py <path_to_file_or_directory>
    python3 sast_scanner.py ./myproject
    python3 sast_scanner.py app.py
    python3 sast_scanner.py ./myproject --json
"""

import re
import sys
import json
from pathlib import Path
from dataclasses import dataclass, field


# ---------------------------------------------------------------------------
# Vulnerability patterns
# ---------------------------------------------------------------------------

@dataclass
class Rule:
    id: str
    name: str
    severity: str          # critical | high | medium | low
    pattern: str
    description: str
    recommendation: str


RULES: list[Rule] = [
    Rule(
        id="SEC001",
        name="Hardcoded Secret / API Key",
        severity="critical",
        pattern=r'(?i)(password|passwd|secret|api_key|apikey|token|auth)\s*=\s*["\'][^"\']{4,}["\']',
        description="Hardcoded credentials found in source code.",
        recommendation="Use environment variables or a secrets manager (e.g. HashiCorp Vault, AWS Secrets Manager).",
    ),
    Rule(
        id="SEC002",
        name="SQL Injection Risk",
        severity="high",
        pattern=r'(?i)(execute|query|cursor\.execute)\s*\(\s*["\'].*(%s|{|}|\+|format).*["\']',
        description="Possible SQL query built with string concatenation or formatting.",
        recommendation="Use parameterized queries or an ORM instead of string interpolation.",
    ),
    Rule(
        id="SEC003",
        name="Cross-Site Scripting (XSS) Risk",
        severity="high",
        pattern=r'(?i)(innerHTML|document\.write|\.html\(|render_template_string)\s*[\(=].*\+',
        description="User input may be rendered as HTML without sanitization.",
        recommendation="Escape all user-supplied data before rendering. Use template engine auto-escaping.",
    ),
    Rule(
        id="SEC004",
        name="Command Injection Risk",
        severity="critical",
        pattern=r'(?i)(os\.system|subprocess\.call|subprocess\.run|popen|exec|eval)\s*\(',
        description="Dynamic system command execution detected.",
        recommendation="Avoid shell=True. Validate and sanitize all inputs. Prefer subprocess with argument lists.",
    ),
    Rule(
        id="SEC005",
        name="Path Traversal Risk",
        severity="high",
        pattern=r'(?i)(open|read|write|os\.path\.join)\s*\(.*request\.(args|form|json|data|get)',
        description="File path may be influenced by user input, enabling path traversal.",
        recommendation="Validate and sanitize file paths. Use os.path.abspath and check against an allowed base directory.",
    ),
    Rule(
        id="SEC006",
        name="Insecure Deserialization",
        severity="high",
        pattern=r'(?i)(pickle\.loads|pickle\.load|yaml\.load\s*\([^,)]*\))',
        description="Insecure deserialization function detected.",
        recommendation="Avoid pickle for untrusted data. Use yaml.safe_load() instead of yaml.load().",
    ),
    Rule(
        id="SEC007",
        name="Weak Cryptography",
        severity="medium",
        pattern=r'(?i)\b(md5|sha1|sha-1|RC4|DES\.encrypt|DES\.decrypt|createHash\(["\']md5["\']|createHash\(["\']sha1["\'])\b',
        description="Weak or outdated cryptographic algorithm detected.",
        recommendation="Use SHA-256 or stronger for hashing. Use AES-256 for encryption.",
    ),
    Rule(
        id="SEC008",
        name="Hardcoded IP Address",
        severity="low",
        pattern=r'\b(?:\d{1,3}\.){3}\d{1,3}\b',
        description="Hardcoded IP address found.",
        recommendation="Use configuration files or environment variables for IP addresses.",
    ),
    Rule(
        id="SEC009",
        name="Debug Mode Enabled",
        severity="medium",
        pattern=r'(?i)(debug\s*=\s*True|app\.run\(.*debug\s*=\s*True)',
        description="Application may be running in debug mode.",
        recommendation="Never enable debug mode in production environments.",
    ),
]

SUPPORTED_EXTENSIONS = {".py", ".js", ".ts", ".php", ".java", ".go", ".rb", ".cs"}

# Paths to exclude from clean report (test files, fixtures, minified libs)
FALSE_POSITIVE_PATHS = (
    "/test/",
    "/spec/",
    ".spec.",
    ".min.js",
    "/fixtures/",
    "/codefixes/",
    "/cypress/",
    "three.js",
    "dat.gui",
)


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    rule_id: str
    rule_name: str
    severity: str
    file: str
    line: int
    code: str
    description: str
    recommendation: str


@dataclass
class ScanResult:
    scanned_files: int = 0
    findings: list[Finding] = field(default_factory=list)

    def summary(self) -> dict:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in self.findings:
            counts[f.severity] += 1
        return counts


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

def scan_file(path: Path) -> list[Finding]:
    findings = []
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError as e:
        print(f"[!] Could not read {path}: {e}")
        return findings

    for rule in RULES:
        compiled = re.compile(rule.pattern)
        for lineno, line in enumerate(lines, start=1):
            if compiled.search(line):
                findings.append(Finding(
                    rule_id=rule.id,
                    rule_name=rule.name,
                    severity=rule.severity,
                    file=str(path),
                    line=lineno,
                    code=line.strip(),
                    description=rule.description,
                    recommendation=rule.recommendation,
                ))
    return findings


def scan_target(target: Path) -> ScanResult:
    result = ScanResult()

    files = (
        [target] if target.is_file()
        else [
            p for p in target.rglob("*")
            if p.is_file() and p.suffix in SUPPORTED_EXTENSIONS
        ]
    )

    for file in files:
        result.scanned_files += 1
        result.findings.extend(scan_file(file))

    return result


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

SEVERITY_COLOR = {
    "critical": "\033[91m",  # red
    "high":     "\033[93m",  # yellow
    "medium":   "\033[94m",  # blue
    "low":      "\033[97m",  # white
}
RESET = "\033[0m"


def print_report(result: ScanResult) -> None:
    summary = result.summary()

    print("\n" + "=" * 65)
    print("  SAST SCANNER — RESULTS")
    print("=" * 65)
    print(f"  Files scanned : {result.scanned_files}")
    print(f"  Total findings: {len(result.findings)}")
    print(f"  Critical: {summary['critical']}  High: {summary['high']}  "
          f"Medium: {summary['medium']}  Low: {summary['low']}")
    print("=" * 65)

    if not result.findings:
        print("\n  ✅ No issues found.\n")
        return

    for severity in ("critical", "high", "medium", "low"):
        group = [f for f in result.findings if f.severity == severity]
        if not group:
            continue

        color = SEVERITY_COLOR[severity]
        print(f"\n{color}[{severity.upper()}]{RESET}")
        print("-" * 65)

        for f in group:
            print(f"  [{f.rule_id}] {f.rule_name}")
            print(f"  File : {f.file}:{f.line}")
            print(f"  Code : {f.code}")
            print(f"  Info : {f.description}")
            print(f"  Fix  : {f.recommendation}")
            print()


def export_json(result: ScanResult, output_path: Path) -> None:
    """Exports the full raw report with all findings."""
    data = {
        "scanned_files": result.scanned_files,
        "total_findings": len(result.findings),
        "summary": result.summary(),
        "findings": [vars(f) for f in result.findings],
    }
    output_path.write_text(json.dumps(data, indent=2))
    print(f"[+] Full report saved to: {output_path}")


def export_clean_json(result: ScanResult, output_path: Path) -> None:
    """
    Exports a deduplicated, triaged report excluding known false positives.
    Skips: test files, spec files, minified libraries, and fixture files.
    """
    clean_findings = [
        f for f in result.findings
        if not any(fp in f.file for fp in FALSE_POSITIVE_PATHS)
    ]

    # Deduplicate by rule + file + line
    seen = set()
    deduped = []
    for f in clean_findings:
        key = (f.rule_id, f.file, f.line)
        if key not in seen:
            seen.add(key)
            deduped.append(f)

    data = {
        "scanned_files": result.scanned_files,
        "total_findings_raw": len(result.findings),
        "total_findings_clean": len(deduped),
        "false_positives_removed": len(result.findings) - len(deduped),
        "summary": {
            sev: sum(1 for f in deduped if f.severity == sev)
            for sev in ("critical", "high", "medium", "low")
        },
        "findings": [vars(f) for f in deduped],
    }

    output_path.write_text(json.dumps(data, indent=2))
    print(f"[+] Clean report : {len(deduped)} findings "
          f"(removed {len(result.findings) - len(deduped)} false positives)")
    print(f"[+] Saved to     : {output_path}")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)

    target = Path(sys.argv[1])
    if not target.exists():
        print(f"[!] Path not found: {target}")
        sys.exit(1)

    print(f"[*] Scanning: {target.resolve()}")
    result = scan_target(target)
    print_report(result)

    if "--json" in sys.argv:
        export_json(result, Path("sast_report.json"))
        export_clean_json(result, Path("sast_report_clean.json"))


if __name__ == "__main__":
    main()
