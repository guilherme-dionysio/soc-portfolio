#!/usr/bin/env bash
# set -euo pipefail removido — controlamos erros manualmente por função

TARGET="${1:-.}"
TARGET="$(realpath "$TARGET")"
REPO_NAME="$(basename "$TARGET")"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
OUT_DIR="$HOME/audit_results/${TIMESTAMP}_${REPO_NAME}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'
CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'

log()     { echo -e "${CYAN}[audit]${RESET} $*"; }
success() { echo -e "${GREEN}[✔]${RESET} $*"; }
warn()    { echo -e "${YELLOW}[⚠]${RESET} $*"; }
header()  { echo -e "\n${BOLD}${CYAN}══════════════════════════════════════${RESET}"; \
            echo -e "${BOLD}${CYAN}  $*${RESET}"; \
            echo -e "${BOLD}${CYAN}══════════════════════════════════════${RESET}"; }

tool_available() { command -v "$1" &>/dev/null; }

LANG_PYTHON=0; LANG_JS=0; LANG_GO=0; LANG_JAVA=0
LANG_PYTHON_DEPS=0; LANG_NODE_DEPS=0; LANG_GO_DEPS=0
LANG_RUBY_DEPS=0; LANG_JAVA_DEPS=0

detect_languages() {
  local dir="$1"
  [[ -n "$(find "$dir" -name "*.py" -not -path "*/.git/*" 2>/dev/null | head -1)" ]]        && LANG_PYTHON=1
  [[ -n "$(find "$dir" \( -name "*.js" -o -name "*.ts" \) -not -path "*/.git/*" 2>/dev/null | head -1)" ]] && LANG_JS=1
  [[ -n "$(find "$dir" -name "*.go" -not -path "*/.git/*" 2>/dev/null | head -1)" ]]        && LANG_GO=1
  [[ -n "$(find "$dir" -name "*.java" -not -path "*/.git/*" 2>/dev/null | head -1)" ]]      && LANG_JAVA=1
  [[ -f "$dir/requirements.txt" || -f "$dir/Pipfile" || -f "$dir/pyproject.toml" ]]         && LANG_PYTHON_DEPS=1
  [[ -f "$dir/package.json" ]]   && LANG_NODE_DEPS=1
  [[ -f "$dir/go.mod" ]]         && LANG_GO_DEPS=1
  [[ -f "$dir/Gemfile" ]]        && LANG_RUBY_DEPS=1
  [[ -f "$dir/pom.xml" || -f "$dir/build.gradle" ]] && LANG_JAVA_DEPS=1

  local detected=""
  [[ $LANG_PYTHON -eq 1 ]] && detected+="python "
  [[ $LANG_JS     -eq 1 ]] && detected+="javascript "
  [[ $LANG_GO     -eq 1 ]] && detected+="go "
  [[ $LANG_JAVA   -eq 1 ]] && detected+="java "
  [[ -n "$detected" ]] && log "Detected: $detected"
}

run_gitleaks() {
  local outfile="$OUT_DIR/gitleaks.json"
  log "Running gitleaks..."
  if ! tool_available gitleaks; then
    warn "gitleaks not found — skipping"
    echo '[]' > "$outfile"; return 0
  fi
  gitleaks detect --source "$TARGET" --report-format json --report-path "$outfile" \
    --exit-code 0 --no-git 2>/dev/null || true
  if [[ -d "$TARGET/.git" ]]; then
    gitleaks detect --source "$TARGET" --report-format json \
      --report-path "${OUT_DIR}/gitleaks_history.json" --exit-code 0 2>/dev/null || true
  fi
  local count
  count=$(python3 -c "import json; d=json.load(open('$outfile')); print(len(d) if isinstance(d,list) else 0)" 2>/dev/null || echo "?")
  [[ "$count" == "0" ]] && success "gitleaks: no secrets found" || warn "gitleaks: ${count} finding(s)"
  return 0
}

run_trufflehog() {
  local outfile="$OUT_DIR/trufflehog.json"
  log "Running trufflehog..."
  if ! tool_available trufflehog; then
    warn "trufflehog not found — skipping"
    echo '[]' > "$outfile"; return 0
  fi
  trufflehog git "file://$TARGET" --json --no-update 2>/dev/null \
    | python3 -c "
import sys, json
results = []
for l in sys.stdin:
    l = l.strip()
    if l:
        try: results.append(json.loads(l))
        except: pass
print(json.dumps(results, indent=2))
" > "$outfile" 2>/dev/null || echo '[]' > "$outfile"
  local count
  count=$(python3 -c "import json; d=json.load(open('$outfile')); print(len(d))" 2>/dev/null || echo "?")
  [[ "$count" == "0" ]] && success "trufflehog: no secrets found" || warn "trufflehog: ${count} finding(s)"
  return 0
}

run_semgrep() {
  local outfile="$OUT_DIR/semgrep.json"
  log "Running semgrep..."
  if ! tool_available semgrep; then
    warn "semgrep not found — skipping"
    echo '{"results":[],"errors":[]}' > "$outfile"; return 0
  fi
  local configs=("--config=p/security-audit" "--config=p/owasp-top-ten")
  [[ $LANG_PYTHON -eq 1 ]] && configs+=("--config=p/python")
  [[ $LANG_JS     -eq 1 ]] && configs+=("--config=p/javascript")
  [[ $LANG_JAVA   -eq 1 ]] && configs+=("--config=p/java")
  [[ $LANG_GO     -eq 1 ]] && configs+=("--config=p/golang")
  semgrep scan "${configs[@]}" --json --metrics=off --output "$outfile" "$TARGET" 2>/dev/null || true
  local count
  count=$(python3 -c "import json; d=json.load(open('$outfile')); print(len(d.get('results',[])))" 2>/dev/null || echo "?")
  [[ "$count" == "0" ]] && success "semgrep: no findings" || warn "semgrep: ${count} finding(s)"
  return 0
}

run_trivy() {
  local outfile="$OUT_DIR/trivy.json"
  log "Running trivy..."
  if ! tool_available trivy; then
    warn "trivy not found — skipping"
    echo '{"Results":[]}' > "$outfile"; return 0
  fi
  trivy fs "$TARGET" --scanners vuln,secret,misconfig --format json \
    --output "$outfile" --quiet 2>/dev/null || true
  local critical high
  critical=$(python3 -c "
import json
d=json.load(open('$outfile'))
print(sum(sum(1 for x in (v.get('Vulnerabilities') or []) if x.get('Severity')=='CRITICAL') for v in d.get('Results',[])))" 2>/dev/null || echo "?")
  high=$(python3 -c "
import json
d=json.load(open('$outfile'))
print(sum(sum(1 for x in (v.get('Vulnerabilities') or []) if x.get('Severity')=='HIGH') for v in d.get('Results',[])))" 2>/dev/null || echo "?")
  [[ "$critical" == "0" && "$high" == "0" ]] \
    && success "trivy: no CRITICAL/HIGH vulns" \
    || warn "trivy: ${critical} CRITICAL, ${high} HIGH"
  return 0
}

run_all_parallel() {
  local pids=()
  run_gitleaks   & pids+=($!)
  run_trufflehog & pids+=($!)
  run_semgrep    & pids+=($!)
  run_trivy      & pids+=($!)
  # Espera todos sem propagar falhas
  for pid in "${pids[@]}"; do
    wait "$pid" 2>/dev/null || true
  done
}

generate_report() {
  log "Generating HTML report..."
  if python3 "${SCRIPT_DIR}/audit_report.py" "$OUT_DIR" 2>/dev/null; then
    success "Report: ${OUT_DIR}/report.html"
    # Abre automaticamente no browser
    xdg-open "${OUT_DIR}/report.html" 2>/dev/null &
  else
    warn "Report generation failed — raw JSONs saved to $OUT_DIR"
    # Tenta mostrar erro real para debug
    python3 "${SCRIPT_DIR}/audit_report.py" "$OUT_DIR"
  fi
}

main() {
  header "Security Audit: ${REPO_NAME}"
  log "Target : $TARGET"
  log "Output : $OUT_DIR"
  echo ""
  mkdir -p "$OUT_DIR"
  detect_languages "$TARGET"
  log "Running all scanners in parallel..."
  run_all_parallel
  generate_report
  header "Audit Complete"
  log "Results: ${OUT_DIR}"
  echo ""
  [[ -f "${OUT_DIR}/report.html" ]] && echo -e "  ${GREEN}${BOLD}HTML →${RESET} ${OUT_DIR}/report.html"
}

main "$@"
