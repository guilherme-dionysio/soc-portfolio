#!/usr/bin/env bash
set -e

INSTALL_DIR="/home/kali/Desktop/lab/tools"

echo "[1/3] Tornando scripts executáveis..."
chmod +x "$INSTALL_DIR/audit.sh"
chmod +x "$INSTALL_DIR/audit_report.py"

echo "[2/3] Registrando alias..."
ALIAS_LINE="alias audit='$INSTALL_DIR/audit.sh'"

for rc in ~/.zshrc ~/.bashrc; do
  if [ -f "$rc" ]; then
    sed -i '/^audit\s*()/,/^}/d' "$rc" 2>/dev/null || true
    sed -i '/alias audit=/d' "$rc" 2>/dev/null || true
    echo "$ALIAS_LINE" >> "$rc"
    echo "  ✔ Updated $rc"
  fi
done

echo "[3/3] Pronto!"
echo ""
echo "  Recarregue o shell:"
echo "    source ~/.zshrc"
echo ""
echo "  Uso:"
echo "    cd /repo/clonado && audit"
echo "    audit /caminho/do/repo"
