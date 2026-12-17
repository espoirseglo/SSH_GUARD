#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
php -l "$ROOT/auth_analyzer.php"
php "$ROOT/auth_analyzer.php" "$ROOT/examples/auth.log" --year 2026 \
  --html "$TMP/report.html" --csv "$TMP/attempts.csv" --block-commands "$TMP/block_commands.sh"
grep -q '100/100' "$TMP/report.html"
grep -q '52/100' "$TMP/report.html"
grep -q 'Détail du score (points)' "$TMP/report.html"
grep -q 'chart.umd.min.js' "$TMP/report.html"
test -s "$TMP/chart.umd.min.js"
grep -q 'Chart.js' "$TMP/chart.umd.min.js"
grep -q '# ufw deny from 203.0.113.50' "$TMP/block_commands.sh"
if grep -q '^ufw deny\|^iptables\|^ip6tables' "$TMP/block_commands.sh"; then
  echo 'Erreur : les commandes de pare-feu ne sont pas commentées.' >&2
  exit 1
fi
CSV_LINES="$(wc -l < "$TMP/attempts.csv")"
if [[ "$CSV_LINES" -ne 79 ]]; then
  echo "Erreur : le CSV doit avoir 79 lignes, trouvé $CSV_LINES." >&2
  exit 1
fi
echo 'Test PHP réussi.'
