#!/usr/bin/env bash
# scripts/fuzz.sh [durée par cible, 15s par défaut]
#
# Lance chaque cible de fuzzing du dépôt (func FuzzXxx) l'une après l'autre. Les
# cibles sont trouvées dans les fichiers de test : une nouvelle cible est prise
# en compte sans modifier ce script ni la CI.
set -euo pipefail

duration="${1:-15s}"
cd "$(dirname "$0")/.."
found=0
while IFS=: read -r file name; do
  echo "== $name ($(dirname "$file"), $duration)"
  go test -run '^$' -fuzz "^${name}\$" -fuzztime "$duration" "./$(dirname "$file")"
  found=$((found + 1))
done < <(grep -rEo '^func Fuzz[A-Za-z0-9_]+' --include='*_test.go' cmd internal | sed 's/:func /:/' | sort)
[ "$found" -gt 0 ] || { echo "aucune cible de fuzzing trouvée" >&2; exit 1; }
echo "$found cible(s) de fuzzing passées"
