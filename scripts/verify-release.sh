#!/usr/bin/env bash
# scripts/verify-release.sh <répertoire> <fichier des signataires>
#
# Vérifie la signature de SHA256SUMS, puis l'empreinte des fichiers présents.
# Le fichier des signataires (docs/release-signers) doit venir d'une source sûre,
# pas de l'archive que l'on vérifie. Aucun accès réseau.
set -euo pipefail

dir="${1:?répertoire des fichiers à vérifier}"
signers="$(cd "$(dirname "${2:?fichier des signataires}")" && pwd)/$(basename "$2")"
cd "$dir"

ssh-keygen -Y verify -f "$signers" -I rempart-release -n rempart-release \
  -s SHA256SUMS.sig < SHA256SUMS > /dev/null \
  || { echo "ÉCHEC : la signature de SHA256SUMS n'est pas valide" >&2; exit 1; }
echo "Signature de SHA256SUMS : valide"

checked=0
while read -r sum name; do
  name="${name#\*}"
  [ -f "$name" ] || { echo "absent, non vérifié : $name"; continue; }
  [ "$(sha256sum < "$name" | cut -d' ' -f1)" = "$sum" ] \
    || { echo "ÉCHEC : empreinte différente : $name" >&2; exit 1; }
  echo "conforme : $name"
  checked=$((checked + 1))
done < SHA256SUMS
[ "$checked" -gt 0 ] || { echo "ÉCHEC : aucun fichier de SHA256SUMS n'est présent" >&2; exit 1; }
