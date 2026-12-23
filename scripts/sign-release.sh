#!/usr/bin/env bash
# scripts/sign-release.sh <répertoire de la version> [clé privée]
#
# Signe SHA256SUMS d'une version avec une clé SSH Ed25519 gardée hors de GitHub.
# Le répertoire contient tous les fichiers téléchargés de la page de la version :
# leurs empreintes sont vérifiées avant de signer. Produit SHA256SUMS.sig, à
# ajouter à la version. Aucun accès réseau.
#
# Créer la clé une seule fois (avec une phrase de passe) :
#   ssh-keygen -t ed25519 -f ~/.ssh/rempart-release -C rempart-release
set -euo pipefail

dir="${1:?répertoire de la version}"
key="${2:-$HOME/.ssh/rempart-release}"
[ -f "$key" ] || { echo "clé privée introuvable : $key" >&2; exit 1; }
[ -f "$dir/SHA256SUMS" ] || { echo "SHA256SUMS absent de $dir" >&2; exit 1; }

echo "Vérification des empreintes avant signature :"
(cd "$dir" && sha256sum --strict -c SHA256SUMS) || { echo "empreintes incorrectes : rien n'est signé" >&2; exit 1; }

rm -f "$dir/SHA256SUMS.sig"
ssh-keygen -Y sign -f "$key" -n rempart-release "$dir/SHA256SUMS"
echo "Signature écrite : $dir/SHA256SUMS.sig"
