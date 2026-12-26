#!/usr/bin/env bash
# scripts/sign-authenticode.sh <répertoire de la version> <répertoire de codesign-ca.sh>
#
# Signe rempart.exe dans les archives d'une version téléchargée de GitHub, puis
# recalcule les empreintes. À lancer AVANT scripts/sign-release.sh, qui signe le
# SHA256SUMS produit ici. Les archives modifiées et SHA256SUMS sont ensuite à
# remettre sur la page de la version, avec ac.cer et signature.cer. TSA_URL, CODESIGN_PASS : voir sign-exe.sh.
set -euo pipefail

dir="${1:?répertoire de la version}"; pki="${2:?répertoire de codesign-ca.sh}"
here="$(cd "$(dirname "$0")" && pwd)"
dir="$(cd "$dir" && pwd)"; pki="$(cd "$pki" && pwd)"
win="$dir/rempart_windows_amd64.zip"
[ -f "$win" ] || { echo "$win absent" >&2; exit 1; }
[ -f "$dir/SHA256SUMS" ] || { echo "SHA256SUMS absent de $dir" >&2; exit 1; }

echo "Vérification des empreintes avant signature :"
(cd "$dir" && sha256sum --strict -c SHA256SUMS) || { echo "empreintes incorrectes : rien n'est signé" >&2; exit 1; }

tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
unzip -q "$win" -d "$tmp/win"
exe="$tmp/win/rempart_windows_amd64/rempart.exe"
cp "$exe" "$tmp/unsigned.exe"
"$here/sign-exe.sh" "$pki" "$exe"

# L'archive air-gapped reçoit le même binaire signé, et ses empreintes suivent.
for air in "$dir"/rempart_*_airgap.zip; do
  [ -f "$air" ] || continue
  rm -rf "$tmp/air"; unzip -q "$air" -d "$tmp/air"
  inner="$(find "$tmp/air" -mindepth 1 -maxdepth 1 -type d)"
  cmp -s "$inner/rempart.exe" "$tmp/unsigned.exe" ||
    { echo "rempart.exe diffère entre les deux archives : rien n'est modifié" >&2; exit 1; }
  cp "$exe" "$inner/rempart.exe"
  (cd "$inner" && find . -type f ! -name SHA256SUMS | sort | sed 's|^\./||' | xargs sha256sum > SHA256SUMS)
  (cd "$tmp/air" && zip -qr "$tmp/$(basename "$air")" "$(basename "$inner")")
done
(cd "$tmp/win" && zip -qr "$tmp/rempart_windows_amd64.zip" rempart_windows_amd64)

for f in "$tmp"/*.zip; do mv "$f" "$dir/"; done
# Les certificats publics sont joints à la version et couverts par SHA256SUMS.
cp "$pki/ac.cer" "$pki/signature.cer" "$dir/"
mapfile -t files < <(sed 's/^[0-9a-f]*[ *]*//' "$dir/SHA256SUMS" | grep -vxE '(ac|signature)\.cer')
files+=(ac.cer signature.cer)
(cd "$dir" && sha256sum "${files[@]}" > "$tmp/SHA256SUMS")
mv "$tmp/SHA256SUMS" "$dir/SHA256SUMS"
rm -f "$dir/SHA256SUMS.sig"
echo "Archives signées. Suite : ./scripts/sign-release.sh $dir"
