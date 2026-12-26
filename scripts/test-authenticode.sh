#!/usr/bin/env bash
# scripts/test-authenticode.sh
#
# Essai de la chaîne Authenticode avec une AC jetable (lancé par la CI sous
# Linux) : ressource de version, signature d'une version factice, empreintes,
# refus d'une autre AC. Exige osslsigncode, openssl, zip, unzip et Go.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"; root="$(dirname "$here")"
tmp="$(mktemp -d)"; syso="$root/cmd/rempart/rsrc_windows_amd64.syso"
trap 'rm -rf "$tmp" "$syso"' EXIT
export CODESIGN_PASS="phrase-jetable-de-test"
unset TSA_URL

"$here/winres.sh" v3.2.0-essai
mkdir -p "$tmp/rel" "$tmp/build/rempart_windows_amd64" "$tmp/air/rempart_v0_airgap"
exe="$tmp/build/rempart_windows_amd64/rempart.exe"
(cd "$root" && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o "$exe" ./cmd/rempart)
# La ressource de version est en UTF-16 dans le binaire.
LC_ALL=C tr -d '\0' < "$exe" > "$tmp/texte"
for want in OriginalFilename rempart.exe ProductName 3.2.0.0; do
  LC_ALL=C grep -qaF "$want" "$tmp/texte" || { echo "ressource de version absente : $want" >&2; exit 1; }
done

cp "$exe" "$tmp/original.exe"
cp "$exe" "$tmp/air/rempart_v0_airgap/rempart.exe"
(cd "$tmp/build" && zip -qr "$tmp/rel/rempart_windows_amd64.zip" rempart_windows_amd64)
(cd "$tmp/air" && zip -qr "$tmp/rel/rempart_v0_airgap.zip" rempart_v0_airgap)
(cd "$tmp/rel" && sha256sum *.zip > SHA256SUMS)

"$here/codesign-ca.sh" "$tmp/pki" > /dev/null
"$here/codesign-ca.sh" "$tmp/other" > /dev/null
"$here/sign-authenticode.sh" "$tmp/rel" "$tmp/pki" > /dev/null

(cd "$tmp/rel" && sha256sum --quiet --strict -c SHA256SUMS)
for c in ac.cer signature.cer; do
  grep -q " $c\$" "$tmp/rel/SHA256SUMS" || { echo "$c absent de SHA256SUMS" >&2; exit 1; }
done
unzip -q "$tmp/rel/rempart_windows_amd64.zip" -d "$tmp/w"
unzip -q "$tmp/rel/rempart_v0_airgap.zip" -d "$tmp/a"
(cd "$tmp/a/rempart_v0_airgap" && sha256sum --quiet --strict -c SHA256SUMS)
signed="$tmp/w/rempart_windows_amd64/rempart.exe"
cmp "$signed" "$tmp/a/rempart_v0_airgap/rempart.exe"
osslsigncode verify -CAfile "$tmp/pki/ac.crt" -in "$signed" > /dev/null
if osslsigncode verify -CAfile "$tmp/other/ac.crt" -in "$signed" > /dev/null 2>&1; then
  echo "une autre AC ne doit pas vérifier la signature" >&2; exit 1
fi
# Sans la signature, seule la somme de contrôle PE (4 octets) diffère.
osslsigncode remove-signature -in "$signed" -out "$tmp/stripped.exe" > /dev/null
[ "$(cmp -l "$tmp/original.exe" "$tmp/stripped.exe" | wc -l)" -le 4 ]
echo "Authenticode : essai réussi"
