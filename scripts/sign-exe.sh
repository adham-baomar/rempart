#!/usr/bin/env bash
# scripts/sign-exe.sh <répertoire de codesign-ca.sh> <binaire.exe>...
#
# Signe chaque binaire en Authenticode avec osslsigncode, à la place, puis
# vérifie la signature avec l'AC. TSA_URL (facultatif) : service d'horodatage
# RFC 3161, sans lequel la signature cesse d'être valable à l'expiration du
# certificat de signature. La phrase de passe est demandée, ou lue dans
# CODESIGN_PASS ; elle ne passe jamais en argument.
set -euo pipefail

pki="${1:?répertoire de codesign-ca.sh}"; shift
[ "$#" -gt 0 ] || { echo "aucun binaire à signer" >&2; exit 1; }
command -v osslsigncode > /dev/null || { echo "osslsigncode absent (sudo apt install osslsigncode)" >&2; exit 1; }
for f in chaine.pem signature.key ac.crt; do
  [ -f "$pki/$f" ] || { echo "$pki/$f introuvable" >&2; exit 1; }
done

tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
if [ -z "${CODESIGN_PASS:-}" ]; then
  read -rsp "Phrase de passe de la clé de signature : " CODESIGN_PASS; echo
fi
export CODESIGN_PASS
openssl pkey -in "$pki/signature.key" -passin env:CODESIGN_PASS -noout 2> /dev/null ||
  { echo "phrase de passe incorrecte pour $pki/signature.key : rien n'est signé" >&2; exit 1; }
(umask 077; printf '%s' "$CODESIGN_PASS" > "$tmp/pass")

stamp=()
if [ -n "${TSA_URL:-}" ]; then
  stamp=(-ts "$TSA_URL")
else
  echo "attention : pas d'horodatage (TSA_URL), signature valable jusqu'à l'expiration du certificat" >&2
fi

for exe in "$@"; do
  [ -f "$exe" ] || { echo "$exe introuvable" >&2; exit 1; }
  rm -f "$tmp/signed.exe"
  osslsigncode sign -certs "$pki/chaine.pem" -key "$pki/signature.key" -readpass "$tmp/pass" \
    -h sha256 -n Rempart ${stamp[@]+"${stamp[@]}"} -in "$exe" -out "$tmp/signed.exe" > "$tmp/log" 2>&1 ||
    { cat "$tmp/log" >&2; exit 1; }
  # Vérification avec la seule AC ; l'horodatage a sa propre chaîne (système).
  tsa_ca=()
  [ -z "${TSA_URL:-}" ] || tsa_ca=(-TSA-CAfile "${TSA_CA_FILE:-/etc/ssl/certs/ca-certificates.crt}")
  osslsigncode verify -CAfile "$pki/ac.crt" ${tsa_ca[@]+"${tsa_ca[@]}"} -in "$tmp/signed.exe" > "$tmp/log" 2>&1 ||
    { cat "$tmp/log" >&2; echo "signature non vérifiée : $exe laissé intact" >&2; exit 1; }
  cat "$tmp/signed.exe" > "$exe"
  echo "signé : $exe"
done
