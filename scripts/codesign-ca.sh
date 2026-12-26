#!/usr/bin/env bash
# scripts/codesign-ca.sh <répertoire à créer>
#
# Crée, une fois pour toutes, l'autorité de signature de code de Rempart et le
# certificat qui signe rempart.exe (Authenticode). RSA uniquement : WDAC refuse
# ECDSA. Les clés privées sont chiffrées par une phrase de passe (demandée, ou
# lue dans CODESIGN_PASS). Aucun accès réseau.
#
#   ac.key            clé de l'AC : à sortir du poste et garder hors ligne
#   ac.crt, ac.cer    certificat de l'AC (public ; .cer au format DER, pour Windows)
#   signature.key     clé de signature
#   signature.crt/cer certificat de signature (public)
#   chaine.pem        certificat de signature puis AC, joints à la signature
set -euo pipefail

out="${1:?répertoire à créer}"
[ ! -e "$out" ] || { echo "$out existe déjà : une clé n'est jamais écrasée" >&2; exit 1; }

if [ -z "${CODESIGN_PASS:-}" ]; then
  read -rsp "Phrase de passe des clés (12 caractères au moins) : " CODESIGN_PASS; echo
  read -rsp "Phrase de passe, à nouveau : " again; echo
  [ "$CODESIGN_PASS" = "$again" ] || { echo "les deux saisies diffèrent" >&2; exit 1; }
fi
[ "${#CODESIGN_PASS}" -ge 12 ] || { echo "phrase de passe trop courte" >&2; exit 1; }
export CODESIGN_PASS

umask 077
mkdir -p "$out"; cd "$out"

# L'AC ne peut émettre que des certificats de signature de code, sans sous-AC.
cat > ac.cnf <<'CNF'
[req]
distinguished_name = dn
prompt = no
x509_extensions = v3
[dn]
C = FR
O = Rempart
CN = Rempart Code Signing CA
[v3]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
extendedKeyUsage = codeSigning
subjectKeyIdentifier = hash
CNF
cat > signature.ext <<'CNF'
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = critical, codeSigning
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
CNF

openssl genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -aes-256-cbc -pass env:CODESIGN_PASS -out ac.key
openssl req -new -x509 -config ac.cnf -key ac.key -passin env:CODESIGN_PASS -sha256 -days 3650 -out ac.crt
openssl genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -aes-256-cbc -pass env:CODESIGN_PASS -out signature.key
openssl req -new -key signature.key -passin env:CODESIGN_PASS -subj "/C=FR/O=Rempart/CN=Rempart Code Signing" -out signature.csr
openssl x509 -req -in signature.csr -CA ac.crt -CAkey ac.key -passin env:CODESIGN_PASS \
  -set_serial "0x$(openssl rand -hex 16)" -sha256 -days 1095 -extfile signature.ext -out signature.crt 2>/dev/null
cat signature.crt ac.crt > chaine.pem
openssl x509 -in ac.crt -outform DER -out ac.cer
openssl x509 -in signature.crt -outform DER -out signature.cer
rm -f ac.cnf signature.ext signature.csr

echo "Autorité créée dans $PWD"
echo "Empreintes SHA-1, à transmettre par un canal séparé et à comparer sur chaque PAW :"
for c in ac signature; do
  printf '  %-10s %s\n' "$c" "$(openssl x509 -in "$c.crt" -noout -fingerprint -sha1 | cut -d= -f2 | tr -d :)"
done
