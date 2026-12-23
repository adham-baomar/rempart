#!/usr/bin/env bash
# scripts/test-release-signature.sh
#
# Essai des scripts de signature avec une clé jetable (lancé par la CI) : une
# version intacte passe, un fichier modifié ou une autre clé échouent. Avec
# PowerShell présent, verify-release.ps1 est essayé aussi.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/version dir"; dir="$tmp/version dir" # espace volontaire
for key in release other; do ssh-keygen -q -t ed25519 -N '' -C "$key" -f "$tmp/$key"; done
echo "rempart-release $(cut -d' ' -f1,2 "$tmp/release.pub")" > "$tmp/signers"
echo "rempart-release $(cut -d' ' -f1,2 "$tmp/other.pub")" > "$tmp/other-signers"
echo binaire > "$dir/rempart.bin"
echo archive > "$dir/rempart.zip"
(cd "$dir" && sha256sum rempart.bin rempart.zip > SHA256SUMS)

ps=""
command -v pwsh > /dev/null && ps=pwsh
command -v powershell > /dev/null && ps=powershell
native() { if command -v cygpath > /dev/null; then cygpath -w "$1"; else echo "$1"; fi; }

expect() { # expect ok|fail <fichier des signataires>
  local want="$1" signers="$2" got
  got=ok; "$here/verify-release.sh" "$dir" "$signers" > /dev/null 2>&1 || got=fail
  [ "$got" = "$want" ] || { echo "verify-release.sh : $got au lieu de $want" >&2; exit 1; }
  [ -n "$ps" ] || return 0
  got=ok
  "$ps" -NoProfile -ExecutionPolicy Bypass -File "$(native "$here/verify-release.ps1")" \
    -Directory "$(native "$dir")" -Signers "$(native "$signers")" || got=fail
  [ "$got" = "$want" ] || { echo "verify-release.ps1 : $got au lieu de $want" >&2; exit 1; }
}

"$here/sign-release.sh" "$dir" "$tmp/release" > /dev/null
expect ok "$tmp/signers"
expect fail "$tmp/other-signers"
echo modifié > "$dir/rempart.bin"
expect fail "$tmp/signers"
if "$here/sign-release.sh" "$dir" "$tmp/release" > /dev/null 2>&1; then
  echo "sign-release.sh a signé une version altérée" >&2; exit 1
fi
(cd "$dir" && sha256sum rempart.bin rempart.zip > SHA256SUMS) # empreintes refaites, signature ancienne
expect fail "$tmp/signers"
echo "Signature des versions : essais réussis${ps:+ (dont $ps)}"
