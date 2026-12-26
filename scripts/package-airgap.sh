#!/usr/bin/env bash
# scripts/package-airgap.sh <version> <répertoire des builds> <répertoire de sortie>
#
# Assemble l'archive « rempart_<version>_airgap.zip » : binaires Windows et Linux
# amd64 déjà compilés (build/rempart_<os>_amd64/), documentation, schémas,
# démonstration, SBOM des deux binaires (builds/sbom/, voir scripts/sbom.sh)
# et SHA256SUMS de l'ensemble. Aucun accès réseau.
set -euo pipefail

version="${1:?version}"; builds="${2:?répertoire des builds}"; out="${3:?répertoire de sortie}"
root="$(cd "$(dirname "$0")/.." && pwd)"
name="rempart_${version}_airgap"
stage="$(mktemp -d)"; trap 'rm -rf "$stage"' EXIT
dir="$stage/$name"
mkdir -p "$dir/schemas" "$dir/demo" "$dir/sbom" "$out"
builds="$(cd "$builds" && pwd)"; out="$(cd "$out" && pwd)"

cp "$builds/rempart_windows_amd64/rempart.exe" "$dir/rempart.exe"
cp "$builds/rempart_linux_amd64/rempart" "$dir/rempart-linux-amd64"
cp "$root/docs/AIRGAP.md" "$dir/LISEZMOI-AIRGAP.md"
cp "$root/docs/CODE-SIGNING.md" "$root/docs/RELEASE-SIGNING.md" "$root/docs/QUICKSTART.md" "$root/docs/RULES.md" "$root/docs/exceptions.example.yaml" "$dir/"
cp "$root/CHANGELOG.md" "$root/CONTRIBUTING.md" "$root/LICENSE" "$root/SECURITY.md" "$root/README.md" "$dir/"
cp "$root"/schemas/*.json "$dir/schemas/"
# Certificats publics de l'AC de signature de code, s'ils sont dans le dépôt.
for cer in "$root"/docs/codesign/*.cer; do
  [ -f "$cer" ] && cp "$cer" "$dir/"
done
cp "$root"/docs/demo/*.json "$dir/demo/"
for target in windows_amd64 linux_amd64; do
  cp "$builds/sbom/rempart_${version}_${target}.cdx.json" "$dir/sbom/"
done
# Les liens relatifs du dépôt (docs/…) deviennent ceux de l'archive, à plat.
sed -i 's|](docs/AIRGAP\.md)|](LISEZMOI-AIRGAP.md)|g; s|](docs/|](|g' "$dir/README.md"
sed -i 's|](\.\./README\.md)|](README.md)|g' "$dir/QUICKSTART.md"
(cd "$dir" && find . -type f ! -name SHA256SUMS | sort | sed 's|^\./||' | xargs sha256sum > SHA256SUMS)
(cd "$stage" && zip -qr "$out/$name.zip" "$name")
echo "$out/$name.zip"
