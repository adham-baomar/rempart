#!/usr/bin/env bash
# scripts/sbom.sh <version> <répertoire de sortie>
#
# Produit la nomenclature logicielle (SBOM CycloneDX 1.x, JSON) de chaque
# binaire publié : modules Go réellement liés, avec leurs versions. Une par
# cible, car les dépendances diffèrent entre Windows et les autres systèmes.
# L'outil cyclonedx-gomod est figé à une version ; il faut le réseau (ou un
# cache de modules Go) pour le premier lancement.
set -euo pipefail

version="${1:?version}"; out="${2:?répertoire de sortie}"
tool="github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.12.0"
root="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$out"; out="$(cd "$out" && pwd)"
bin="$(mktemp -d)"; trap 'rm -rf "$bin"' EXIT
# L'outil est compilé pour la machine hôte, avant de fixer GOOS et GOARCH.
GOBIN="$bin" GOOS= GOARCH= go install "$tool"
cd "$root"
for target in windows/amd64 linux/amd64 linux/arm64 darwin/arm64; do
  os="${target%/*}"; arch="${target#*/}"
  file="$out/rempart_${version}_${os}_${arch}.cdx.json"
  GOOS="$os" GOARCH="$arch" CGO_ENABLED=0 "$bin/cyclonedx-gomod" app -json -main cmd/rempart -output "$file" .
  echo "$file"
done
