#!/usr/bin/env bash
# scripts/winres.sh <version, par exemple v3.2.0>
#
# Écrit la ressource de version de rempart.exe (cmd/rempart/rsrc_windows_amd64.syso),
# que « go build » lie ensuite au binaire Windows. AppLocker (produit, fichier,
# version) et WDAC FilePublisher (OriginalFileName, version) en ont besoin pour
# qu'une règle d'éditeur tienne d'une version à l'autre. À lancer avant la
# compilation ; il faut le réseau (ou un cache de modules Go) la première fois.
set -euo pipefail

version="${1:?version}"
root="$(cd "$(dirname "$0")/.." && pwd)"
tool="github.com/tc-hib/go-winres@v0.3.3"

# Windows attend quatre nombres ; « 3.2.0-alpha.1 » donne 3.2.0.0.
numbers="${version#v}"; numbers="${numbers%%-*}"
[[ "$numbers" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "version invalide : $version" >&2; exit 1; }
[[ "$version" =~ ^v?[0-9A-Za-z.+-]+$ ]] || { echo "version invalide : $version" >&2; exit 1; }

tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/winres.json" <<JSON
{
  "RT_VERSION": {
    "#1": {
      "0000": {
        "fixed": { "file_version": "$numbers.0", "product_version": "$numbers.0" },
        "info": {
          "0409": {
            "CompanyName": "Rempart",
            "FileDescription": "Rempart, audit de sécurité Active Directory et AD CS",
            "FileVersion": "$numbers.0",
            "InternalName": "rempart",
            "LegalCopyright": "Apache-2.0",
            "OriginalFilename": "rempart.exe",
            "ProductName": "Rempart",
            "ProductVersion": "${version#v}"
          }
        }
      }
    }
  }
}
JSON
# L'outil est compilé pour la machine hôte, quels que soient GOOS et GOARCH.
GOBIN="$tmp" GOOS= GOARCH= go install "$tool"
"$tmp/go-winres" make --in "$tmp/winres.json" --arch amd64 --out "$root/cmd/rempart/rsrc"
