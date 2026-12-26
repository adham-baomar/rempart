<!-- docs/RELEASE-SIGNING.md -->
# Signature des versions

Chaque version publiée porte `SHA256SUMS` (empreintes de tous les fichiers) et
`SHA256SUMS.sig`, sa signature Ed25519. La clé privée reste chez le mainteneur,
hors de GitHub : un accès au dépôt ne suffit pas pour signer un faux binaire.

Depuis la 2.2.0, une version porte aussi la nomenclature logicielle de chaque
binaire (`rempart_vX.Y.Z_<système>_<architecture>.cdx.json`, CycloneDX), couverte
par `SHA256SUMS`.

## Vérifier une version

Il faut les fichiers téléchargés, `SHA256SUMS`, `SHA256SUMS.sig` et le fichier des
signataires `release-signers`. Obtenez ce dernier une fois pour toutes par une
source sûre (dépôt Git, remise en main propre) : livré avec l'archive que l'on
vérifie, il ne prouverait rien. Client OpenSSH 8.1 ou plus récent.

```
./scripts/verify-release.sh ~/Downloads/rempart docs/release-signers
```

```powershell
.\verify-release.ps1 -Directory .\rempart -Signers .\release-signers
```

Le script vérifie la signature, puis l'empreinte de chaque fichier présent.

## Signer une version (mainteneur)

Une seule fois, créer la clé avec une phrase de passe et la sauvegarder hors ligne :

```
ssh-keygen -t ed25519 -f ~/.ssh/rempart-release -C rempart-release
echo "rempart-release $(cut -d' ' -f1,2 ~/.ssh/rempart-release.pub)" > docs/release-signers
```

`docs/release-signers` ne contient que la clé publique : il se valide dans le dépôt.

À chaque version, après le succès du workflow « Release » : télécharger tous les
fichiers de la version dans un répertoire vide. Signez d'abord `rempart.exe` en
Authenticode ([CODE-SIGNING.md](CODE-SIGNING.md)), puis

```
./scripts/sign-release.sh ~/Downloads/rempart-vX.Y.Z
```

puis, sur la page de la version (« Edit »), remplacer les deux archives et
`SHA256SUMS` signés, ajouter `SHA256SUMS.sig`, `ac.cer` et `signature.cer`, et
« Update release ».

## Si la clé est perdue ou volée

Créer une nouvelle clé, remplacer `docs/release-signers`, prévenir les utilisateurs
par un canal sûr et signer de nouveau la dernière version.
