<!-- docs/CODE-SIGNING.md -->
# Signature Authenticode de rempart.exe

Une signature Authenticode permet d'autoriser Rempart par une **règle d'éditeur**
AppLocker ou WDAC, qui reste valable d'une version à l'autre, au lieu d'une règle de
hachage à refaire à chaque mise à jour. `rempart.exe` porte depuis la 3.2.0 la
ressource de version dont ces règles ont besoin (produit `Rempart`, nom d'origine
`rempart.exe`, version `X.Y.Z.0`).

Cette signature est distincte de `SHA256SUMS.sig` ([signature des versions](RELEASE-SIGNING.md)),
qui authentifie les fichiers téléchargés. L'AC utilisée ici est une AC interne,
auto-signée : elle ne vaut que sur les postes où vous l'importez.

## 1. Créer l'autorité (une seule fois, mainteneur)

Sous Linux, avec `openssl` et `osslsigncode` :

```sh
./scripts/codesign-ca.sh ~/rempart-codesign
```

- RSA 3072 (WDAC refuse ECDSA), clés chiffrées par phrase de passe.
- L'AC (10 ans) est limitée à la signature de code, sans sous-autorité.
- Le certificat de signature dure 3 ans.

Sauvegardez le répertoire hors ligne, puis retirez `ac.key` du poste : elle ne sert
qu'à renouveler le certificat de signature. Un renouvellement avec la même AC et le
même nom (`CN=Rempart Code Signing`) garde les règles d'éditeur.

## 2. Signer une version (mainteneur)

Après le workflow « Release », dans un répertoire qui contient tous les fichiers de la
version :

```sh
export TSA_URL=<service d'horodatage RFC 3161>   # facultatif, voir ci-dessous
./scripts/sign-authenticode.sh ~/Downloads/rempart-vX.Y.Z ~/rempart-codesign
./scripts/sign-release.sh ~/Downloads/rempart-vX.Y.Z
```

Puis remplacez sur la page de la version : `rempart_windows_amd64.zip`,
`rempart_vX.Y.Z_airgap.zip` et `SHA256SUMS`, et ajoutez `SHA256SUMS.sig`, `ac.cer` et
`signature.cer` (certificats publics, couverts par `SHA256SUMS`).

Sans horodatage, la signature n'est plus valable après l'expiration du certificat de
signature. L'horodatage envoie une empreinte au service choisi et demande le réseau sur
le poste de signature seulement. Si sa chaîne n'est pas dans les racines du système,
donnez-la dans `TSA_CA_FILE`.

Pour comparer un binaire signé à celui compilé par GitHub :
`osslsigncode remove-signature -in rempart.exe -out nu.exe`. Seuls les 4 octets de la
somme de contrôle PE peuvent différer.

## 3. Importer l'AC sur une PAW isolée

Transférez `ac.cer` et `signature.cer` (publics). Transmettez les empreintes SHA-1
affichées par `codesign-ca.sh` **par un autre canal** (papier, autre support) et
comparez-les avant l'import :

```powershell
certutil -dump .\ac.cer        | Select-String "sha1"
certutil -dump .\signature.cer | Select-String "sha1"
certutil -addstore -f Root .\ac.cer
certutil -addstore -f TrustedPublisher .\signature.cer
Get-AuthenticodeSignature .\rempart.exe    # attendu : Valid
```

Sur un domaine, préférez une GPO liée aux seules PAW : Configuration ordinateur >
Paramètres Windows > Paramètres de sécurité > Stratégies de clé publique > « Autorités
de certification racines de confiance » et « Éditeurs approuvés ».

**Risque :** une AC racine importée vaut pour tout ce qu'elle signe. Elle est limitée à
la signature de code, mais sa clé doit rester hors ligne. Si votre politique interdit
une racine tierce, **re-signez** `rempart.exe` avec la PKI de votre entité après avoir
vérifié `SHA256SUMS.sig` : les règles ci-dessous s'appliquent avec votre éditeur.

## 4. AppLocker

```powershell
$xml = Get-AppLockerFileInformation -Path .\rempart.exe |
  New-AppLockerPolicy -RuleType Publisher -User <groupe des auditeurs> -Xml
# La règle générée n'admet que la version examinée : ouvrir la borne haute.
$xml -replace 'HighSection="[^"]*"', 'HighSection="*"' |
  Set-Content rempart-applocker.xml -Encoding UTF8
```

La règle porte sur l'éditeur, le produit et le nom du fichier, à partir de la version
examinée : les versions suivantes sont admises, les précédentes non. Importez-la dans
votre GPO (fusion avec vos règles) et testez en mode audit d'abord.

## 5. WDAC (App Control for Business)

```powershell
New-CIPolicy -FilePath rempart-wdac.xml -ScanPath <dossier contenant seulement rempart.exe> `
  -UserPEs -Level FilePublisher
```

N'ajoutez pas `-Fallback Hash` : une règle d'éditeur impossible passerait inaperçue.
Fusionnez le résultat dans votre politique de base (`Merge-CIPolicy`) et déployez en
mode audit d'abord (événements CodeIntegrity 3076).

## 6. Linux

Ni WDAC ni règle d'éditeur. Autorisez le binaire par empreinte avec `fapolicyd`
(`fapolicyd-cli --file add /usr/local/bin/rempart --trust-file rempart`, puis
`fapolicyd-cli --update`), à refaire à chaque version après vérification de
`SHA256SUMS.sig`. L'évaluation par signature IMA est possible mais hors de ce document.

## Vérifier sans rien appliquer

`scripts/test-codesign-rules.ps1` crée la règle AppLocker à partir d'une version signée,
évalue la suivante avec `Test-AppLockerPolicy` et génère la règle WDAC, sans déployer de
politique.
