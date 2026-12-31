<!-- docs/QUICKSTART.md -->
# Rempart : prise en main

## 1. Avant de commencer

Audit en lecture seule. Collecte complète depuis Windows joint au domaine, analyse hors ligne.

| Compte | Ce qui est lu en plus |
|---|---|
| Utilisateur du domaine | LDAP, ACL, SYSVOL, GPO, PKI publiée dans l'annuaire |
| Administrateur de l'autorité (CA) | registre des CA (ESC6, ESC7, ESC11, ESC16) |
| Admins du domaine | registre et Spouleur des DC, journaux, PSO |
| Droit `SeSecurityPrivilege` | SACL, avec `--collect-sacl` (RMP-AUDIT-005 à 007) |

Un compte Tier 0 ne s'utilise que depuis une PAW Tier 0. Ports à ouvrir depuis le poste :

| Port TCP (et UDP pour 53, 88) | Vers | Usage |
|---|---|---|
| 53, 88 | DC | DNS, Kerberos |
| 636 (389 en StartTLS) | DC | LDAP |
| 445 | DC, CA | SYSVOL, registre à distance, sonde RPC |
| 80, 443 | serveurs PKI | CDP, AIA, OCSP, inscription web |
| 135 et RPC dynamiques | DC | état du Spouleur, selon la configuration |

Les snapshots et rapports décrivent les faiblesses du domaine : ils sont confidentiels.

Snapshots, rapports, exports, clés privées et journaux sont créés pour le seul compte qui
lance Rempart : mode `0600` sous Unix ; sous Windows, ACL sans héritage avec une seule entrée.
Un administrateur peut toujours s'approprier le fichier : cela ne remplace pas le chiffrement
(`--encrypt-to`). Pour transmettre un fichier à un collègue : `icacls <fichier> /grant <compte>:R`.
Pour un dossier d'audit partagé, `--inherit-permissions` garde les droits du dossier. Sur une clé
FAT32 ou exFAT (sans droits d'accès), `collect` refuse d'écrire un snapshot en clair.

### Sondes actives et flux émis

**Aucune sonde n'est émise par défaut** (v3.2). À montrer au responsable SOC / NDR avant la
collecte :

| Flux | Quand | Trace probable côté SOC |
|---|---|---|
| DNS, Kerberos (53, 88) | toujours | authentification du compte d'audit |
| LDAP (636 ou 389) | toujours | lecture de masse de l'annuaire |
| SMB (445) : SYSVOL, registre distant des CA et des DC ; état du Spouleur (RPC) | Windows, `--auth sspi` | accès au registre distant et aux services |
| HTTP/HTTPS vers `/certsrv/` et CES, dont deux requêtes Kerberos pour tester l'EPA | `--probe web` | requêtes vers l'inscription web AD CS |
| GET vers CDP, AIA, OCSP (80, 443) | `--probe pki` | accès à la PKI depuis le poste d'audit |
| Liaison DCE/RPC EFSRPC, MS-DFSNM (445), sans appel de méthode | `--probe rpc` | peut être signalée comme coercition |

`--strict-passive` fait échouer la commande si une sonde est demandée : à ajouter aux scripts
des sites où aucune n'est autorisée. Il ne coupe pas les lectures ci-dessus ; pour réduire les
traces : `--no-dc-registry`, `--no-ca-registry`, `--no-sysvol`. Le résumé de `collect` et le
rapport HTML indiquent les sondes émises.

```powershell
.\rempart.exe collect --domain $Domaine --auth sspi --strict-passive   # aucune sonde
.\rempart.exe collect --domain $Domaine --auth sspi --probe web,pki    # avec accord écrit
```

## 2. Installer

Téléchargez `rempart_windows_amd64.zip` et `SHA256SUMS` (page Releases du dépôt).
```powershell
(Get-FileHash .\rempart_windows_amd64.zip -Algorithm SHA256).Hash.ToLower()
Select-String rempart_windows_amd64.zip .\SHA256SUMS   # même empreinte attendue
Unblock-File .\rempart_windows_amd64.zip
Expand-Archive .\rempart_windows_amd64.zip -DestinationPath . -Force
cd .\rempart_windows_amd64
.\rempart.exe version
```

Pour être guidé question par question, lancez `.\rempart.exe wizard` : il affiche aussi les
commandes équivalentes.

## 3. Cas 1 : audit d'un domaine depuis Windows

```powershell
$Domaine = $env:USERDNSDOMAIN.ToLower()
$Date = Get-Date -Format yyyyMMdd-HHmm
.\rempart.exe doctor --domain $Domaine --auth sspi    # contrôles préalables, n'écrit rien
.\rempart.exe collect --domain $Domaine --auth sspi
.\rempart.exe analyze latest -o "rapport-$Date.json" --html "rapport-$Date.html"   # snapshot le plus récent du dossier
Invoke-Item "rapport-$Date.html"
```

Contrôlez le résumé affiché par `collect` avant de lire le score :

- `registre DC lu pour X sur Y` : la ligne doit être présente avec X égal à Y. Sinon, les
  réglages des DC sont **déduits des GPO ou des défauts de Windows**, pas lus.
- `AD CS ... (registre lu pour N)` : N doit égaler le nombre d'autorités.
- Les lignes `✗` et le nombre d'avertissements indiquent ce qui manque.

## 4. Cas 2 : réseau cloisonné (air-gapped)

Utilisez `rempart_<version>_airgap.zip` (binaires Windows et Linux). Vérifiez-le comme au
chapitre 2, puis les fichiers qu'il contient avec son propre `SHA256SUMS`.

**Sur la PAW** (collecte) :

```powershell
$Domaine = $env:USERDNSDOMAIN.ToLower()
.\rempart.exe collect --domain $Domaine --auth sspi
$Snap = Get-ChildItem ".\rempart-$Domaine-*.json" | Sort-Object Name | Select-Object -Last 1
(Get-FileHash $Snap.FullName -Algorithm SHA256).Hash.ToLower() + "  " + $Snap.Name |
  Set-Content "$($Snap.Name).sha256" -Encoding ascii
```

Copiez le snapshot et son `.sha256` (support chiffré et autorisé) dans le dossier de l'archive
du poste d'analyse.

**Analyse sous Linux** :

```sh
chmod +x rempart-linux-amd64
sha256sum -c rempart-*.json.sha256
SNAP=$(ls rempart-*.json | sort | tail -n 1)
DATE=$(date +%Y%m%d-%H%M)
./rempart-linux-amd64 analyze "$SNAP" -o "rapport-$DATE.json" --html "rapport-$DATE.html"
```

**Analyse sous Windows** :

```powershell
Get-Content .\rempart-*.json.sha256
$Snap = Get-ChildItem .\rempart-*.json | Sort-Object Name | Select-Object -Last 1
(Get-FileHash $Snap.FullName -Algorithm SHA256).Hash.ToLower()   # même empreinte attendue
$Date = Get-Date -Format yyyyMMdd-HHmm
.\rempart.exe analyze $Snap.FullName -o "rapport-$Date.json" --html "rapport-$Date.html"
```

## 5. Cas 3 : livrables pour le RSSI

Gardez chaque `rapport-<date>.json` : il sert de référence à l'audit suivant. La commande
ci-dessous produit le HTML, la matrice ANSSI/CIS et, dès le deuxième audit, la tendance.
Collectez d'abord (cas 1) : réanalyser le même snapshot déclenche un avertissement sur la baseline.

```powershell
$Snap = (Get-ChildItem .\rempart-*.json | Sort-Object Name | Select-Object -Last 1).FullName
$Avant = Get-ChildItem .\rapport-*.json | Sort-Object Name | Select-Object -Last 1
$Date = Get-Date -Format yyyyMMdd-HHmmss
$Options = @("-o", "rapport-$Date.json", "--html", "rapport-$Date.html", "--matrix-csv", "matrice-$Date.csv")
if ($Avant) { $Options += @("--baseline", $Avant.FullName) }
$Secours = @()   # vos comptes de secours, ex. @("brk-glass-t0", "urgence-02")
foreach ($Compte in $Secours) { $Options += @("--emergency-account", $Compte) }
.\rempart.exe analyze $Snap @Options
if ($Avant) { .\rempart.exe diff $Avant.FullName "rapport-$Date.json" -o "diff-$Date.json" }
```

Livrables : le HTML (score, corrections, tendance), la matrice CSV (exigence, preuve, statut) et
`diff` (défauts apparus et corrigés). Risques acceptés : `--exceptions` ([modèle](exceptions.example.yaml)).

**Quoi corriger d'abord** : le HTML d'un domaine s'ouvre sur deux pages pour la direction
(score, risques métier, plan à 30, 90 et 180 jours). Sur un poste, `simulate` chiffre l'effet
d'une correction avant de la faire, sans toucher à l'annuaire (ajoutez vos
`--emergency-account`) :

```powershell
.\rempart.exe simulate $Snap --suggest 5
```

Sur une collecte de forêt, ajoutez `--domain <domaine>` à `analyze` et à `simulate` pour la
synthèse et le plan d'un domaine.

**Surveiller le Tier 0 entre deux audits** : gardez le snapshot validé comme référence,
signez-le, puis comparez chaque nouvelle collecte. Code de sortie 3 si quelque chose a
changé ou n'est pas comparable.

```powershell
.\rempart.exe keygen --sign -o rempart-signature          # une seule fois
.\rempart.exe sign reference.json --key rempart-signature
.\rempart.exe drift reference.json latest --reference-signers rempart-signature.pub --fail-on-change
```

**Correctifs des DC** : RMP-PROTO-046 compare la version de chaque DC à une table de CVE
embarquée et datée. Pour une table plus récente, signée par vos soins :
`analyze ... --patch-table table.json --patch-signers rempart-signature.pub`.

**Prouver et montrer** : `export` produit le graphe des chemins (à ouvrir dans un navigateur),
les tests Pester à rejouer après correction et les règles Sigma pour le SOC. `timestamp`
date un rapport auprès de votre autorité de temps (RFC 3161).

```powershell
.\rempart.exe export $Snap --graph graphe.html --pester chemins.Tests.ps1 --sigma regles-sigma
.\rempart.exe timestamp request "rapport-$Date.json"     # demande .tsq à transmettre à l'autorité
.\rempart.exe timestamp verify "rapport-$Date.json" --token reponse.tsr --ca autorite.pem
```

**Entra ID** (comptes synchronisés) : lancez sur un poste connecté le script écrit par
`.\rempart.exe entra script`, rapportez le JSON, puis
`.\rempart.exe entra $Snap --export entra-export.json`.

**Comptes de secours** : déclarez-les tous (`compte` ou `DOMAINE\compte`), un `--emergency-account`
par compte, à chaque `analyze` (cas 1 et 2 aussi). RID 500 d'office ; nom inconnu : avertissement.

## 6. Dépannage

| Symptôme | Cause et correction |
|---|---|
| `CA inconnue` (LDAPS) | La CA interne n'est pas approuvée. Voir ci-dessous. |
| `le certificat ne couvre pas` | Utilisez le FQDN du DC avec `--server`. |
| Port 636 fermé | `Test-NetConnection <DC> -Port 636`. Si le DC a un certificat, essayez `--transport starttls`. |
| `registre DC lu` absent ou incomplet | Droits insuffisants, port 445 filtré ou service Registre à distance arrêté. |
| `le DC exige la signature LDAP` | Restez en `ldaps` (défaut) ou `starttls`. |
| Échec NTLM d'un compte protégé | Les Protected Users refusent NTLM : utilisez `--auth sspi` ou `kerberos`. |

**CA non approuvée** : exportez le certificat de la CA racine, copiez `ca.pem` sur le poste de
collecte et ajoutez `--ca-file .\ca.pem` (`--insecure-skip-verify` : laboratoire seulement).
**Registre à distance** : démarrez le service si votre procédure de changement le permet, puis
remettez-le dans son état d'origine. `DC01` désigne le DC ou la CA.

```powershell
certutil -ca.cert ca.cer; certutil -encode ca.cer ca.pem      # sur la CA racine
sc.exe \\DC01 query RemoteRegistry                             # depuis le poste de collecte
sc.exe \\DC01 start RemoteRegistry
```

| Règle « non évaluée » (raison affichée dessous) | Il faut |
|---|---|
| Règles PSO, RMP-ACL-025 (clés KDS) | un compte Admins du domaine |
| RMP-AUDIT-001 à 004 | le registre des DC lu |
| RMP-AUDIT-005 à 007 | `--collect-sacl` et `SeSecurityPrivilege` |
| RMP-PROTO-033 | `--probe rpc` |
| RMP-PKI-013, 014 (ESC8) | `--probe web` |
| RMP-PKI-016, 017, 022 (CDP, AIA, OCSP) | `--probe pki` |
| RMP-PKI-009 à 012 (ESC6, 7, 11, 16), 019, 020 | le registre des CA lu |

## Interface dans le navigateur (v4.0, en cours)

Dans le dossier qui contient vos snapshots :

```powershell
.\rempart.exe ui --emergency-account brk-glass-t0
```

Le navigateur s'ouvre sur `http://127.0.0.1:<port>`. L'écran « Collecte »
diagnostique puis collecte avec votre session Windows (ou un ticket Kerberos),
comme `doctor` et `collect` ; le snapshot est écrit dans le dossier de travail.
Sinon, choisissez un snapshot existant puis « Analyser » : le rapport affiché est celui d'`analyze --html`. Les exports sont
écrits dans le dossier de travail. Seule la collecte contacte vos contrôleurs de
domaine, et aucun mot de passe n'est saisi dans la page. Ctrl+C arrête le serveur.

Le tableau de bord a une vue « Direction » (risques métier et plan d'action) et
une vue « Technique » (catégories, indicateurs, corrections).
« Comparer » met deux snapshots côte à côte (avant, après) : changements du
Tier 0 et règles qui bougent. « Simuler » mesure l'effet d'un retrait avant de le
faire ; depuis « Chemins d'attaque », un clic simule la coupure.

« Exceptions » prépare le fichier d'exceptions et montre son effet sur le score
avant de l'enregistrer ; signez-le ensuite avec `rempart sign`. Toute
modification invalide la signature.

« Règles » reprend une règle du catalogue ou en crée une, l'essaie sur un
snapshot et l'enregistre dans `regles`. Pour que les analyses l'utilisent :

```powershell
.\rempart.exe ui --rules-dir regles --emergency-account brk-glass-t0
```

L'adresse affichée ne sert qu'une fois. Une extension du navigateur peut lire la
page : utilisez l'interface depuis un poste d'administration (PAW).

## 7. Aller plus loin
Forêt : `collect --forest` (fichier `rempart-foret-*.json`). Options : `rempart <commande> --help`, [README](../README.md), [règles](RULES.md).
