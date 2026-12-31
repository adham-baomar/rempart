<!-- README.md -->
# Rempart

**Audit de sécurité Active Directory et AD CS, en lecture seule.**

> **Projet gelé le 31/12/2026.** Maintenance et corrections de bugs seulement, plus de
> nouvelle fonctionnalité.
>
> - Dernière version publiée : **v4.0.0**. Le correctif de la simulation des chemins AD CS
>   est dans `main` mais dans aucune version publiée (voir [CHANGELOG.md](CHANGELOG.md)).
> - La table des CVE des contrôleurs de domaine est datée du **30/12/2026** et n'évolue
>   plus : « à jour » signifie à jour à cette date. Une table plus récente, signée, se passe
>   avec `--patch-table` et `--patch-signers`.
> - La CI ne se lance qu'à la main (onglet Actions, « Run workflow »).
> - `govulncheck ./...` au 31/12/2026 (Go 1.26.12, Linux et Windows) : aucune vulnérabilité
>   atteinte par le code. À la sortie de Go 1.28, la série 1.26 ne recevra plus de
>   correctifs : changer de version de Go avant toute nouvelle publication.

Rempart collecte l'état d'un domaine Active Directory et de son infrastructure de
certificats (AD CS), puis l'évalue avec un catalogue de règles ouvert. Pour chaque défaut,
il donne les objets en cause, la preuve et un script PowerShell de correction. Le résultat
est un score de maturité de 0 à 100, inspiré des niveaux de l'ANSSI, avec des liens vers
les points de contrôle ANSSI, les recommandations CIS et les techniques MITRE ATT&CK.

- **Lecture seule.** Le client LDAP ne sait faire que des recherches. SYSVOL et le registre
  des autorités sont ouverts en lecture seule. Rempart ne modifie jamais rien dans l'annuaire.
- **Hors ligne.** La collecte produit un snapshot JSON. Analyse, rapports et comparaisons se
  font ensuite sans connexion au domaine, sur n'importe quel poste.
- **Un seul binaire.** Écrit en Go, sans dépendance à installer, pour Windows, Linux et macOS.
- **Règles lisibles.** 150 règles YAML, validées par un schéma JSON. Vous pouvez en
  ajouter ou remplacer une règle intégrée sans recompiler.

> English summary: Rempart is a read-only Active Directory and AD CS security auditing tool.
> It collects a JSON snapshot over LDAP (plus SYSVOL ACLs and GPO content, and CA registry on Windows), then
> evaluates 150 YAML rules offline (privileged accounts, Kerberos, ESC1–ESC16 including ESC8 web enrollment relay and ESC10, control
> paths to Tier 0 and Tier 1 (OU-based tiering model), trusts, SID history, password policies including PSOs, LAPS, gMSA and LAPS password readers, cross-domain and cross-forest Tier 0 membership in multi-domain forests,
> authentication policy silos and Kerberos armoring for Tier 0, emergency accounts, offline PKI health (CRL, NTAuth, CDP/AIA/OCSP over HTTP),
> strong certificate mapping (KB5014754), RPC coercion interfaces on DCs, advanced audit policy of DCs and CAs, SMB encryption on DCs, AD Recycle Bin and krbtgt rotation, multi-hop attack paths, domain controller event logs and SACLs, Entra ID hybrid traces read from AD, directory hygiene: unsupported Windows, inactive accounts, AD backup age, RODC password replication, insecure DNS updates, invisible characters in SPNs, delegation to krbtgt, UPN collisions, borrowed domain controller names, forged password dates, dMSA creation and succession). It simulates fixes offline (what-if), suggests which control-path links to cut first, exports Pester tests, Sigma rules and an interactive attack-path graph, verifies RFC 3161 timestamps, correlates an Entra ID export with the AD snapshot, and outputs a 0–100 maturity score, JSON, standalone
> HTML and SARIF reports, and PowerShell remediation scripts that only simulate unless run
> with `-Apply`. Apache-2.0 licensed. The user interface is in French.

> **Portée de l'évaluation.** Rempart est un outil d'aide au rapprochement technique. Il
> n'est ni qualifié, ni certifié, ni approuvé par l'ANSSI ou le CIS. La matrice de conformité
> couvre 31 points de contrôle ANSSI Active Directory, 22 exigences du CIS Microsoft Windows
> Server 2022 Benchmark v5.1.0 et 21 exigences du CIS Microsoft Windows Server 2025 Benchmark
> v2.1.1, et non l'intégralité de ces référentiels. Ses rapports ne remplacent pas un audit
> mené par un prestataire qualifié PASSI.

## Sommaire

1. [Ce que Rempart vérifie](#ce-que-rempart-vérifie)
2. [Installation](#installation)
3. [Démarrage rapide](#démarrage-rapide)
4. [Authentification](#authentification)
5. [Droits nécessaires](#droits-nécessaires)
6. [Commandes](#commandes)
7. [Score de maturité](#score-de-maturité)
8. [Écrire ses propres règles](#écrire-ses-propres-règles)
9. [Sécurité de l'outil](#sécurité-de-loutil)
10. [Compiler depuis les sources](#compiler-depuis-les-sources)
11. [Licence](#licence)

## Ce que Rempart vérifie

| Catégorie | Règles | Exemples |
|---|---|---|
| Comptes privilégiés | 27 | date de mot de passe privilégié réécrite sans changement, userPrincipalName en collision avec un autre compte, nom d'un DC porté par un autre ordinateur, politique de réplication des RODC, compte Invité activé, comptes et ordinateurs inutilisés depuis plus de 180 jours, mot de passe apparent dans une description, mot de passe sans expiration ou non exigé (PASSWD_NOTREQD), krbtgt non renouvelé, DnsAdmins, adminCount orphelin, historique de SID, PSO plus faible que le domaine, appartenance au Tier 0 depuis un autre domaine ou une autre forêt, Tier 0 hors Protected Users ou hors silo d'authentification (TIER), comptes de secours sans protections compensatoires, compte et serveur Entra Connect hors du Tier 0 |
| Kerberos | 17 | SPN à caractères invisibles, délégation vers krbtgt, Kerberoasting et AS-REP roasting, délégation non contrainte, DES et RC4, délégation de TGT et mot de passe des approbations, blindage Kerberos (FAST) des DC, durées de vie des tickets, double rotation de krbtgt, clé de la connexion unique fluide (AZUREADSSOACC$) et AD FS (hybride) |
| PKI / AD CS | 26 | ESC1, ESC2, ESC3, ESC4, ESC6, ESC7, ESC8 (inscription web en HTTP ou sans EPA), ESC9, ESC10, ESC11, ESC13, ESC14, ESC15, ESC16, autorités faibles, mappage fort des certificats non appliqué (KB5014754), PKI isolée (CRL expirée, CDP, AIA et OCSP en HTTP, NTAuthCertificates, séparation des rôles et audit des autorités) |
| ACL et délégations | 27 | création de dMSA hors Tier 0 et dMSA successeur d'un compte privilégié (BadSuccessor), RBCD sur le Tier 0, DCSync, chemins de contrôle vers le Tier 0 (UO, GPO, SYSVOL, AdminSDHolder, lecture des mots de passe de gMSA et LAPS) et vers le Tier 1, serveurs hors tiering, filtrage des SID des approbations, lecteurs des mots de passe de gMSA, dMSA et LAPS par tier, chemins vers le Tier 2, délégations helpdesk, chemins d'attaque multi-sauts vers le Tier 0 (Kerberos, AD CS et administrateurs locaux imposés par GPO), accès aux clés racine KDS (Golden gMSA) |
| Protocoles et GPO | 52 | sous-réseaux des DC, sauvegarde de l'annuaire, mises à jour DNS non sécurisées, systèmes hors support (DC, serveurs et postes), MachineAccountQuota, politique de mots de passe et PSO, verrouillage, niveau fonctionnel, LAPS, mots de passe des préférences de GPO (cpassword), identifiants en clair dans les scripts de GPO et de NETLOGON, droits d'utilisateur accordés par GPO (SeDebug, SeBackup…, ouverture de session des comptes Tier 0), groupes restreints et groupes locaux des préférences (administrateurs et Bureau à distance des DC, du Tier 0 et du Tier 1), durcissement des DC (signature LDAP et SMB, liaison de canal, NTLMv1, Spouleur), NTLM sur les serveurs membres et les postes (NTLMv1/LM envoyés, hachage LM stocké, sécurité de session NTLMv2, audit NTLM des DC), protection de LSA (RunAsPPL) et Credential Guard, interfaces RPC de coercition (PetitPotam, DFSCoerce) et filtres RPC, audit avancé des DC (avec les défauts de Windows), chiffrement SMB des DC, corbeille Active Directory, journaux des DC (taille, ligne de commande, blocs PowerShell, transfert d'événements) et SACL des objets sensibles (`--collect-sacl`), dSHeuristics, SMBv1 et WDigest |

La liste complète, avec la condition exacte, les références et le script de correction de
chaque règle, est dans [docs/RULES.md](docs/RULES.md). Elle est générée par
`rempart rules --format markdown` et vérifiée par les tests.

## Installation

En réseau cloisonné, l'archive `rempart_<version>_airgap.zip` contient tout (binaires Windows et Linux, empreintes, règles, schémas, démonstration) : voir [docs/AIRGAP.md](docs/AIRGAP.md).

Le dépôt est privé : il faut y avoir accès pour télécharger une version. Téléchargez
l'archive de votre système depuis la page des versions (Releases) du dépôt, puis vérifiez
son empreinte avant de l'utiliser.

Sous Windows (PowerShell) :

```powershell
(Get-FileHash .\rempart_windows_amd64.zip -Algorithm SHA256).Hash.ToLower()
Select-String rempart_windows_amd64.zip .\SHA256SUMS
```

Sous Linux ou macOS :

```sh
sha256sum --check --ignore-missing SHA256SUMS
```

Les deux empreintes doivent être identiques. Décompressez ensuite l'archive : elle contient
le binaire `rempart` (ou `rempart.exe`), ce fichier, `SECURITY.md` et la licence.

## Démarrage rapide

Premier lancement : suivez le [guide de prise en main](docs/QUICKSTART.md) (droits, ports, air-gapped,
livrables, dépannage).

Sur un poste Windows joint au domaine, avec la session de l'auditeur :

```powershell
.\rempart.exe collect --domain corp.example --auth sspi
.\rempart.exe analyze .\rempart-corp.example-20261215-101500.json -o rapport.json --html rapport.html
start .\rapport.html
```

Depuis Linux, avec un compte d'audit et Kerberos :

```sh
read -rs RMP_PASSWORD && export RMP_PASSWORD
rempart collect --domain corp.example --auth kerberos -u auditeur@CORP.EXAMPLE
unset RMP_PASSWORD
rempart analyze rempart-corp.example-*.json -o rapport.json --html rapport.html
```

Pour une forêt de plusieurs domaines, avec le test des interfaces RPC de coercition et un
compte de secours déclaré (exclu des règles TIER, contrôlé par RMP-PRIV-015) :

```powershell
.\rempart.exe collect --domain corp.example --auth sspi --forest --probe all
.\rempart.exe analyze .\rempart-foret-corp.example-20261215-101500.json -o rapport.json --html rapport.html --emergency-account brk-glass-t0
```

Pour choisir quoi corriger d'abord, sans toucher à l'annuaire :

```powershell
.\rempart.exe simulate .\rempart-corp.example-20261215-101500.json --suggest 5
.\rempart.exe simulate .\rempart-corp.example-20261215-101500.json --remove-ace "GG-Support>svc-sql"
```

Pour prouver les corrections, les montrer et surveiller en attendant :

```powershell
$Snap = ".\rempart-corp.example-20261215-101500.json"
.\rempart.exe export $Snap --graph graphe.html --pester chemins.Tests.ps1 --sigma regles-sigma
Invoke-Pester .\chemins.Tests.ps1      # échoue tant qu'un chemin reste ouvert
```

Pour les comptes synchronisés avec Entra ID :

```powershell
.\rempart.exe entra script -o export-entra.ps1     # à lancer sur un poste connecté
.\rempart.exe entra $Snap --export entra-export.json
```

Pour suivre l'évolution entre deux audits :

```sh
rempart diff rapport-janvier.json rapport-fevrier.json --fail-on-regression
```

## Authentification

| `--auth` | Système | Remarques |
|---|---|---|
| `sspi` | Windows | Session Windows courante, sans mot de passe. Kerberos avec channel binding. **Recommandé**, et seul mode qui lit aussi SYSVOL, le registre des autorités et celui des contrôleurs de domaine. |
| `kerberos` | tous | Mot de passe, keytab (`--keytab`) ou cache de tickets (`--ccache`). Pas de FAST : un compte placé dans un silo d'authentification sera refusé (`KDC_ERR_POLICY`). |
| `ntlm` | tous | Mot de passe ou empreinte NT (`RMP_NTHASH`). Refusé pour les membres de Protected Users. |
| `simple` | tous | Bind simple, accepté seulement sur une connexion chiffrée. |
| `auto` | tous | Choix automatique : `sspi` sous Windows sans compte, `ntlm` avec `RMP_NTHASH` ou un DC donné par adresse IP, sinon `kerberos`. |

Le mot de passe n'est **jamais** accepté sur la ligne de commande, où il resterait dans
l'historique et la liste des processus. Rempart le lit, dans cet ordre, depuis la variable
`RMP_PASSWORD`, l'entrée standard (`--password-stdin`) ou une saisie masquée. En cas
d'échec d'authentification, Rempart ne réessaie pas, pour ne pas verrouiller le compte.

La connexion se fait en LDAPS par défaut (`--transport ldaps`), avec vérification du
certificat du DC. Si l'autorité interne n'est pas dans le magasin du système, passez-la
avec `--ca-file`. `--insecure-skip-verify` n'est à utiliser qu'en laboratoire.

## Droits nécessaires

Un **compte utilisateur standard du domaine suffit** pour la collecte LDAP, y compris les
ACL des objets : Rempart ne demande que le propriétaire et la DACL (contrôle SD_FLAGS), qui
sont lisibles par les utilisateurs authentifiés.

Trois collectes complémentaires, sous Windows avec `--auth sspi`, dépendent des droits de la
session :

- **ACL des dossiers de GPO dans SYSVOL** : lisibles par défaut par les utilisateurs du
  domaine. Désactivable avec `--no-sysvol`.
- **Contenu des GPO dans SYSVOL et scripts de NETLOGON** (préférences, scripts, droits d'utilisateur, groupes restreints et options de sécurité de GptTmpl.inf, clés de sécurité de Registry.pol et des préférences de registre) : lisibles
  par défaut par les utilisateurs du domaine. Un mot de passe trouvé n'est jamais conservé
  dans le snapshot ni affiché : seuls le fichier, la ligne ou l'élément, le compte et un
  extrait où le secret est remplacé par `********` le sont.
  Désactivable avec `--no-gpo-content` (`--no-sysvol` désactive aussi cette lecture).
- **Registre des autorités de certification** (ESC6, ESC7, ESC11, ESC16) : il faut que le
  service de registre à distance soit actif sur l'autorité et que le compte ait le droit de
  le lire, ce qui demande souvent d'être administrateur de l'autorité. Désactivable avec
  `--no-ca-registry`.
- **Inscription web AD CS** (ESC8) : Rempart envoie à chaque autorité d'entreprise, et aux
  services d'inscription (CES) publiés dans l'annuaire, une requête HTTP et HTTPS sans
  identifiants (`/certsrv/`) pour lire les schémas d'authentification proposés. Sous
  Windows avec `--auth sspi`, quand le certificat HTTPS est valide, deux jetons Kerberos de
  la session courante (avec et sans liaison de canal) vérifient si la protection étendue
  (EPA) est exigée ; aucune demande de certificat n'est faite. Seulement avec
  `--probe web`.
- **Registre des contrôleurs de domaine** (signature LDAP, liaison de canal,
  LmCompatibilityLevel, NoLMHash, sécurité de session et audit NTLM, RunAsPPL, signature SMB,
  type de démarrage du Spouleur, blindage Kerberos, mappage des certificats KB5014754 et
  Schannel, version et UBR de Windows, filtres RPC persistants) et **état du
  Spouleur** (gestionnaire de services) : il faut le service de registre à distance sur les
  DC et un compte administrateur du domaine. Sans cette lecture, les valeurs sont déduites
  des GPO appliquées aux DC, à défaut des valeurs par défaut de Windows. Désactivable avec
  `--no-dc-registry`.

- **Interfaces RPC de coercition** (MS-EFSR, MS-DFSNM), seulement avec
  `--probe rpc` : une requête de liaison DCE/RPC par canal nommé sur chaque DC,
  sans aucun appel de méthode. Un compte du domaine suffit en principe ; les filtres RPC
  persistants lus dans le registre des DC sont pris en compte.

- **SACL des objets sensibles** (racine du domaine, AdminSDHolder, groupes privilégiés, krbtgt,
  autorités), seulement avec `--collect-sacl` : le compte doit détenir `SeSecurityPrivilege`
  (« Gérer le journal d'audit et de sécurité »). Sans lui, RMP-AUDIT-005 à 007 sont non évaluées.

Sans droit particulier, la collecte LDAP lit aussi les silos et stratégies
d'authentification, les CRL publiées dans l'annuaire (`CN=CDP`), NTAuthCertificates, la
corbeille Active Directory et la version de clé de krbtgt. L'audit avancé des DC et des
autorités est déduit des fichiers `audit.csv` des GPO qui s'appliquent à eux.

**Points HTTP de la PKI** (CDP, AIA, OCSP) : Rempart envoie des requêtes GET sans
identifiants ni proxy aux URL publiées dans les certificats d'autorité et dans le registre
des autorités, puis vérifie les CRL, certificats et réponses OCSP obtenus. Seulement avec
`--probe pki`.

**Aucune sonde active n'est émise par défaut.** `--probe web,pki,rpc` (ou `all`) les
demande ; `--strict-passive` fait échouer la commande si l'une d'elles est demandée. Détail
des flux : [guide de prise en main](docs/QUICKSTART.md#sondes-actives-et-flux-émis).

Les serveurs membres et les postes de travail ne sont pas interrogés : leur durcissement
(NTLM, protection de LSA, Credential Guard) est déduit des GPO qui s'appliquent à eux
(`GptTmpl.inf`, `Registry.pol` et préférences de registre non ciblées), à défaut des valeurs
par défaut de Windows. Une valeur posée localement n'est pas vue.

Les stratégies de mot de passe affinées (PSO) ne sont lisibles par défaut que par les
Admins du domaine. Avec un compte standard, la collecte les signale comme illisibles et les
règles PSO sont marquées non évaluées.

Quand une source manque, les règles qui en dépendent sont marquées **non évaluées** et ne
comptent pas dans le score. Elles ne sont jamais comptées comme conformes.

## Commandes

| Commande | Rôle |
|---|---|
| `rempart ui` | Interface dans le navigateur, sur 127.0.0.1 : collecte et diagnostic (SSPI ou ticket Kerberos, aucun mot de passe saisi), tableau de bord « Direction » et « Technique », comparaison, simulation, exceptions, règles et exports. `--dir`, `--port`, `--no-browser`, `--idle-timeout`, `--rules-dir`, `--emergency-account`. [Guide](docs/QUICKSTART.md#interface-dans-le-navigateur). |
| `rempart wizard` | Assistant pas à pas sur un terminal : quelques questions (but, authentification, sondes, chiffrement, comptes de secours, tiering, simulation), puis les commandes équivalentes, affichées et lancées sur confirmation. Ne demande aucun mot de passe et n'enregistre rien. |
| `rempart doctor` | Avant une collecte : essaie en lecture seule, avec les mêmes options que `collect`, le dossier de sortie, la connexion, le certificat, l'horloge, l'authentification, les lectures LDAP, SYSVOL, les registres distants, la SACL et les sondes demandées. Indique les règles qui ne seront pas évaluées. N'écrit aucun snapshot ; code 1 si un contrôle est en échec. |
| `rempart collect` | Collecte en lecture seule et écrit un snapshot JSON réservé au compte courant. `--forest` collecte tous les domaines de la forêt dans un seul fichier `rempart-foret-<racine>-<date>.json` (`--domain-server domaine=DC` pour imposer un DC). `--probe web,pki,rpc` émet les sondes actives, désactivées par défaut (`--strict-passive` les interdit) ; `--collect-sacl` lit les SACL des objets sensibles (RMP-AUDIT-005 à 007, compte avec `SeSecurityPrivilege`) ; `--no-ca-registry`, `--no-dc-registry`, `--no-gpo-content`, `--no-sysvol`, `--no-acl` désactivent une collecte. Sur un terminal, une ligne de progression (étape, objets lus, durée) remplace les journaux ; `--log-level info` les rétablit. |
| `rempart inspect <snapshot>` | Affiche les données enrichies : comptes privilégiés, tiering détecté (UO, objets et serveurs Tier 1, chemins vers le Tier 1), autorités, modèles. Sur une collecte de forêt : liste des domaines puis chaque domaine (`--domain` pour n'en afficher qu'un). |
| `rempart keygen` | Crée la paire de clés qui chiffre les snapshots : `collect --encrypt-to rempart-cle.txt.pub` chiffre (le poste de collecte ne peut pas relire), `analyze`, `inspect` et `merge` lisent avec `--identity rempart-cle.txt`. Format [age](https://age-encryption.org), clés hybrides X25519 + ML-KEM-768. La phrase de passe est demandée au terminal ou lue dans `RMP_KEY_PASSPHRASE`. Les rapports restent en clair. |
| `rempart sign <fichier>… --key <clé>` | Signe des preuves (snapshot, rapports) avec la clé Ed25519 de l'auditeur (`keygen --sign`, ou une clé `ssh-keygen`) : écrit `<fichier>.sig`. |
| `rempart verify <fichier>… --signers <liste>` | Vérifie ces signatures contre une clé publique ou une liste `allowed_signers`. |
| `rempart analyze <snapshot>` | Évalue les règles. `latest` à la place du fichier prend le snapshot le plus récent du dossier courant, d'après la date dans son nom, et l'affiche (aussi pour `inspect`, `simulate`, `export`, `entra`). `-o` rapport JSON, `--html` rapport HTML autonome (avec une synthèse de deux pages pour la direction sur un domaine), `--sarif` export SARIF 2.1.0, `--csv` export CSV des défauts (un objet par ligne, `;` et BOM UTF-8 pour Excel ; `--csv-delimiter`, `--csv-no-bom`), `--matrix-csv` matrice de conformité (exigence → règle → preuve → statut), `--exceptions` fichier d'acceptations de risque (règle + objets nommés, justification, approbateur, date, échéance 12 mois au plus ; voir `docs/exceptions.example.yaml`), `--exceptions-signers` clé publique (`.pub`) ou liste allowed_signers : exige que le fichier d'exceptions soit signé (`rempart sign --key <clé> exceptions.yaml`), sinon l'analyse s'arrête ; le rapport nomme le signataire, `--tier0-ou` / `--tier1-ou` / `--tier2-ou` UO de tiering imposées (sinon détection des UO nommées T0, T1, T2, Tier 1…), `--baseline` rapport JSON d'un audit précédent (tendance dans le rapport HTML : flèche par règle et par exigence, score avant/après), `--rules-dir` règles supplémentaires, `--emergency-account` compte de secours (répétable, « compte » ou « DOMAINE\compte » ; le RID 500 l'est toujours), `--patch-table` avec `--patch-signers` table signée des correctifs des DC à la place de la table intégrée (même format que `internal/enrich/patchtable.json`, aussi pour `simulate` et `merge`). Sur une collecte de forêt : rapport de forêt (score du domaine le plus faible, constats AD CS regroupés, une section par domaine), ou `--domain` pour un seul domaine. |
| `rempart simulate <snapshot>` | Simule une correction sans rien modifier : `--remove-member "membre>groupe"`, `--remove-ace "qui>objet"`, `--unlink-gpo "gpo>conteneur"` (répétables, noms ou DN). `--suggest N` propose jusqu'à N coupures dans l'ordre le plus rentable. Rejoue l'analyse et montre les chemins vers le Tier 0 fermés, les comptes encore exposés, les règles qui changent et le score. `--format json`, `--domain` sur une forêt, mêmes options de tiering et de compte de secours qu'`analyze`. |
| `rempart entra <snapshot> --export <entra.json>` | Corrélation Entra ID hors ligne : administrateurs cloud synchronisés depuis l'AD (et comptes AD qui peuvent les prendre), comptes du Tier 0 synchronisés, administrateurs sans MFA, écarts d'activation. `rempart entra script` écrit le script d'export Microsoft Graph, en lecture seule. |
| `rempart timestamp request\|verify <fichier>` | Horodatage RFC 3161 hors ligne : `request` écrit la demande (`.tsq`) à transmettre à votre autorité de temps, `verify --token <réponse.tsr> --ca <racines.pem>` contrôle l'empreinte, la signature et la chaîne. |
| `rempart export <snapshot>` | `--graph <graphe.html>`, graphe interactif hors ligne des chemins vers le Tier 0 : un clic coupe un lien à l'écran. Pour chaque chemin : `--pester <fichier.Tests.ps1>`, tests en lecture seule qui échouent tant que le chemin reste ouvert (Pester 3.4 ou 5, module ActiveDirectory), et `--sigma <dossier>`, règles Sigma de surveillance du journal Sécurité des DC. `--domain` sur une forêt, mêmes options de tiering et de compte de secours qu'`analyze`. |
| `rempart diff <ancien> <nouveau>` | Compare deux rapports (de domaine, ou de forêt domaine par domaine) : défauts apparus, aggravés, corrigés, et exigences (matrice de conformité) passées en défaut, corrigées, acceptées. `--fail-on-regression` rend le code 3 en cas de recul. |
| `rempart drift <référence> <actuel>` | Dérive du Tier 0 entre deux snapshots d'un même domaine : membres des groupes privilégiés, comptes entrés ou sortis, contrôleurs de domaine, attributs des comptes Tier 0, délégations vers un DC ou krbtgt, droits et propriétaires (ACE explicites), GPO appliquées au Tier 0, AD CS et approbations. `!` signale ce qui élargit l'exposition ; une donnée absente d'un côté est « non comparable ». `latest` accepté, `-o` JSON, `--format`, `--domain`, `--identity`, mêmes options de tiering qu'`analyze`. `--reference-signers` exige une référence signée (`rempart sign`), `--fail-on-change` rend le code 3 en cas de changement ou d'élément non comparable (tâche planifiée). |
| `rempart merge <forêt1> <forêt2>…` | Rapport d'entreprise hors ligne : rapproche plusieurs collectes de forêt (une par forêt, identifiants distincts), relie les approbations aux forêts auditées et signale le maillon faible (RMP-ENT-001 à 003), les chemins d'une forêt vers le Tier 0 d'une autre et l'historique des SID accepté depuis une forêt exposée (RMP-ENT-004 et 005). `-o`, `--html`, `--format`, `--exceptions` (constats RMP-ENT, objet repris de « objet(s) : ») avec `--exceptions-signers` et `--matrix-csv` (matrice de conformité des approbations). |
| `rempart rules` | Liste les règles (`--format text`, `markdown` ou `json`) et valide celles de `--rules-dir`. |
| `rempart version` | Affiche la version, le commit et la date de compilation. |

Chaque rapport porte un bloc « Traçabilité de la preuve » : SHA-256 des fichiers analysés (à
recalculer avec `sha256sum` ou `Get-FileHash`), du catalogue de règles (celui d'origine est
affiché par `rempart version`) et du fichier d'exceptions. Une règle remplacée ou ajoutée par
`--rules-dir` est signalée en tête du rapport.

### Signer les preuves

```sh
rempart keygen --sign                      # une fois : rempart-signature et rempart-signature.pub
rempart sign snapshot.json rapport.json rapport.html --key rempart-signature
rempart verify snapshot.json rapport.json rapport.html --signers rempart-signature.pub
```

La signature prouve qu'un fichier n'a pas changé depuis que l'auditeur l'a signé, pas que la
collecte était honnête. Elle ne porte pas de date. Remettez la clé publique au destinataire par un
canal sûr, pas avec les fichiers qu'elle vérifie. Le format est celui d'OpenSSH, vérifiable sans
Rempart :

```sh
ssh-keygen -Y verify -f signataires -I auditeur -n rempart-evidence -s rapport.json.sig < rapport.json
```

où `signataires` contient une ligne « auditeur ssh-ed25519 AAAA… ».

`rempart <commande> --help` donne toutes les options. Codes de sortie : 0 succès, 1 erreur,
2 erreur d'utilisation, 3 régression détectée par `diff`, 130 interruption.

Le rapport HTML d'un domaine s'ouvre sur la « Vue Direction / COMEX » (indicateurs clés,
graphiques et synthèse) ; la « Vue Technique / Admin » donne le détail. Il porte trois
graphiques SVG : jauge du score, profil par domaine et défauts par gravité et effort.
L'impression suit la vue affichée.
Pour tracer l'évolution du score, conserver le rapport JSON de chaque audit
(`analyze -o historique/AAAA-MM-JJ.json`) puis passer `--history historique`. Le rapport HTML est un fichier unique, sans ressource externe ni connexion réseau. Il est
protégé par une politique CSP stricte et peut être transmis tel quel.

## Score de maturité

Le score va de 0 à 100 ; plus il est haut, meilleur est le domaine. Il est calculé en deux
temps :

1. **Niveau de maturité de 1 à 5.** Le niveau est fixé par le défaut le plus grave encore
   présent, comme dans la démarche de l'ANSSI. Un seul défaut critique limite le domaine au
   niveau 1, quel que soit le reste.
2. **Position dans le niveau.** Un score brut, pondéré par la gravité et le nombre d'objets
   en défaut, place le domaine à l'intérieur de la bande de son niveau.

Rempart donne aussi un score par catégorie, les règles à corriger pour passer au niveau
suivant, et une liste de **gains rapides** classés par gain de score et par effort. Le
score est marqué « indicatif » quand trop de règles n'ont pas pu être évaluées.

## Écrire ses propres règles

Une règle est un fichier YAML : identifiant, gravité, catégorie, collection d'objets à
parcourir, condition écrite en [expr](https://expr-lang.org/), message de preuve et
correction. L'identifiant suit la forme `RMP-<CATÉGORIE>-NNN` ; réservez la plage 900-999
à vos règles locales. Exemple complet et valide :

```yaml
id: RMP-PRIV-901
schema_version: 1
revision: 1
status: stable
title: Comptes de service (SPN) dont le mot de passe a plus d'un an
description: >
  Un compte utilisateur actif porte un SPN et son mot de passe n'a pas été
  changé depuis plus d'un an : il reste exposé longtemps au Kerberoasting.
category: privileged_accounts
severity: medium
anssi_level: 3
weight: 3
saturation: 5
tiering: any
references: {}
target:
  collection: users
  requires: [ldap]
condition:
  engine: expr
  where: obj.enabled && len(obj.servicePrincipalNames) > 0 && obj.passwordAgeDays > 365
evidence:
  fields: [sAMAccountName, distinguishedName, passwordAgeDays]
  message: "{{ .sAMAccountName }} : SPN et mot de passe âgé de {{ .passwordAgeDays }} jours."
remediation:
  summary: Changer le mot de passe, ou migrer le compte vers un gMSA.
  effort: 2
  powershell: |
    # Diagnostic en lecture seule.
    Get-ADUser -Filter 'servicePrincipalName -like "*"' -Properties PasswordLastSet |
      Select-Object SamAccountName, PasswordLastSet
```

```sh
rempart rules --rules-dir ./mes-regles                       # valide et liste toutes les règles
rempart analyze snapshot.json --rules-dir ./mes-regles       # évalue avec les règles intégrées
```

Si la condition dépend d'une donnée qui peut manquer sur un objet (registre d'une machine
éteinte, par exemple), déclarez-le avec `condition.unknown` : ces objets ne sont pas évalués, et la
règle n'est jamais « conforme » tant qu'il en reste un.

Une règle de même identifiant qu'une règle intégrée la remplace. Le format complet est
décrit par [schemas/rule.schema.json](schemas/rule.schema.json), et
[CONTRIBUTING.md](CONTRIBUTING.md) explique comment proposer une règle.

## Sécurité de l'outil

- Le snapshot contient des données sensibles (comptes, groupes, ACL, configuration PKI)
  mais **aucun secret** : ni mot de passe, ni empreinte, ni ticket. Rempart écrit snapshots
  et rapports pour le seul compte courant ([détails](docs/QUICKSTART.md#1-avant-de-commencer)), de façon atomique. Traitez-les tout de même comme des
  documents confidentiels.
- Les scripts de correction ne font qu'une **simulation** par défaut. Ils ne modifient
  quelque chose qu'avec `-Apply`, et sauvegardent l'état avant toute modification. Pour une
  action irréversible, Rempart ne fournit qu'un diagnostic en lecture seule. Relisez
  toujours un script avant de l'exécuter.
- Les binaires publiés sont accompagnés d'un fichier `SHA256SUMS`.
- `rempart.exe` porte une ressource de version et peut être signé en Authenticode, pour des
  règles d'éditeur AppLocker ou WDAC : [CODE-SIGNING.md](docs/CODE-SIGNING.md).

Pour signaler une vulnérabilité, suivez [SECURITY.md](SECURITY.md).

## Compiler depuis les sources

Go 1.26 ou plus récent est nécessaire.

```sh
go mod download
go vet ./...
go test -race ./...
go build -trimpath -ldflags "-s -w -X github.com/adham-baomar/rempart/internal/cli.version=v4.0.0" -o rempart ./cmd/rempart
```

Compilation pour Windows depuis Linux ou macOS :

```sh
GOOS=windows GOARCH=amd64 go build -trimpath -o rempart.exe ./cmd/rempart
```

Après une modification de règle, regénérez la documentation :

```sh
RMP_UPDATE_DOCS=1 go test ./internal/cli -run TestRulesDoc
```

## Licence

Rempart est distribué sous [licence Apache 2.0](LICENSE).

Rempart est un outil d'audit défensif. Ne l'utilisez que sur des systèmes que vous êtes
autorisé à auditer.
