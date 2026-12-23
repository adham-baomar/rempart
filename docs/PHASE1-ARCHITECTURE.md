<!-- docs/PHASE1-ARCHITECTURE.md -->
# Rempart — Phase 1 : architecture, format des règles, scoring, feuille de route

> Statut : **validé le 10/12/2026** (Phase 2 lancée).
> Date : 10/12/2026 · Cible : Go 1.26+ (requis par go-ldap v3.4.15) · Licence proposée : Apache-2.0

---

## 0. Nom du projet

Nom retenu le 10/12/2026 : **Rempart** (binaire `rempart`, préfixe des règles `RMP-`).
Le nom de code initial « AD-Sentinel » a été abandonné pour éviter la confusion avec Microsoft Sentinel.
Module Go provisoire : `github.com/adham-baomar/rempart` (modifiable avec `go mod edit -module` tant que rien n'est publié).
Version minimale de Go : 1.26 (imposée par go-ldap v3.4.15 ; avec GOTOOLCHAIN=auto, une installation 1.21+ télécharge la bonne version toute seule).


---

## 1. Principes d'architecture

1. **Lecture seule par construction.** Le client LDAP interne n'expose que `Search` : aucune méthode `Modify/Add/Delete` n'est accessible au reste du code. Un test CI (`go vet` + analyseur `forbidwrite`) échoue si `ldap.NewModifyRequest`, `ldap.NewAddRequest`, etc. apparaissent hors des tests.
2. **Pipeline découplé en 5 étapes**, chacune sérialisable :
   ```
   Collect ──► Snapshot (JSON brut, versionné) ──► Enrich ──► Evaluate (règles YAML) ──► Score ──► Report (HTML/JSON/SARIF)
   ```
   Le *snapshot* brut peut être produit sur le PAW (`rempart collect`) puis analysé ailleurs (`rempart analyze snapshot.json.zst`). Ça rend aussi les règles testables hors-ligne avec des fixtures.
3. **Binaire unique, CGO_ENABLED=0**, règles et schéma embarqués via `go:embed`, surchargeables avec `--rules-dir`.
4. **Les règles ne parlent jamais LDAP.** Elles s'évaluent sur un **modèle normalisé et enrichi** (ex. `user.privileged`, `template.enrollmentRights[].principal.lowPrivileged`). La complexité (SID, ACE, appartenance transitive) est en Go, testée unitairement ; la règle YAML reste lisible par un contributeur non-développeur.
5. **Dégradation propre.** Une règle qui dépend d'une source non collectée (ex. RPC vers la CA) passe en `not_evaluated`, n'entre pas dans le score, et réduit l'indicateur de **couverture** affiché à côté du score.

---

## 2. Arborescence du projet

```
rempart/
├── cmd/
│   └── rempart/
│       └── main.go                    # point d'entrée minimal → internal/cli
├── internal/
│   ├── cli/                           # commandes cobra
│   │   ├── root.go                    # flags globaux, logging slog
│   │   ├── collect.go                 # rempart collect  → snapshot
│   │   ├── analyze.go                 # rempart analyze  → résultats + rapports
│   │   ├── audit.go                   # collect + analyze en une passe
│   │   ├── diff.go                    # rempart diff t1.json t2.json
│   │   └── rules.go                   # rempart rules lint|list|test
│   ├── config/
│   │   ├── config.go                  # fichier rempart.yaml (cibles, auth, sorties)
│   │   └── tiering.go                 # déclaration des actifs Tier 0/1/2
│   ├── collector/
│   │   ├── collector.go               # interface Source, orchestration (errgroup), métadonnées de collecte
│   │   ├── ldap/
│   │   │   ├── conn.go                # dial LDAP/LDAPS/StartTLS, timeouts, choix DC (SRV _ldap._tcp.dc._msdcs)
│   │   │   ├── readonly.go            # wrapper Search-only (garantie lecture seule)
│   │   │   ├── auth.go                # simple bind, NTLM (mdp ou hash), Kerberos
│   │   │   ├── auth_sspi_windows.go   # SSO Windows (SSPI) — build tag windows
│   │   │   ├── auth_gssapi.go         # Kerberos gokrb5 (ccache/keytab/mdp) — Linux
│   │   │   ├── paging.go              # contrôle paged results (1.2.840.113556.1.4.319)
│   │   │   ├── sdflags.go             # contrôle SD_FLAGS (1.2.840.113556.1.4.801) : OWNER|GROUP|DACL (pas de SACL)
│   │   │   ├── rootdse.go             # naming contexts, niveaux fonctionnels, DC courant
│   │   │   ├── domain.go              # politique de mdp, MAQ, krbtgt, niveaux fonctionnels
│   │   │   ├── users.go  groups.go  computers.go  ous.go  gpos.go  trusts.go
│   │   │   ├── schema.go              # schemaIDGUID + controlAccessRight (GUID → nom)
│   │   │   └── adcs.go                # CN=Public Key Services,CN=Services,CN=Configuration
│   │   ├── smb/                       # (Phase 9) SYSVOL : GptTmpl.inf, Registry.pol, GPP cpassword
│   │   └── rpc/                       # (Phase 9) CA : EditFlags (ESC6), InterfaceFlags (ESC11), sécurité CA (ESC7)
│   ├── winsec/                        # parseur binaire maison [MS-DTYP] — zéro dépendance
│   │   ├── sid.go                     # SID binaire ↔ chaîne, SID bien connus
│   │   ├── guid.go                    # GUID mixed-endian Windows
│   │   ├── descriptor.go              # SECURITY_DESCRIPTOR_RELATIVE (offsets, flags de contrôle)
│   │   ├── acl.go  ace.go             # ACL, ACE standard / objet (ObjectType, InheritedObjectType)
│   │   ├── accessmask.go              # ADS_RIGHT_* + droits génériques
│   │   ├── rights.go                  # GUIDs d'extended rights (Enroll, AutoEnroll, DCSync, ForceChangePassword…)
│   │   └── sddl.go                    # rendu SDDL pour les preuves du rapport
│   ├── model/                         # modèle normalisé versionné (schema_version)
│   │   ├── snapshot.go                # Snapshot { Meta, Domains, Users, …, CertTemplates, CertAuthorities }
│   │   ├── principal.go  acl.go  adcs.go  trust.go  gpo.go
│   │   └── finding.go                 # Finding, RuleResult, Status
│   ├── enrich/
│   │   ├── sidresolver.go             # SID → objet (y compris SID bien connus et étrangers)
│   │   ├── membership.go              # appartenance transitive (primaryGroupID inclus)
│   │   ├── privileged.go              # ensemble privilégié (groupes protégés, AdminSDHolder)
│   │   ├── adcs.go                    # EKU effectifs, droits d'inscription effectifs, templates publiés
│   │   └── graph.go                   # graphe de contrôle (ACE, membres, owner, GPO links) pour le tiering
│   ├── rules/
│   │   ├── loader.go                  # chargement FS embarqué + --rules-dir
│   │   ├── validate.go                # validation JSON Schema + compilation expr à froid
│   │   ├── functions.go               # helpers exposés aux expressions (hasFlag, intersects, daysSince…)
│   │   └── evaluate.go                # évaluation parallèle, collecte des preuves
│   ├── scoring/
│   │   ├── score.go                   # formule (section 5)
│   │   └── quickwins.go               # top 5 impact/effort
│   ├── tiering/
│   │   └── violations.go              # chemins de contrôle non-Tier0 → Tier0
│   ├── diff/
│   │   └── diff.go                    # dérives entre deux exports
│   └── report/
│       ├── json/  writer.go           # export JSON (schéma versionné)
│       ├── sarif/ writer.go           # SARIF 2.1.0 (structs maison, ~150 lignes)
│       └── html/
│           ├── render.go              # html/template + go:embed, sortie single-file
│           ├── charts.go              # SVG inline généré côté Go (jauge, radar, barres) — pas de CDN
│           └── templates/  report.gohtml  style.css  app.js   # JS vanilla pour filtres/tri
├── rules/                             # bibliothèque de règles communautaire
│   ├── embed.go                       # //go:embed ad adcs
│   ├── ad/{privileged,kerberos,acl,protocols}/…yaml
│   └── adcs/{templates,ca,pki-objects}/…yaml
├── schemas/
│   ├── rule.schema.json               # JSON Schema des règles (lint + CI)
│   └── report.schema.json             # schéma de l'export JSON
├── testdata/
│   ├── sd/                            # descripteurs binaires réels (.bin) + SDDL attendu
│   ├── snapshots/                     # mini-forêts JSON pour tester les règles
│   └── rules/                         # cas positifs/négatifs par règle (*.test.yaml)
├── tools/forbidwrite/                 # analyseur go/analysis : interdit les écritures LDAP
├── docs/                              # ce document, guide contributeur, catalogue des règles
├── .github/workflows/ci.yml           # lint, test, rules lint, build matrice win/linux/darwin
├── .goreleaser.yaml                   # binaires signés (cosign), SBOM, checksums
├── Makefile
├── go.mod
└── LICENSE
```

---

## 3. Bibliothèques Go recommandées (vérifiées le 10/12/2026)

| Besoin | Choix | Pourquoi / remarques |
|---|---|---|
| LDAP / LDAPS | **`github.com/go-ldap/ldap/v3`** (v3.4.15, oct. 2026) | Pagination (`SearchWithPaging`), contrôle **`ControlMicrosoftSDFlags`** (OID 1.2.840.113556.1.4.801, indispensable pour lire `nTSecurityDescriptor` sans droits SACL), binds **NTLM** (mdp ou hash) et **GSSAPI**. |
| Kerberos (Linux) | **`github.com/jcmturner/gokrb5/v8`** via le client `gssapi` de go-ldap | ccache (`KRB5CCNAME`), keytab ou mot de passe. |
| SSO Windows | client **SSPI** de go-ldap (`gssapi`, build tag windows) | Exécution depuis le PAW avec le ticket de la session, sans saisir de mot de passe. |
| `nTSecurityDescriptor` | **Parseur maison `internal/winsec`** | Format stable et documenté ([MS-DTYP] §2.4) ; ~600 lignes testables ; contrôle total sur les ACE objet et l'héritage, ce qui compte pour un outil d'audit. Références/oracles de test : `github.com/huner2/go-sddlparse` (MIT, `SDDLFromBinary`), `github.com/kgoins/go-winacl`. Sous Windows, tests différentiels contre `ConvertSecurityDescriptorToStringSecurityDescriptor` (`golang.org/x/sys/windows`). |
| RPC / SMB (optionnel, phase 9) | **`github.com/oiweiwei/go-msrpc`** | NTLM/Kerberos/SPNEGO, MS-ICPR, MS-WCCE, **MS-CSRA** (config CA : ESC6/7/11/16), MS-RRP (registre : ESC9/10), MS-SAMR, MS-LSAD. Pas de release taguée : épingler un commit. |
| Moteur d'expressions | **`github.com/expr-lang/expr`** (v1.17.x) | Syntaxe proche de Go, compilation à froid, typage vérifié, sandbox (pas d'I/O), très rapide. Alternative sérieuse : `cel-go`, plus verbeux pour des contributeurs. |
| YAML | **`go.yaml.in/yaml/v3`** | `gopkg.in/yaml.v3` n'est plus maintenu ; `go.yaml.in` est le fork officiel repris par l'organisation YAML. |
| Validation des règles | **`github.com/santhosh-tekuri/jsonschema/v6`** | JSON Schema 2020-12, messages d'erreur précis pour `rules lint`. |
| CLI | **`github.com/spf13/cobra`** | Standard de fait. |
| Concurrence | `golang.org/x/sync/errgroup` | Collecte parallèle bornée. |
| Logs, templates, JSON | stdlib : `log/slog`, `html/template`, `embed`, `encoding/json` | Zéro dépendance pour le rapport HTML (SVG généré en Go, JS vanilla inline). |
| Compression snapshot | `github.com/klauspost/compress/zstd` | Snapshots de grosses forêts (×10 à ×20). |
| Build / release | GoReleaser + cosign + SBOM (syft) | Binaires Windows/Linux/macOS reproductibles et signés. |

**Point à valider en Phase 2 :** sur un DC qui exige la signature LDAP ou le *channel binding*, la voie sûre est LDAPS (636) ou StartTLS. Je testerai le bind NTLM/GSSAPI de go-ldap contre ces durcissements et je documenterai la matrice qui fonctionne.

---

## 4. Format des règles YAML

Le schéma formel est dans [`schemas/rule.schema.json`](../schemas/rule.schema.json). Les deux exemples complets sont :
- [`rules/ad/kerberos/RMP-KRB-001.yaml`](../rules/ad/kerberos/RMP-KRB-001.yaml) — comptes privilégiés Kerberoastables (ANSSI `vuln1_spn_priv`)
- [`rules/adcs/templates/RMP-PKI-001.yaml`](../rules/adcs/templates/RMP-PKI-001.yaml) — ESC1

### 4.1 Champs

| Champ | Type | Rôle |
|---|---|---|
| `id` | `RMP-<CAT>-NNN` | Identifiant stable. `CAT` ∈ PRIV, KRB, PKI, ACL, PROTO. |
| `schema_version` | entier | Version du format (1). |
| `revision` | entier | Incrémenté à chaque modification de logique (le diff le signale). |
| `status` | `stable` · `experimental` · `deprecated` | Les `experimental` sont rapportées mais **hors score**. |
| `title`, `description` | texte | Affichés dans le rapport. `i18n` (optionnel) pour l'anglais. |
| `category` | `privileged_accounts` · `kerberos` · `pki_adcs` · `acl_delegation` · `protocols_gpo` | Sous-scores. |
| `severity` | `critical` · `high` · `medium` · `low` · `info` | Affichage et exposition (section 5). |
| `anssi_level` | 1 à 4 | Niveau plafond si la règle échoue (logique ANSSI). |
| `weight` | 1 à 10 | Poids dans le sous-score de catégorie. |
| `saturation` | entier ≥ 1 | Nombre d'objets à partir duquel l'exposition est maximale. |
| `references` | `anssi[]`, `cis[]`, `mitre[]`, `links[]` | `anssi[].relation` = `exact` ou `related`. |
| `target.collection` | `users`, `groups`, `computers`, `ous`, `gpos`, `trusts`, `domains`, `cert_templates`, `cert_authorities`, `acl_edges` | Collection itérée. |
| `target.requires` | `ldap`, `ldap_sd`, `smb_sysvol`, `rpc_ca`, `rpc_registry` | Sources nécessaires ; sinon `not_evaluated`. |
| `condition.engine` | `expr` | Moteur (extensible). |
| `condition.where` | expression | Évaluée **par objet** (`obj`) ; `true` = constat. Accès au contexte via `ctx`. |
| `condition.aggregate` | expression (option) | Pour les règles globales (ex. `count > 0`, MAQ > 0). |
| `evidence.fields` | liste | Attributs recopiés dans le constat. |
| `evidence.message` | template Go | Ligne lisible par objet. |
| `tiering` | `tier0_only`, `any` | Pondération ×1,5 si l'objet est Tier 0 (`tier0_only` = ne s'applique qu'à T0). |
| `remediation.summary` | texte | Correctif en une phrase. |
| `remediation.effort` | 1 à 5 | 1 = un clic/une commande, 5 = projet. Utilisé par les Quick Wins. |
| `remediation.powershell` | script | **Toujours en `-WhatIf` par défaut**, avec garde-fous. |
| `remediation.references` | liens | Documentation Microsoft/ANSSI. |

### 4.2 Fonctions disponibles dans les expressions

`hasFlag(int, mask)`, `intersects(listA, listB)`, `daysSince(time)`, `isWellKnownLowPriv(sid)`, plus les builtins expr (`any`, `all`, `filter`, `count`, `len`, `let`). Variables : `obj` (objet courant), `ctx.domain`, `ctx.forest`, `ctx.tier0`, `ctx.now`.

### 4.3 Tests de règles

Chaque règle peut avoir un fichier `testdata/rules/<ID>.test.yaml` avec des objets positifs et négatifs ; `rempart rules test` échoue si un cas ne donne pas le résultat attendu. C'est la condition pour fusionner une contribution.

---

## 5. Algorithme de scoring (0 = critique, 100 = état de l'art)

### 5.1 Idée

On combine deux lectures :
- **la maturité ANSSI** : on n'atteint le niveau *N* que si aucune anomalie de niveau < *N* n'est présente. Elle détermine une **bande** de score ;
- **un score brut pondéré** qui positionne le domaine *à l'intérieur* de sa bande, pour que chaque correction fasse bouger le score.

Propriété garantie : **corriger un constat ne fait jamais baisser le score** (monotonie), et un seul constat de niveau 1 suffit à empêcher de dépasser 25/100.

### 5.2 Formules

Pour chaque règle *r* évaluée et applicable, avec *nᵣ* objets en défaut :

**Exposition**

$$
e_r = \begin{cases} 0 & n_r = 0 \\ 1 & \text{severity}_r = \text{critical} \\ 0{,}6 + 0{,}4 \cdot \min\!\left(1,\ \dfrac{\log_2(1+n_r)}{\log_2(1+K_r)}\right) & \text{sinon} \end{cases}
$$

(*Kᵣ* = `saturation`, défaut 10. Un seul objet coûte déjà 60 % du poids : en AD, une seule faille suffit souvent.)

**Pénalité** : $p_r = \min(w_r,\ w_r \cdot e_r \cdot t_r)$, avec $t_r = 1{,}5$ si au moins un objet en défaut est Tier 0, sinon 1.

**Score brut de catégorie c** :

$$
R_c = 100 \cdot \left(1 - \frac{\sum_{r \in c} p_r}{\sum_{r \in c} w_r}\right)
$$

**Maturité de catégorie** : $M_c = \min(\{L_r : r \in c,\ n_r > 0\} \cup \{5\})$ où $L_r$ = `anssi_level`.

**Bandes** : $B(0)=0,\ B(1)=25,\ B(2)=50,\ B(3)=75,\ B(4)=90,\ B(5)=100$.

**Sous-score de catégorie** :

$$
S_c = B(M_c - 1) + \big(B(M_c) - B(M_c - 1)\big) \cdot \frac{R_c}{100}
$$

**Score global** : $R = \sum_c \alpha_c R_c$ avec les poids de catégorie
α = Comptes privilégiés 0,25 · Kerberos 0,20 · PKI/AD CS 0,20 · ACL/Délégations 0,20 · Protocoles/GPO 0,15 ;
$M = \min_c M_c$ ; puis

$$
S = B(M - 1) + \big(B(M) - B(M - 1)\big) \cdot \frac{R}{100}
$$

**Couverture** : $C = \sum_{\text{évaluées}} w_r / \sum_{\text{applicables}} w_r$. Si $C < 0{,}7$, le score est marqué « indicatif » dans le rapport.

### 5.3 Exemple chiffré

| Catégorie | Constats | R_c | M_c | S_c |
|---|---|---|---|---|
| Comptes privilégiés | 1 règle niv. 2 | 80 | 2 | 25 + 25×0,80 = **45** |
| Kerberos | RMP-KRB-001 (critique, niv. 1, w=10) + 1 règle niv. 3 (w=4, 3 objets → e=0,83) ; Σw=40 | 66,7 | 1 | 0 + 25×0,667 = **16,7** |
| PKI/AD CS | ESC1 (niv. 1) | 70 | 1 | **17,5** |
| ACL/Délégations | 1 règle niv. 3 | 85 | 3 | 50 + 25×0,85 = **71,3** |
| Protocoles/GPO | 1 règle niv. 3 | 90 | 3 | **72,5** |

$R = 0{,}25·80 + 0{,}2·66{,}7 + 0{,}2·70 + 0{,}2·85 + 0{,}15·90 = 77{,}8$ ; $M = 1$ → **S = 25 × 0,778 = 19/100** (niveau ANSSI 1).
Corriger RMP-KRB-001 **et** ESC1 fait passer M à 2 (une règle de niveau 2 reste en défaut dans « Comptes privilégiés ») et R à 88,8 → $S = 25 + 25 × 0{,}888 ≈ 47$ : le saut de bande reflète la disparition du chemin de compromission immédiat. *(Correction du 14/12/2026 : la première version indiquait 72 en appliquant par erreur la bande du niveau 3.)*

### 5.4 Quick Wins

Pour chaque règle en échec : $\text{Gain}_r = S(\text{snapshot avec } r \text{ corrigée}) - S$, ratio $= \text{Gain}_r / \text{effort}_r$.
Sélection **gloutonne itérative** (on recalcule après chaque choix) des 5 meilleurs ratios, plus un candidat « paquet » : l'ensemble des règles qui bloquent le niveau courant, car corriger 1 règle de niveau 1 sur 2 ne rapporte presque rien alors que corriger les 2 change de bande. Le rapport affiche le gain cumulé attendu.

---

## 6. Fonctionnalités différenciantes (conception)

**Drift / Diff.** Chaque constat a une clé stable `rule_id + objectGUID` (ou DN normalisé pour les objets sans GUID). `rempart diff t1.json t2.json` sort : *nouveaux*, *résolus*, *persistants*, *aggravés* (plus d'objets), variation de score par catégorie, et alerte si les versions des règles (`revision`) diffèrent entre les deux exports pour ne pas confondre dérive réelle et changement de règle.

**Tiering.** `tiering.yaml` déclare les actifs Tier 0 (SID, DN, groupes, OU). Ajouts automatiques : DC, Domain/Enterprise/Schema Admins, Administrators, krbtgt, serveurs AD CS, comptes de synchronisation Entra Connect, objets AdminSDHolder/domaine/Configuration. Le graphe de contrôle (`enrich/graph.go`) relie les principaux par : appartenance, owner, GenericAll, GenericWrite, WriteDacl, WriteOwner, WriteProperty(member), ForceChangePassword, AddKeyCredentialLink, AllowedToActOnBehalfOf, liens de GPO, droits DCSync. Une **violation** est un chemin d'un principal non-Tier 0 vers un actif Tier 0 (profondeur configurable, défaut 4), restitué avec le chemin complet comme preuve. Limite assumée : la collecte étant passive (LDAP), les sessions ouvertes ne sont pas visibles.

**Couverture PKI par source de collecte :**

| ESC | LDAP seul | Besoin RPC/HTTP |
|---|---|---|
| ESC1, 2, 3, 4, 5, 9 (flag template), 13, 15 | ✔ | |
| ESC6, 7, 11, 16 (configuration CA) | partiel | MS-CSRA |
| ESC8 (Web Enrollment HTTP) | hôtes CA connus | requête HTTP GET `/certsrv/` sans authentification complète |
| ESC10, 14 (registre DC / mappings) | partiel | MS-RRP |
| ESC12 (HSM/YubiHSM) | | accès local CA, hors périmètre |

---

## 7. Feuille de route (MVP incrémental)

Chaque phase livre un binaire qui compile, des tests verts et une commande utilisable.

| Phase | Contenu | Livrable / critère d'acceptation |
|---|---|---|
| **1** ✔ | Ce document, schéma des règles, 2 règles d'exemple | Validation par toi |
| **2** | Squelette `go.mod`, `cmd/`, `internal/cli`, `model`, **collecteur LDAP** : connexion LDAP/LDAPS/StartTLS, auth simple/NTLM/Kerberos/SSPI, pagination, rootDSE, domaine, utilisateurs, groupes, ordinateurs, OU, trusts | `rempart collect` produit un snapshot JSON sur un lab (Samba AD en Docker pour la CI + un vrai AD de test) |
| **3** | `internal/winsec` (parseur `nTSecurityDescriptor`) + collecte SD_FLAGS + carte des GUIDs schéma/extended rights | Tests différentiels sur ≥ 30 descripteurs réels ; couverture ≥ 90 % |
| **4** | Collecte AD CS (templates, CA, NTAuth, OIDs, AIA/CDP) + enrichissement (EKU effectifs, droits d'inscription effectifs, appartenance transitive, ensemble privilégié) | Détection correcte sur un lab ESC1–ESC4 |
| **5** | Moteur de règles (loader, JSON Schema, expr, helpers, `rules lint/test`) + **15 règles initiales** (dont les 2 exemples) | `rempart rules test` vert |
| **6** | Scoring + Quick Wins + export JSON | **MVP v0.1** : `rempart audit` → `report.json` avec score |
| **7** | Rapport HTML single-file (tableau de bord exécutif, radar par catégorie, détails filtrables) | Fichier < 2 Mo, ouvert hors-ligne |
| **8** | Diff/Drift + SARIF | `rempart diff` + import SARIF dans GitHub code scanning |
| **9** | Tiering + extensions SMB (SYSVOL/GPO) et RPC (config CA) | Chemins de contrôle T0 restitués ; ESC6/7/8/11/16 |
| **10** | Release publique v1.0 : 60+ règles, docs contributeur, binaires signés, SBOM | Tag v1.0 |

---

## 8. Validation locale de la Phase 1

Pour valider les deux règles d'exemple contre le schéma (Python 3 requis) :

```bash
pipx run check-jsonschema --schemafile schemas/rule.schema.json \
  rules/ad/kerberos/RMP-KRB-001.yaml rules/adcs/templates/RMP-PKI-001.yaml
```

Sous Windows (PowerShell) la commande est identique depuis la racine du dépôt.
Les deux fichiers ont été validés contre le schéma et les expressions `where` compilent avec expr v1.17 (vérifié lors de la rédaction).
