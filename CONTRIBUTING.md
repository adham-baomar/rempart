<!-- CONTRIBUTING.md -->
# Contribuer à Rempart

Le dépôt est privé : seules les personnes invitées par le mainteneur peuvent contribuer.
Les contributions les plus utiles sont de nouvelles règles, des
corrections de faux positifs ou de faux négatifs, et des retours d'usage sur des domaines
réels.

Pour une vulnérabilité de Rempart lui-même, suivez [SECURITY.md](SECURITY.md) et n'ouvrez
pas d'issue publique.

## Principes non négociables

1. **Lecture seule.** Aucune collecte ne modifie l'annuaire, SYSVOL ou le registre. Le
   client LDAP n'expose que la recherche ; les accès fichiers et registre demandent
   seulement des droits de lecture.
2. **Aucun secret écrit.** Ni mot de passe, ni empreinte, ni ticket dans un snapshot, un
   rapport ou un journal. Aucun secret sur la ligne de commande.
3. **Pas de nouvel essai d'authentification automatique**, pour ne jamais verrouiller un
   compte.
4. **Une donnée absente n'est jamais une conformité.** Une règle dont la source n'a pas
   été collectée est « non évaluée ».
5. **Correction prudente.** Un script de correction simule par défaut, n'agit qu'avec
   `-Apply`, sauvegarde l'état avant de modifier et ne fait qu'un diagnostic en lecture
   seule quand l'action est irréversible.
6. **Références vérifiées.** Un identifiant ANSSI, CIS ou MITRE n'est cité que s'il a été
   vérifié dans la source officielle. Une constante ou un GUID Windows est vérifié dans la
   documentation Microsoft ou dans le code d'un outil de référence, cité dans un
   commentaire.

## Préparer son poste

Go 1.26 ou plus récent est nécessaire.

```sh
go mod download
gofmt -l .            # doit ne rien afficher
go vet ./...
go test -race ./...
```

Les tests n'ont besoin d'aucun domaine : ils utilisent un faux serveur LDAP et des
snapshots construits en mémoire. Quelques tests propres à Windows (`*_windows_test.go`) ne
s'exécutent que sous Windows.

## Écrire une règle

Les règles intégrées sont dans `rules/`, rangées par domaine (`ad/privileged`,
`ad/kerberos`, `ad/acl`, `ad/protocols`, `adcs/templates`, `adcs/authorities`). Le format
est défini par [schemas/rule.schema.json](schemas/rule.schema.json) ; partez d'une règle
existante de la même collection.

### Champs principaux

| Champ | Valeurs | Rôle |
|---|---|---|
| `id` | `RMP-<PRIV\|KRB\|PKI\|ACL\|PROTO>-NNN` | Identifiant stable, jamais réutilisé. 900-999 réservé aux règles locales. |
| `revision` | entier ≥ 1 | À incrémenter à chaque changement de condition. |
| `status` | `stable`, `experimental`, `deprecated` | Une nouvelle règle commence souvent en `experimental`. |
| `category` | `privileged_accounts`, `kerberos`, `pki_adcs`, `acl_delegation`, `protocols_gpo` | Catégorie du score. |
| `severity` | `critical`, `high`, `medium`, `low`, `info` | Gravité affichée. |
| `anssi_level` | 1 à 4 | Niveau de maturité plafonné par ce défaut : 1 pour un défaut critique. |
| `weight`, `saturation` | 1 à 10 ; ≥ 1 | Poids dans le score brut et nombre d'objets au-delà duquel la pénalité n'augmente plus. |
| `target.collection` | voir ci-dessous | Objets parcourus. |
| `target.requires` | `ldap`, `ldap_sd`, `ldap_schema`, `ldap_adcs`, `smb_sysvol`, `rpc_registry`… | Sources sans lesquelles la règle est non évaluée. |
| `condition.where` | expression [expr](https://expr-lang.org/) | Vraie pour un objet en défaut. L'objet est `obj`. |
| `condition.scope` | expression expr, facultative | Objets concernés par la règle : seuls ceux-là sont évalués et comptés comme examinés (par exemple `obj.role == "dc"`). |
| `evidence` | `fields`, `message` | Champs copiés dans la preuve et message au format `text/template`. |
| `remediation` | `summary`, `effort` (1 à 5), `powershell` | Correction proposée. |

### Collections et champs

Collections produites aujourd'hui : `domains`, `accounts` (utilisateurs et ordinateurs),
`users`, `computers`, `groups`, `cert_templates`, `cert_authorities`, `control_paths`.
Les autres valeurs du schéma sont réservées ; une règle qui les utilise est non évaluée.

Les champs disponibles sont ceux des types de `internal/enrich` (`accounts.go`,
`domain.go`, `adcs.go`, `paths.go`), sous le nom de leur étiquette `expr:"…"`. La
condition est compilée avec le type exact de l'objet : un champ inconnu ou une erreur de
type est refusé au chargement, pas pendant l'audit.

Fonctions ajoutées à expr :

- `hasFlag(valeur, drapeau)` : vrai si tous les bits de `drapeau` sont présents ;
- `intersects(liste1, liste2)` : vrai si les deux listes ont un élément commun.

### Script de correction

Le script PowerShell doit :

- commencer par `#Requires -Version 5.1` et déclarer un paramètre `[switch] $Apply` dans son bloc `param(...)`, sauf s'il ne fait qu'un diagnostic ;
- afficher ce qu'il ferait sans `-Apply`, et ne rien modifier ;
- sauvegarder l'état actuel (fichier horodaté) avant toute modification ;
- se limiter à un diagnostic en lecture seule si l'action ne peut pas être annulée.

### Tests obligatoires

Chaque règle intégrée a au moins un cas positif (objet en défaut) et un cas négatif
(objet conforme) dans `internal/rules/batch_test.go`. `TestBatchCoverage` échoue si une
règle n'a pas de cas.

Après tout ajout ou changement de règle, regénérez la documentation et vérifiez :

```sh
RMP_UPDATE_DOCS=1 go test ./internal/cli -run TestRulesDoc
go test ./...
```

`docs/RULES.md` est généré : ne le modifiez pas à la main.

### Preuve sur Samba

`scripts/lab-samba.sh` vérifie les règles LDAP sur un domaine Samba jetable, créé puis détruit par
le script, sans contact avec un autre annuaire. Sous Ubuntu 24.04 :

```bash
sudo apt-get install -y samba samba-ad-dc ldb-tools jq openssl
sudo systemctl stop smbd nmbd winbind samba-ad-dc
CGO_ENABLED=0 go build -o rempart ./cmd/rempart
sudo ./scripts/lab-samba.sh ./rempart
```

À lancer sur une machine de développement, jamais sur un contrôleur de domaine. Une règle que Samba
sait mettre en défaut s'ajoute à la liste `EXPECTED` du script.

## Proposer une modification

1. Ouvrez d'abord une issue pour une nouvelle règle ou un changement de comportement, avec
   la source qui justifie la règle (point de contrôle ANSSI, publication, CVE).
2. Une branche par sujet, des commits lisibles, la documentation à jour.
3. Les contrôles doivent passer en local : formatage, `go vet`, tests sous Linux et
   Windows, `govulncheck`, documentation des règles à jour. La CI ne se lance qu'à la
   main (onglet Actions) : ses minutes sont comptées.
4. N'incluez jamais de données d'un domaine réel (snapshot, rapport, noms, SID) dans une
   issue, un test ou une pull request.

En contribuant, vous acceptez que votre contribution soit distribuée sous la
[licence Apache 2.0](LICENSE).
