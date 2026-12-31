# Journal des modifications

Format inspiré de [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) ; versions
selon [SemVer](https://semver.org/lang/fr/).

## [Non publié]

### Corrigé

- Chemins AD CS : le bouton « Simuler la coupure » retire désormais les droits sur
  le modèle de certificat ou l'autorité (il répondait « rien à retirer »), et les
  coupures proposées (`simulate --suggest`, synthèse COMEX) les incluent. Le
  rapport JSON indique cet objet (`cut_on`). Aucun bouton n'est affiché pour un
  pas qu'un retrait de droits ne ferme pas.
- Rapport HTML : sur téléphone, les tableaux ne font plus déborder la page ; les
  plus larges défilent au doigt.

## [4.0.0] - 2026-12-31

Version 4.0 : une interface graphique locale, `rempart ui`. Mêmes règles, même
score et même format de snapshot qu'en 3.5 ; la ligne de commande ne change pas ;
aucune dépendance nouvelle. Détail dans les sections alpha ci-dessous.

### Ajouté

- `rempart ui` : collecte et diagnostic, tableau de bord en vues « Direction » et
  « Technique », comparaison de deux audits, simulation, édition des exceptions et
  des règles, exports.

### Sécurité de l'interface

- Écoute sur 127.0.0.1 seulement, jeton à usage unique, contrôle des en-têtes
  Host et Origin, CSP stricte, aucune ressource externe.
- Aucun mot de passe ni clé de signature dans le navigateur ; lecture et écriture
  limitées au dossier de travail et au dossier des règles.

### Limites connues

- La collecte depuis l'interface exige la session Windows (SSPI) ou un ticket
  Kerberos ; la signature reste en ligne de commande.
- Une extension du navigateur peut lire la page : utiliser un poste
  d'administration (PAW).

## [4.0.0-alpha.5] - 2026-12-31

### Ajouté

- `rempart ui`, écran « Exceptions » : créer ou modifier un fichier
  d'exceptions, reprendre les objets en défaut, l'essayer sur un snapshot puis
  l'enregistrer. La signature reste en ligne de commande.
- `rempart ui`, écran « Règles » : catalogue, édition d'une règle YAML, essai
  sur un snapshot et enregistrement dans le dossier des règles (`--rules-dir`,
  ou `regles` dans le dossier de travail).

## [4.0.0-alpha.4] - 2026-12-31

### Ajouté

- `rempart ui`, écran « Comparer » : dérive du Tier 0 (`drift`) et règles qui
  changent (`diff`) entre deux snapshots. Option `--reference-signers`.
- `rempart ui`, écran « Simuler » : retraits de membre, de droits ou de lien de
  GPO (un clic depuis un chemin d'attaque) et coupures proposées
  (`simulate`). Rien n'est modifié.

- Tableau de bord en deux vues, comme le rapport HTML : « Direction » (score,
  exposition du Tier 0, conformité, risques métier, plan à 30, 90 et 180 jours)
  et « Technique ».

## [4.0.0-alpha.3] - 2026-12-31

### Ajouté

- `rempart ui`, écran « Collecte » : diagnostic (mêmes contrôles que
  `doctor`), collecte d'un domaine ou de la forêt avec avancement et
  annulation, puis analyse du snapshot en un clic. Authentification par la
  session Windows (SSPI) ou un ticket Kerberos : aucun mot de passe dans le
  navigateur. Options `--dns-server` et `--ca-file` au lancement.

## [4.0.0-alpha.2] - 2026-12-31

### Ajouté

- `rempart ui` : interface locale dans le navigateur, écran « Résultats »
  (analyse d'un snapshot ou d'une forêt, rapport intégré, exports dans le
  dossier de travail). Écoute sur 127.0.0.1 seulement, jeton à usage unique,
  contrôle des en-têtes Host et Origin, CSP stricte, aucune ressource externe.
- Tableau de bord sombre : score en anneau, défauts par gravité, scores par
  catégorie, corrections prioritaires, liste filtrable des indicateurs en
  défaut (constat, objets, correction PowerShell) et chemins vers le Tier 0.

## [4.0.0-alpha.1] - 2026-12-31

### Modifié

- La logique de `analyze` et de `drift` passe dans le paquet `internal/app`, que
  l'interface `rempart ui` réutilisera. Aucun changement visible : mêmes options,
  mêmes messages, mêmes fichiers produits.

## [3.5.0] - 2026-12-30

Version 3.5 : dérive du Tier 0 et correctifs des contrôleurs de domaine. Format des
snapshots inchangé, aucune collecte supplémentaire, aucune dépendance nouvelle. Détail
dans les sections alpha ci-dessous.

### Ajouté

- `rempart drift` : dérive du Tier 0 (identités, droits, GPO, AD CS, approbations) entre
  deux snapshots, référence signée et `--fail-on-change`.
- Règle RMP-PROTO-046 (150 règles) : DC en retard sur une CVE d'une table datée,
  remplaçable par un fichier signé (`--patch-table`, `--patch-signers`).

### Changement de comportement

- RMP-PROTO-046 est critique et compte dans le score : un domaine dont un DC est en retard
  d'un correctif listé voit son score baisser par rapport à la 3.4.

### Limites connues

- La table couvre 9 CVE et les builds 14393, 17763, 20348 et 26100 ; les correctifs à
  chaud (hotpatch) ne sont pas décrits.

## [3.5.0-alpha.3] - 2026-12-30

Version 3.5, étape 3 : niveau de correctifs des contrôleurs de domaine. Format des
snapshots inchangé, aucune collecte supplémentaire.

### Ajouté

- Règle RMP-PROTO-046 (critique) : DC en retard sur une CVE d'une table hors ligne
  « CVE → révision minimale par build », datée du 2026-12-30, tirée des fiches CVE
  publiées par Microsoft. Elle **compte dans le score** : un score peut baisser.
- `--patch-table` et `--patch-signers` (`analyze`, `simulate`, `merge`) : remplacer la
  table par un fichier signé (`rempart sign`).

### Limites connues

- La table est une sélection de 9 CVE, pas la liste de tous les correctifs : « conforme »
  signifie « à jour pour ces CVE ».
- Builds couverts : 14393, 17763, 20348, 26100. Les autres donnent « non évaluée ».
- Les correctifs à chaud (hotpatch) ne sont pas décrits : un DC ainsi mis à jour peut
  être signalé à tort.
- Une CVE publiée après la date de la collecte n'est pas reprochée.

## [3.5.0-alpha.2] - 2026-12-30

Version 3.5, étape 2 : dérive du contrôle du Tier 0. Aucune règle nouvelle, format des
snapshots inchangé, aucune collecte supplémentaire.

### Ajouté

- `rempart drift` compare aussi les droits et propriétaires des objets qui commandent le
  Tier 0, les GPO qui s'y appliquent (liens, contenu, SYSVOL), AD CS (modèles, autorités,
  certificats de confiance, registre des autorités) et les approbations.
- `--fail-on-change` : code 3 en cas de changement ou d'élément non comparable.
- `--reference-signers` : exige une référence signée (`rempart sign`).

### Limites connues

- Seules les ACE explicites sont comparées ; une ACE héritée se voit sur le conteneur qui la
  pose.
- Seules les valeurs de GPO lues par la collecte sont détaillées ; les autres modifications
  apparaissent comme un changement de version de la GPO.
- Les CRL et les valeurs de registre des DC ne sont pas comparées.

## [3.5.0-alpha.1] - 2026-12-30

Version 3.5, étape 1 : dérive des identités du Tier 0. Aucune règle nouvelle, format des
snapshots et des rapports inchangé, aucune collecte supplémentaire.

### Ajouté

- `rempart drift <référence> <actuel>` : compare deux snapshots d'un même domaine (membres
  des groupes privilégiés, comptes entrés ou sortis du Tier 0, contrôleurs de domaine,
  attributs de sécurité des comptes Tier 0, délégations vers un DC ou krbtgt). Sortie texte
  ou JSON. Une donnée absente d'un des deux snapshots est « non comparable ».

### Limites connues

- Les droits (ACE, propriétaires), les GPO, AD CS et les approbations ne sont pas encore
  comparés (étape 2). Une absence de changement ne porte que sur les identités.
- Pas encore de code de sortie sur dérive ni de référence signée (étape 2).

## [3.4.0] - 2026-12-29

Version 3.4 : tableau de bord du rapport HTML. Aucune règle nouvelle (149 règles de domaine et
5 constats d'entreprise), aucune dépendance nouvelle, format des snapshots et des rapports
JSON inchangé, rapport toujours autonome sous la même politique CSP. Détail dans les sections
alpha ci-dessous.

### Ajouté

- Graphiques SVG : jauge du score, profil par domaine, défauts par gravité et effort.
- Vues « Direction / COMEX » (à l'ouverture) et « Technique / Admin », cartes d'indicateurs.
- `analyze --history` : courbe d'évolution du score.

### Changement de comportement

- Le rapport d'un domaine s'ouvre sur la vue Direction, et l'impression suit la vue affichée.
  La vue Technique, ou `#technique` à la fin de l'adresse, donne le détail.

### Corrigé

- La synthèse ne dit plus « pas de mesure précédente » quand la courbe en montre.
- Courbe : une légende explique le point creux (score indicatif).

## [3.4.0-alpha.3] - 2026-12-29

### Ajouté

- `analyze --history <fichier ou répertoire>` (répétable) : le rapport HTML trace l'évolution
  du score à partir des rapports JSON d'audits précédents (`analyze -o`) du même domaine.
  Dans un répertoire, les fichiers JSON qui ne sont pas des rapports sont ignorés avec un
  avertissement. `--baseline` ajoute aussi son point à la courbe.

## [3.4.0-alpha.2] - 2026-12-29

### Ajouté

- Rapport HTML d'un domaine : sélecteur « Vue Direction / COMEX » et « Vue Technique / Admin ».
  La vue Direction, affichée à l'ouverture, réunit les cartes d'indicateurs (score, exposition
  du Tier 0, règles critiques ou élevées en défaut, taux de conformité, trois gains rapides),
  les graphiques et la synthèse. Un lien vers une règle, ou `#technique` à la fin de
  l'adresse, ouvre la vue Technique.

### Modifié

- L'impression suit la vue affichée. Sans JavaScript, tout reste visible.

## [3.4.0-alpha.1] - 2026-12-29

### Ajouté

- Rapport HTML : jauge du score, profil radar par domaine et matrice des défauts par gravité
  et effort de correction, en SVG produit par Rempart (aucune dépendance, aucun script
  nouveau, CSP inchangée).

## [3.3.0] - 2026-12-29

Version 3.3 : confort d'utilisation pour l'administrateur. Aucune règle nouvelle
(149 règles de domaine et 5 constats d'entreprise), aucune dépendance nouvelle, format des
snapshots et des rapports inchangé. Détail dans les sections alpha ci-dessous.

### Ajouté

- `rempart wizard` : assistant pas à pas qui compose les commandes, les affiche et les
  lance sur confirmation.
- `rempart doctor` : contrôles préalables d'une collecte et nombre de règles qui ne seront
  pas évaluées.
- `latest` à la place d'un nom de snapshot.
- Ligne de progression de `collect` sur un terminal.

### Changement de comportement

- Sur un terminal, `collect` n'affiche plus que les avertissements pendant la collecte
  (`--log-level info` rétablit les journaux). Redirigée, la sortie ne change pas.

### Corrigé

- Délai TLS ou StartTLS dépassé : le message le dit et propose `--dial-timeout`.

## [3.3.0-alpha.3] - 2026-12-29

### Ajouté

- `rempart wizard` : assistant pas à pas qui compose les commandes (`doctor`, `collect`,
  `analyze`, `simulate`), les affiche et les lance sur confirmation. Sans dépendance
  nouvelle ; aucun secret demandé, rien d'enregistré.

## [3.3.0-alpha.2] - 2026-12-29

### Ajouté

- `latest` à la place d'un snapshot (`analyze`, `inspect`, `simulate`, `export`, `entra`) :
  le plus récent du dossier courant, d'après la date dans son nom.
- `collect` sur un terminal : ligne de progression (étape, objets LDAP, durée).

### Changement de comportement

- Sur un terminal, `collect` n'affiche plus que les avertissements pendant la collecte.
  `--log-level info` rétablit les journaux détaillés ; redirigée, la sortie ne change pas.

### Corrigé

- Délai TLS ou StartTLS dépassé : le message le dit et propose `--dial-timeout`, au lieu de
  « context deadline exceeded ».

## [3.3.0-alpha.1] - 2026-12-29

### Ajouté

- `rempart doctor` : contrôles préalables d'une collecte, avec les mêmes options que
  `collect` (dossier de sortie, connexion, certificat, horloge, authentification, lectures
  LDAP, SYSVOL, registres distants, SACL, sondes demandées) et nombre de règles qui ne
  seront pas évaluées. Lecture seule, aucun snapshot écrit, aucune sonde sans `--probe`.

## [3.2.0] - 2026-12-26

Version 3.2 : renforcements pour l'homologation en environnement sensible ou isolé. Aucune
règle nouvelle (149 règles de domaine et 5 constats d'entreprise). Détail dans les sections
alpha ci-dessous.

### Changement de comportement

- `collect` n'émet plus de sonde active sans `--probe`. **Ajoutez `--probe web,pki` à vos
  scripts** pour garder la couverture de la 3.1.

### Sécurité

- Windows : les fichiers sensibles sont réservés au compte courant (ACL sans héritage).
- `rempart.exe` peut être signé en Authenticode pour des règles d'éditeur AppLocker ou WDAC.

### Ajouté

- `--probe`, `--strict-passive`, `--inherit-permissions`.
- Mention de portée ANSSI/CIS dans le rapport HTML et le README.
- [Signature de code](docs/CODE-SIGNING.md) : AC interne, scripts et procédure PAW.

### À savoir

- La règle d'éditeur AppLocker a été évaluée avec `Test-AppLockerPolicy` et la règle WDAC
  générée ; aucune des deux politiques n'a été appliquée en mode bloquant.
- La règle AppLocker générée par Windows n'admet que la version examinée : voir le guide.

## [3.2.0-alpha.4]

### Ajouté

- `rempart.exe` porte une ressource de version Windows (produit, nom d'origine, version).
- Signature Authenticode : `scripts/codesign-ca.sh` (AC interne RSA), `sign-exe.sh`,
  `sign-authenticode.sh` (archives d'une version) et `test-codesign-rules.ps1`.
- [Guide](docs/CODE-SIGNING.md) : import sur PAW isolée, AppLocker, WDAC, Linux.

## [3.2.0-alpha.3]

### Ajouté

- Mention de portée dans le rapport HTML (synthèse COMEX, matrice de conformité, rapport de
  forêt) et le README : ni qualification, ni certification, ni approbation ANSSI ou CIS, nombre
  d'exigences réellement couvertes, et rappel qu'un audit PASSI reste nécessaire.

## [3.2.0-alpha.2]

### Changement de comportement

- `collect` n'émet plus aucune sonde active par défaut : les points d'inscription web AD CS
  (ESC8) et les points HTTP de CDP, AIA et OCSP ne sont interrogés qu'avec `--probe web,pki`.
  Sans cela, RMP-PKI-013, 014, 016, 017 et 022 sont « non évaluées » et RMP-PKI-015 ne juge
  que les CRL de l'annuaire. **Ajoutez `--probe web,pki` à vos scripts** pour garder la
  couverture de la 3.1.

### Ajouté

- `--probe web,pki,rpc|all` et `--strict-passive` ; les sondes émises figurent dans le
  snapshot, le résumé de collecte et le rapport (JSON `collection.probes`, HTML).

## [3.2.0-alpha.1]

### Sécurité

- Windows : snapshots, rapports, exports, clés privées et nouveaux journaux sont créés avec une
  ACL réservée au compte courant, sans héritage du dossier. Auparavant, ils héritaient des
  droits du dossier.
- `collect` refuse d'écrire un snapshot en clair sur un volume sans ACL (FAT32, exFAT) ; les
  autres écritures y affichent un avertissement.

### Ajouté

- Option globale `--inherit-permissions` : garder les droits du dossier.

### À savoir

- Un rapport écrit sous un autre compte (`runas`, tâche planifiée) n'est lisible que par lui.

## [3.1.0] - 2026-12-25

Version 3.1 : prouver les corrections et les montrer. Tout se fait hors ligne, à partir des
fichiers ; aucune nouvelle collecte AD et aucune règle nouvelle (149 règles de domaine et
5 constats d'entreprise). Détail des étapes dans les sections alpha ci-dessous.

### Ajouté

- `rempart export` : tests Pester (échec tant que le chemin reste ouvert), règles Sigma et
  graphe HTML interactif des chemins vers le Tier 0.
- `rempart timestamp request` et `verify` : horodatage RFC 3161 par échange de fichiers.
- `rempart entra` : corrélation d'un export Entra ID avec la collecte (RMP-ENTRA-001 à 006).

### À savoir

- `rempart entra` a été éprouvé sur un export construit à la main, jamais sur un export d'un
  vrai locataire Entra ID.
- Les règles Sigma n'ont pas été déclenchées dans un SIEM.
- L'horodatage suppose une autorité de temps que vous exploitez.

## [3.1.0-alpha.3]

### Ajouté

- `rempart entra script` : script PowerShell d'export Entra ID (Microsoft Graph, lecture seule).
- `rempart entra <snapshot> --export <fichier>` : corrélation hors ligne par le SID d'origine,
  constats RMP-ENTRA-001 à 006 (texte ou JSON).

### Limites

- Les constats Entra sont hors catalogue : ils ne changent pas le score.
- Seuls les rôles d'annuaire sont lus : les permissions des applications, les accès
  conditionnels et les rôles Azure (ressources) ne sont pas analysés.
- Les rôles éligibles (PIM) exigent Entra ID P2 et l'inscription MFA Entra ID P1 ; à défaut,
  le rapport le signale.
- La synchronisation inverse (écriture différée des mots de passe) n'est pas modélisée.

## [3.1.0-alpha.2]

### Ajouté

- `rempart export --graph <graphe.html>` : graphe interactif des chemins certains vers le
  Tier 0, en un seul fichier sans ressource externe. Un clic coupe un droit ou une
  appartenance à l'écran, recompte les comptes exposés et donne la commande `simulate`
  correspondante. Les GPO, UO et conteneurs que personne ne contrôle ne sont pas dessinés.
- `rempart timestamp request` et `rempart timestamp verify` : horodatage RFC 3161 d'un
  rapport ou d'un snapshot, par échange de fichiers avec une autorité de temps.

### Limites

- Le graphe ne calcule pas de score : `simulate` reste la référence. Les délégations, AD CS,
  l'héritage et les GPO sont affichés mais ne se coupent pas. Au-delà de 300 nœuds, seuls les
  plus proches du Tier 0 sont dessinés.
- L'horodatage suppose une autorité de temps (AD CS n'en fournit pas). La révocation de son
  certificat n'est pas vérifiée, et un jeton d'une autorité interne n'est pas un horodatage
  qualifié au sens eIDAS.

## [3.1.0-alpha.1]

### Ajouté

- `rempart export <snapshot>` : pour chaque chemin certain vers le Tier 0, un test Pester
  (`--pester`, Pester 3.4 ou 5, lecture seule) qui échoue tant que le chemin reste ouvert, et
  des règles Sigma (`--sigma`) sur l'utilisation du droit par ses détenteurs et sur les
  nouveaux membres des groupes traversés.

### Limites

- Les délégations Kerberos, AD CS, les groupes locaux, les droits portés par SYSVOL ou par la
  liste des lecteurs d'un gMSA ne sont pas vérifiés par le test : ces pas sont supposés
  présents. Un refus (Deny) n'est pas pris en compte.
- Les règles Sigma exigent l'audit des modifications du service d'annuaire et de la gestion
  des comptes sur les contrôleurs de domaine ; leurs listes d'auteurs datent de la collecte.

## [3.0.0] - 2026-12-25

Version 3.0 : décider quoi corriger d'abord. Simulateur « what-if », plan de coupures et
synthèse pour la direction. Aucune nouvelle collecte et aucune règle nouvelle (149 règles de
domaine et 5 constats d'entreprise). Détail des étapes dans les sections alpha ci-dessous.

### Ajouté

- `rempart simulate` : retrait virtuel d'un membre, de droits ou d'un lien de GPO, puis
  analyse complète rejouée (chemins vers le Tier 0, comptes exposés, règles, score).
- `rempart simulate --suggest N` : coupures proposées dans l'ordre le plus rentable.
- Rapport HTML d'un domaine : synthèse de deux pages pour la direction, avec plan d'action à
  30, 90 et 180 jours.

### À savoir

- La simulation retire des membres, des droits et des liens de GPO. Les délégations Kerberos,
  les groupes locaux et les droits lus dans le registre d'une autorité ne se retirent pas ;
  les chemins concernés restent affichés.
- Le rapport de forêt n'a pas la synthèse (`analyze --domain` sur une collecte de forêt).
- Les échéances du plan sont des propositions tirées de la gravité et de l'effort estimé.

## [3.0.0-alpha.3]

### Ajouté

- Rapport HTML d'un domaine : synthèse de deux pages imprimables en tête, pour la direction.
  Page 1 : score, tendance (`--baseline`), comptes pouvant atteindre le Tier 0, risques
  métier. Page 2 : chemins à couper en priorité et plan d'action à 30, 90 et 180 jours.
  Le rapport JSON ne change pas. Le rapport de forêt n'a pas cette synthèse (`--domain`).

## [3.0.0-alpha.2]

### Ajouté

- `rempart simulate --suggest N` : plan d'au plus N coupures (appartenance ou droit), dans
  l'ordre le plus rentable, avec comptes exposés, chemins, score et règles corrigées après
  chacune, et l'option qui la rejoue. Les chemins non coupables restent listés.

### Corrigé

- `--remove-ace` sans droit à retirer : le message ne suppose plus un groupe.

## [3.0.0-alpha.1]

Étape 1 de la v3.0 : simulateur « what-if ». Aucune nouvelle collecte, aucune règle nouvelle.

### Ajouté

- `rempart simulate <snapshot>` : retire virtuellement un membre d'un groupe
  (`--remove-member "membre>groupe"`), les droits d'un principal sur un objet
  (`--remove-ace "qui>objet"`) ou un lien de GPO (`--unlink-gpo "gpo>conteneur"`), rejoue
  l'analyse complète et compare : chemins vers le Tier 0 fermés ou déviés, comptes pouvant
  encore l'atteindre, règles qui changent, score. Rien n'est écrit.

### Limites

- Les retraits portent sur le snapshot : un droit donné par le registre d'une autorité, les
  délégations Kerberos ou un groupe local ne se retire pas encore.
- Une ACE identique héritée d'un conteneur plus haut est ôtée avec la copie simulée.

## [2.4.0] - 2026-12-25

Version 2.4 : confusions d'identité, dMSA et exceptions signées. 149 règles de domaine et
5 constats d'entreprise. Détail des étapes dans les sections alpha ci-dessous.

### Ajouté

- SPN à caractères invisibles, délégation vers krbtgt, userPrincipalName d'un autre compte,
  nom d'un contrôleur de domaine porté par un autre ordinateur.
- Date de mot de passe privilégié réécrite sans changement ; création de dMSA hors Tier 0 et
  dMSA successeur d'un compte privilégié.
- Exceptions signées : `--exceptions-signers` sur `analyze` et `merge`.

### Corrigé

- Une donnée non lue sur un objet n'est plus comptée comme conforme (défaut antérieur à la 2.4).
- L'empreinte du fichier d'exceptions figure enfin dans les rapports.

### À savoir

- Relancer la collecte : un snapshot antérieur laisse les nouvelles règles de métadonnées et
  de dMSA « non évaluées ».
- RMP-ACL-026 et RMP-ACL-027 ne sont prouvées que par les tests unitaires (aucun annuaire
  Windows Server 2025 de test).
- Ces règles cherchent les valeurs présentes dans l'annuaire ; elles ne vérifient pas les
  correctifs des contrôleurs de domaine.

## [2.4.0-alpha.4]

### Ajouté

- `analyze` et `merge` : `--exceptions-signers` exige une signature valide du
  fichier d'exceptions (`rempart sign`). Le rapport nomme le signataire et
  l'empreinte de sa clé. Sans l'option, les exceptions sont appliquées comme
  avant et le rapport les dit non signées.

### Corrigé

- L'empreinte SHA-256 du fichier d'exceptions, annoncée depuis la v2.2, était
  toujours absente des rapports.

## [2.4.0-alpha.3]

### Ajouté

- RMP-PRIV-024 : date du mot de passe d'un compte privilégié réécrite sans
  changement de mot de passe (métadonnées de réplication).
- RMP-ACL-026 : compte hors Tier 0 pouvant créer un dMSA (DC 2025 présent).
- RMP-ACL-027 : dMSA déclaré successeur d'un compte privilégié.
- Sources `ldap_dmsa` et `ldap_pwdmeta`. Un snapshot antérieur laisse PRIV-024 et
  ACL-027 « non évaluées » : relancer la collecte.

## [2.4.0-alpha.2]

### Corrigé

- Une donnée non lue sur un objet (autorité éteinte, registre d'un DC inaccessible, EPA non
  testable, sonde RPC sans réponse) n'est plus comptée comme conforme. La règle est « non
  évaluée » et nomme les objets ; si d'autres objets sont en défaut, elle reste en défaut et les
  nomme aussi. Le défaut existait avant la 2.4.
- `diff` ne compte plus comme « corrigé » un objet qui n'a pas été lu, et une exception qui le
  vise n'est plus signalée périmée.

### Ajouté

- Format des règles : `condition.unknown` désigne les objets dont la donnée manque.

## [2.4.0-alpha.1]

Étape 1 de la v2.4 : confusions d'identité Kerberos, sans nouvelle collecte (146 règles). Un
snapshot collecté avec la v2.3 peut être réanalysé.

### Ajouté

- RMP-KRB-014 : SPN contenant des caractères invisibles (CVE-2026-25177).
- RMP-KRB-015 : délégation contrainte vers krbtgt.
- RMP-PRIV-022 : userPrincipalName égal au nom de connexion d'un autre compte (CVE-2026-27912).
- RMP-PRIV-023 : dNSHostName d'un contrôleur de domaine porté par un autre ordinateur.
- Preuve Samba en CI : 28 règles (les quatre nouvelles comprises).

### Limites connues

- Ces règles cherchent les valeurs présentes dans l'annuaire ; elles ne disent pas si les DC ont
  les correctifs.
- RMP-PRIV-022 compare les comptes d'un même domaine seulement.

## [2.3.0] - 2026-12-25

Version 2.3 : hygiène de l'annuaire et preuve de détection. 142 règles de domaine et 5 constats
d'entreprise. Détail des étapes dans les sections alpha ci-dessous.

### Ajouté

- Hygiène : Windows hors support, compte Invité activé, comptes et ordinateurs inutilisés, mot de
  passe apparent dans une description.
- Infrastructure : sous-réseaux des contrôleurs de domaine, ancienneté de la sauvegarde de
  l'annuaire, réplication des mots de passe des RODC, mises à jour DNS non sécurisées.
- Preuve de détection sur un domaine Samba jetable, jouée par la CI (`scripts/lab-samba.sh`).

### À savoir en venant de la 2.2

- Dix règles de plus : à annuaire inchangé, le nombre de défauts peut augmenter et le score
  baisser.
- Les quatre règles d'infrastructure demandent une nouvelle collecte ; sur un snapshot plus
  ancien, elles sont « non évaluées ».
- Les mises à jour de sécurité étendues (ESU) ne sont pas visibles dans l'annuaire : un Windows
  sous ESU reste signalé, à traiter par une exception.

## [2.3.0-alpha.3]

Étape 3 de la v2.3 : preuve de détection sur un annuaire réel et jetable. Aucun changement du
binaire.

### Ajouté

- `scripts/lab-samba.sh` : provisionne un domaine Samba isolé, y crée des défauts et vérifie que
  24 règles sont conformes avant et en défaut après, sur l'objet attendu.
- CI : la même preuve à chaque demande de fusion. Les règles qui dépendent de Windows (registre,
  GPO, AD CS) restent couvertes par les tests automatiques.

## [2.3.0-alpha.2]

Étape 2 de la v2.3 : quatre règles sur de nouvelles données LDAP (142 règles). Sur un snapshot
collecté avant cette version, elles sont « non évaluées ».

### Ajouté

- RMP-PROTO-043 : contrôleur de domaine hors des sous-réseaux déclarés.
- RMP-PROTO-044 : aucune sauvegarde de l'annuaire depuis plus de 30 jours.
- RMP-PRIV-021 : RODC autorisé à conserver des secrets sensibles.
- RMP-PROTO-045 : zone DNS acceptant les mises à jour non sécurisées.
- Collecte : la résolution DNS du nom de chaque DC (avec `--dns-server` s'il est donné).

### Limites connues

- RMP-PROTO-043 ne vérifie que les adresses IPv4 ; elle est « non évaluée » si le nom d'un DC ne
  se résout pas.
- ADIDNS : seul le réglage des mises à jour est lu, pas les droits des zones ni les
  enregistrements génériques.

## [2.3.0-alpha.1]

Étape 1 de la v2.3 : hygiène de l'annuaire, sans nouvelle collecte (138 règles). Un snapshot
collecté avec la v2.2 peut être réanalysé.

### Ajouté

- RMP-PROTO-041 et RMP-PROTO-042 : contrôleurs de domaine, serveurs et postes sous un Windows
  hors support à la date de la collecte.
- RMP-PRIV-017 : compte Invité activé.
- RMP-PRIV-018 et RMP-PRIV-019 : comptes utilisateur et ordinateur inutilisés depuis plus de
  180 jours.
- RMP-PRIV-020 : mot de passe apparent dans la description d'un compte. La valeur n'est pas
  recopiée dans les rapports.

Le score d'un domaine déjà audité peut baisser : ces règles comptent comme les autres.

### Limites connues

- Les mises à jour étendues (ESU) ne sont pas visibles dans l'annuaire : utiliser une exception.
- RMP-PRIV-020 ne voit pas un mot de passe écrit sans aucun mot qui l'annonce.
- Le snapshot contient les descriptions en clair : le protéger ou le chiffrer.

## [2.2.0] - 2026-12-25

Version 2.2 : preuves traçables et signées, sept règles de plus. 132 règles de domaine et
5 constats d'entreprise. Détail des étapes dans les sections alpha ci-dessous.

### Ajouté

- Rapport traçable : empreintes des fichiers analysés, du catalogue et des exceptions, règles
  remplacées ou ajoutées signalées.
- Signature des preuves : `rempart keygen --sign`, `sign` et `verify`.
- Règles : `PASSWD_NOTREQD`, ESC14, ESC15, clés racine KDS, `dSHeuristics`, SMBv1, WDigest.
- Nomenclature logicielle (SBOM CycloneDX) publiée avec chaque binaire et dans l'archive
  air-gapped.

### Chaîne de construction

- Actions GitHub épinglées par empreinte de commit, `govulncheck` figé à une version.
- La CI lance les sept cibles de fuzzing (`scripts/fuzz.sh`).

## [2.2.0-alpha.4]

Étape 4 de la v2.2 : cinq règles sur de nouvelles données collectées (132 règles).

### Ajouté

- RMP-PKI-027 : mappage de certificat faible dans `altSecurityIdentities` (ESC14).
- RMP-ACL-025 : clé racine KDS lisible ou contrôlable hors administrateurs (Golden gMSA). Seuls le
  nom et le descripteur des clés sont lus, jamais la clé.
- RMP-PROTO-038 : LDAP anonyme, exclusions AdminSDHolder ou protections KB5008383 désactivées par
  `dSHeuristics`.
- RMP-PROTO-039 et RMP-PROTO-040 : SMBv1 et WDigest sur les contrôleurs de domaine, serveurs et
  postes.

Sur un snapshot collecté avant cette version, les cinq règles sont « non évaluées ».

### Limites connues

- RMP-ACL-025 est « non évaluée » si le compte de collecte ne voit aucune clé KDS.
- RMP-PKI-027 ne vérifie pas qui peut écrire `altSecurityIdentities`.
- RMP-PROTO-039 et 040 ne lisent le registre que sur les DC ; ailleurs, seules les GPO comptent. Une
  installation de SMBv1 conservée par mise à niveau n'est pas visible sans la valeur `SMB1`.

## [2.2.0-alpha.3]

Étape 3 de la v2.2 : deux règles sur des données déjà collectées (127 règles).

### Ajouté

- RMP-PRIV-016 : comptes utilisateur actifs avec `PASSWD_NOTREQD`.
- RMP-PKI-026 : ESC15 (CVE-2024-49019), modèle de schéma v1 à sujet fourni, ouvert à
  l'inscription.

### Limites connues

- RMP-PKI-026 ne lit pas le niveau de mise à jour des autorités : sur des autorités à jour, le
  constat est à corriger ou à accepter par une exception.
- ESC15 n'ajoute pas d'arête au graphe d'attaque.

## [2.2.0-alpha.2]

Étape 2 de la v2.2 : signature des preuves.

### Ajouté

- `rempart keygen --sign` : paire de clés Ed25519 au format OpenSSH, protégée par phrase de passe.
- `rempart sign` et `rempart verify` : signatures détachées `<fichier>.sig` au format SSHSIG
  (usage `rempart-evidence`), compatibles avec `ssh-keygen -Y sign` et `-Y verify`.

### Limites connues

- La signature ne porte pas de date et ne prouve pas que la collecte était honnête.
- Pas d'horodatage qualifié ni de clé matérielle.

## [2.2.0-alpha.1]

Étape 1 de la v2.2 : rapport traçable.

### Ajouté

- Bloc `provenance` des rapports (JSON, HTML, SARIF, rapport de forêt et d'entreprise) : SHA-256
  des fichiers analysés (tels que sur le disque, chiffrés ou non), du catalogue de règles et du
  fichier d'exceptions, comptes de secours et UO de tiering imposées.
- Avertissement visible (HTML, texte, `diff`) quand `--rules-dir` remplace ou ajoute des règles,
  avec leur identifiant et leur empreinte.
- `rempart version` affiche l'empreinte du catalogue intégré.

### Limites connues

- Ces empreintes ne protègent pas contre la réécriture du rapport lui-même : la signature
  est l'étape suivante.
- L'empreinte du catalogue couvre les fichiers de règles, pas le code qui les évalue.

## [2.1.0] - 2026-12-23

Version 2.1 : chiffrement des snapshots, signature des versions, chemins à travers les approbations,
mémoire réduite à grande échelle. 125 règles de domaine et 5 constats d'entreprise.

### Ajouté

- Chiffrement des snapshots : `rempart keygen`, `collect --encrypt-to`, `--identity` pour
  `analyze`, `inspect` et `merge` (format age, clés hybrides X25519 + ML-KEM-768).
- Signature des versions : `SHA256SUMS` signé hors ligne (Ed25519, `ssh-keygen`), scripts
  `sign-release.sh`, `verify-release.sh` et `verify-release.ps1` (`docs/RELEASE-SIGNING.md`).
- Constats d'entreprise au catalogue (RMP-ENT-001 à 005) : `rempart merge --exceptions` et
  `--matrix-csv`, matrice de conformité dans les rapports texte, JSON et HTML.
- `rempart merge` : chemins à travers les approbations (RMP-ENT-004, d'un compte d'une forêt vers
  le Tier 0 d'une autre) et historique des SID accepté depuis une forêt exposée (RMP-ENT-005).
- Graphe d'attaque : les administrateurs locaux imposés par GPO prennent le contrôle des
  ordinateurs visés (hors DC). Nouvelle règle RMP-ACL-024 (125 règles).
- Fuzzing des analyseurs SYSVOL (INF, GPP, registry.pol, audit, scripts) et des éléments
  `winsec` (SID, GUID, ACE, ACL), en complément du descripteur de sécurité complet.
- CI : analyse statique gosec (version 2.31.0).
- Mesure manuelle du temps et de la mémoire par étape à grande échelle
  (`RMP_PERF_OBJECTS=500000 go test -run TestScaleMemory -v ./internal/cli`).

### Modifié

- Module Go renommé `github.com/adham-baomar/rempart`.
- Snapshot et fichier de forêt écrits et lus en flux, format inchangé. À 500 000 objets, le pic
  mémoire passe de 7,2 à 1,9 Go à la lecture et de 5,1 à 2,8 Go à l'écriture.

### Limites connues

- Les chemins à travers les approbations (RMP-ENT-004 et 005) n'ont été testés que sur des
  collectes factices (`docs/demo/`), jamais entre deux forêts réelles.
- Seuls les snapshots peuvent être chiffrés : les rapports restent en clair.
- L'état du locataire Entra ID n'est pas lu.

## [2.0.1] - 2026-12-23

Correctif de documentation et d'empaquetage. Aucun changement du code ni des règles.

### Ajouté

- Guide de prise en main `docs/QUICKSTART.md`, lié depuis le README et inclus dans l'archive
  air-gapped.

### Corrigé

- README : nombre de règles par catégorie (124 au total), version dans la commande de compilation,
  `--collect-sacl`, audit des journaux et SACL, hybride, contenu des archives.
- Archive air-gapped : liens relatifs du README et du QUICKSTART, contenu listé dans
  `LISEZMOI-AIRGAP.md`.

## [2.0.0] - 2026-12-19

Version 2.0 : conformité ANSSI/CIS, graphe d'attaque multi-sauts, traçabilité, vues d'entreprise et
hybride. 124 règles. Récapitulatif des préversions `2.0.0-alpha` et `2.0.0-beta.1` à `beta.6`, dont le
détail suit plus bas.

### Au total depuis la 1.9

- **Conformité** : matrice ANSSI et CIS (Windows Server 2022 et 2025), CSV, HTML et JSON ;
  acceptation de risque par `exceptions.yaml` (score mesuré et score avec exceptions) ; `diff` par règle
  et par exigence, tendance dans le rapport HTML (`--baseline`).
- **Graphe d'attaque multi-sauts** vers le Tier 0 : ACL, groupes, RBCD, délégations, AD CS (ESC1 à
  ESC7) ; RMP-ACL-022 et 023.
- **Traçabilité** : journaux des contrôleurs de domaine (RMP-AUDIT-001 à 004) et SACL des objets
  sensibles avec `collect --collect-sacl` (RMP-AUDIT-005 à 007).
- **Multi-forêts** : `rempart merge` et constats d'entreprise RMP-ENT-001 à 003.
- **Hybride** : comptes Entra Connect, `AZUREADSSOACC$`, AD FS (RMP-HYB-001 à 004), lus dans
  l'annuaire seul.

### Ajouté (v2.0.0)

- Test de performance de bout en bout (83 000 objets : écriture et relecture du snapshot,
  enrichissement, 124 règles, rapports JSON et HTML) ; mesure de référence 4 s, 25 s sous
  `-race` ; `RMP_PERF=1` passe à 150 000 objets.
- Test d'intégration de la chaîne : collecte simulée, analyse (JSON, HTML, SARIF, CSV, matrice),
  validation du rapport par son schéma, `diff --fail-on-regression`, tendance, `merge`.
- Archive `rempart_<version>_airgap.zip` (binaires Windows et Linux, `SHA256SUMS`, règles, schémas,
  démonstration, `LISEZMOI-AIRGAP.md`) produite par `scripts/package-airgap.sh` et publiée avec la
  version ; guide `docs/AIRGAP.md`.
- Limites connues : la signature de la version n'est pas fournie (empreintes SHA-256 seulement) ;
  le graphe d'attaque ne traverse pas les approbations entre forêts ; l'état du locataire Entra ID
  n'est pas lu.

## [2.0.0-beta.6] - 2026-12-19

Étape 3 (partie B) de la v2.0-beta : traces d'un environnement hybride (Microsoft Entra ID)
lisibles dans l'annuaire. 124 règles (120 + 4). Aucune collecte supplémentaire et aucun appel au
cloud : un snapshot existant suffit, et sans compte hybride les règles sont conformes.

### Ajouté (v2.0-beta, étape 3B : hybride)

- Collection `hybrid_assets` : comptes de synchronisation d'Entra Connect et d'Entra Cloud Sync
  (`MSOL_*`, `AAD_*`, `Sync_*`), compte `AZUREADSSOACC$` de la connexion unique fluide, compte de
  service d'AD FS (SPN d'hôte `adfs*` ou `sts*`, heuristique). Le serveur Entra Connect est lu dans la
  description du compte (« running on computer »).
- **RMP-HYB-001** (haute) compte de synchronisation hors d'une UO Tier 0 ; **RMP-HYB-002** (haute) clé
  de `AZUREADSSOACC$` non renouvelée depuis plus de 90 jours (30 recommandés) ; **RMP-HYB-003** (haute)
  serveur Entra Connect hors du Tier 0 ; **RMP-HYB-004** (haute) service AD FS porté par un compte
  utilisateur et non par un gMSA. HYB-001 et HYB-003 exigent une UO Tier 0 détectée.
- Nouveau préfixe d'identifiant `HYB` (schémas de règle et de rapport).
- Limite : l'état du locataire (jonction, authentification directe, fédération, rôles Entra) n'est pas lu.

## [2.0.0-beta.5] - 2026-12-19

Étape 3 (partie A) de la v2.0-beta : vue d'entreprise multi-forêts. Aucune règle ajoutée
(120) ; aucune connexion entre forêts.

### Ajouté (v2.0-beta, étape 3A : multi-forêts)

- **`rempart merge <foret1.json> <foret2.json>…`** : rapproche plusieurs collectes de forêt
  (une collecte par forêt, avec ses propres identifiants), hors ligne. Chaque forêt est analysée
  comme par `analyze` ; les approbations de forêt et externes sont reliées à la forêt partenaire
  collectée par nom DNS ou SID de domaine. Sorties : texte, `--format json|html`, `-o`, `--html`.
- Constats d'entreprise (hors catalogue de règles, hors score d'un domaine) : **RMP-ENT-001**
  approbation vers une forêt non auditée ; **RMP-ENT-002** approbation sortante vers une forêt dont
  le score est inférieur de 20 points ou plus ; **RMP-ENT-003** compte activé d'une forêt auditée
  membre d'un groupe Tier 0 d'une autre forêt.
- Un fichier de domaine seul est accepté comme forêt d'un domaine. Une forêt ou un domaine en double
  est refusé.

## [2.0.0-beta.4] - 2026-12-19

Étape 2 (partie B) de la v2.0-beta : audit des SACL des objets sensibles. 120 règles (117 + 3).
Facultatif : `collect --collect-sacl` (compte détenant `SeSecurityPrivilege`). Sans l'option, ou
sans le privilège, la source `ldap_sacl` est absente et les règles sont « non évaluées », jamais
en défaut.

### Ajouté (v2.0-beta, étape 2B : SACL)

- Collecte LDAP des SACL (contrôle SD_FLAGS 0x8) de la racine du domaine, d'AdminSDHolder, des
  groupes Domain Admins, Enterprise Admins, Schema Admins et Administrators, de krbtgt et des
  objets des autorités d'entreprise. Un objet illisible est signalé, sans bloquer la collecte.
- Collection `sacl_audit` ; **RMP-AUDIT-005** (haute) racine du domaine sans audit de
  WriteDacl, WriteOwner et DCSync ; **RMP-AUDIT-006** (haute) AdminSDHolder, groupes
  privilégiés et krbtgt sans audit des modifications ; **RMP-AUDIT-007** (moyenne) objets des
  autorités sans audit.
- Snapshot : champ facultatif `sacl`.

## [2.0.0-beta.3] - 2026-12-19

Étape 2 (partie A) de la v2.0-beta : journaux et traçabilité des contrôleurs de domaine.
117 règles (113 + 4). La collecte `rpc_dc_registry` lit cinq valeurs de plus par DC : relancer
`collect` pour les obtenir ; un snapshot plus ancien donne des règles « non évaluées », jamais
en défaut.

### Ajouté (v2.0-beta, étape 2A : journaux)

- Collection `dc_event_logs` (un objet par DC actif) : taille du journal Sécurité (la stratégie
  l'emporte sur le service EventLog ; une taille introuvable reste inconnue et n'est jamais
  signalée), audit de la ligne de commande des processus (4688), journalisation des blocs de
  script PowerShell (4104) et abonnement WEF (SubscriptionManager).
- **RMP-AUDIT-001** (moyenne) journal Sécurité de moins de 1 Go ; **RMP-AUDIT-002** (moyenne)
  ligne de commande des processus non journalisée ; **RMP-AUDIT-003** (moyenne) blocs de script
  PowerShell non journalisés ; **RMP-AUDIT-004** (faible) aucun transfert d'événements natif
  (un agent tiers n'est pas détectable : le constat s'accepte par une exception documentée).
  Nouveau préfixe d'identifiant `AUDIT` (schémas de règle et de rapport).
- Snapshot : `DCRegistry.logs_read` et cinq valeurs facultatives (`sec_log_max_size`,
  `sec_log_max_size_policy`, `sec_log_retention`, `cmdline_audit`, `script_block_logging`,
  `event_forwarding`), additives.
- Limite : les CA et les PAW Tier 0 ne sont pas encore couverts (même collecte à venir) ; les
  SACL des objets sensibles (`--collect-sacl`) sont l'étape 2B.

## [2.0.0-beta.2] - 2026-12-19

Étape 1 de la v2.0-beta : graphe multi-sauts vers le Tier 0. 113 règles (111 + 2) ; formats de
snapshot inchangés (aucune nouvelle collecte), rapport JSON enrichi d'un champ additif.

### Ajouté (v2.0-beta, étape 1 : chemins d'attaque multi-sauts)

- Le graphe de chemins vers le Tier 0 (ACL, groupes, GPO) reçoit des arêtes qui ne viennent pas
  d'une ACL (`internal/enrich/hops.go`) : RBCD (principaux de
  `msDS-AllowedToActOnBehalfOfOtherIdentity`), délégation contrainte vers l'hôte d'un SPN
  (conditionnelle sans transition de protocole), délégation non contrainte combinée à la
  coercition d'un DC (certaine si `--rpc-coercion-probe` a trouvé une interface exposée,
  conditionnelle sinon), AD CS (ESC1 et ESC6 sur modèle publié, ESC4 écriture sur le modèle, ESC5
  écriture sur l'autorité, ESC7 gestion de l'autorité, ESC2/ESC3 en conditionnel ; conditionnel
  aussi si aucune autorité n'est dans NTAuthCertificates). Les arêtes se combinent aux
  appartenances et aux ACL : un chemin peut enchaîner par exemple AddMember sur un groupe, puis
  l'inscription de ce groupe sur un modèle ESC1.
- Nouvelle collection `attack_paths` : chemins dont le plus court chemin utilise au moins une de
  ces arêtes, calculés deux fois (arêtes certaines, puis toutes) pour qu'un chemin conditionnel ne
  masque pas un chemin certain plus long. `control_paths` et donc RMP-ACL-003 à 006 ne changent
  pas.
- **RMP-ACL-022** (élevée) : chemin vers le Tier 0 passant par une délégation Kerberos.
  **RMP-ACL-023** (élevée) : chemin passant par AD CS (sans délégation). Seuls les chemins certains
  comptent ; les conditionnels sont affichés dans le rapport sans pénalité.
- Rapport : section HTML « Chemins d'attaque vers le Tier 0 » (chemin de bout en bout, une ligne par
  pas, badge « conditionnel » et condition) et champ JSON `attack_paths` : mesure « pas jusqu'au
  Tier 0 » (minimum, répartition par nombre de pas et par technique, chemins ouverts à tous),
  les 100 chemins les plus courts avec leur `chain`. Pour chaque principal, le plus court chemin
  certain, ACL ou non ; absent s'il n'y a aucun chemin.
- Charge : 60 000 utilisateurs, 20 000 ordinateurs et 3 000 groupes imbriqués sont enrichis en
  1,4 s environ (test `TestAttackPathsScale`) ; le calcul reste linéaire (deux parcours en largeur).
- Les comptes machine des autorités de certification ne sont pas des sources ESC4/ESC5/ESC7 : ils
  contrôlent leur propre autorité par conception (faux positif vu au premier test lab).
- Limites : un compromis d'hôte ne donne pas les comptes qui s'y connectent (sessions) ; Protected
  Users et « compte sensible » ne sont pas pris en compte pour les arêtes de délégation.

## [2.0.0-alpha] - 2026-12-19

Version alpha : matrice de conformité ANSSI/CIS, exceptions, diff par exigence et tendance
(étapes 1 à 3 ci-dessous). Les règles (111) et les formats de snapshot sont inchangés ; le JSON de
`diff` passe en version 2 (champs additifs). La suite (v2.0-beta : graphe multi-sauts,
SACL/journaux, multi-forêts) n'est pas incluse.

### Ajouté (v2.0-alpha, étape 3 : diff par exigence et tendance)

- `diff` ajoute le delta par EXIGENCE (matrice de conformité) à celui par règle : exigence passée
  en défaut, corrigée, acceptée par une exception, acceptation perdue (exception expirée ou
  nouvel objet en défaut), autre changement de statut, ajoutée, retirée. Le JSON de comparaison
  passe en `diff_version` 2 (champs `requirements`, `requirement_counts`,
  `requirements_compared`, `score_with_exceptions_delta`, `old/new.score_with_exceptions`, tous
  additifs). Si un des rapports n'a pas de matrice (avant la v2.0), les exigences ne sont pas
  comparées et le reste est inchangé.
- `--fail-on-regression` n'est PAS affaibli par les exceptions : il se fonde sur les constats
  bruts et le score mesuré, que les exceptions ne modifient jamais ; un défaut apparu reste une
  régression même s'il est entièrement accepté. Le delta par exigence et le score avec
  exceptions sont informatifs (ils ne déclenchent ni n'empêchent le code de sortie).
- `analyze --baseline ancien.json` (rapport JSON d'un audit précédent, `analyze -o`) : le rapport
  HTML affiche une section « Tendance » (score mesuré et avec exceptions avant/après, niveau,
  règles en défaut, défauts apparus/aggravés/corrigés, objets, règles et exigences qui ont
  changé, score par catégorie), une flèche (▲ mieux, ▼ moins bien, ◆ modifié, ● accepté,
  ✚ nouveau, = inchangé, toujours accompagnée d'un libellé) sur chaque règle et chaque exigence,
  et la sortie texte une ligne de tendance. Rapport de forêt : tendance de la forêt puis de chaque
  domaine ; un rapport de domaine peut être comparé au domaine de même nom d'une baseline de
  forêt. Sans `--baseline`, rien ne change ; le JSON, le SARIF et les CSV ne dépendent jamais de la
  baseline.

### Ajouté (v2.0-alpha, étape 2 : exceptions et acceptation de risque)

- `analyze --exceptions <exceptions.yaml>` : acceptation de risque formalisée (format
  `version: 1`, exemple dans `docs/exceptions.example.yaml`). Chaque exception vise UNE règle
  et des objets NOMMÉS (pas de règle entière, pas de joker), avec une justification, un
  approbateur (`approved_by`), une date d'approbation (`approved_on`) et une échéance
  (`expires`) obligatoires ; l'échéance est au plus 12 mois après l'approbation. Un champ
  `domain` facultatif limite l'exception à un domaine. Toutes les erreurs du fichier sont
  rapportées d'un coup (code de sortie 2) ; une règle inconnue est une erreur.
- Un défaut accepté n'est jamais masqué : il reste en défaut dans les constats, avec ses
  preuves, marqué « Accepté » (texte, HTML, JSON `accepted`, CSV des défauts et matrice
  CSV : colonnes `accepte`, `exception`, `approuve_par`, `echeance` ajoutées en fin de ligne ;
  SARIF : `suppressions` de statut accepté). Une exigence dont tous les défauts sont acceptés
  passe à « Accepté » dans la matrice ; s'il reste un défaut non accepté, elle reste « En
  défaut ».
- Score affiché avec et sans exceptions (une décimale et l'écart) : `score` reste le score MESURÉ (celui que compare
  `diff`), `score_with_exceptions` exclut les défauts acceptés. Un nouvel objet en défaut
  n'est jamais couvert (les exceptions nomment les objets).
- Exception expirée : ignorée (les défauts comptent de nouveau) et signalée en avertissement,
  le jour de l'échéance incluse. Exception dont les objets ne sont plus en défaut : signalée
  « périmée » (à retirer). Exception qui expire dans 30 jours ou moins : signalée. Règle non
  évaluée : exception « non vérifiable ».
- `diff --fail-on-regression` ne tient pas compte des exceptions : un défaut qui apparaît est
  une régression même s'il est accepté par une exception.
- Rapport HTML : section « Exceptions » (état, objets, approbation, échéance, jours restants).
  Rapport JSON : blocs facultatifs `exceptions` et `score_with_exceptions`, `accepted` et
  `fully_accepted` par constat (`report_version` reste 1, schéma complété). Sur une collecte
  de forêt, chaque domaine applique le fichier ; le score de forêt reste le score mesuré.

### Ajouté (v2.0-alpha, étape 1 : matrice de conformité)

- Matrice de conformité : pour chaque exigence d'un référentiel, les règles qui la
  vérifient, leur statut et la preuve (objet, valeur lue, source de collecte). Statuts :
  conforme, en défaut, non évalué, non applicable (règles sans objet dans leur portée),
  accepté (acceptation de risque, étape 2). Un défaut l'emporte sur une règle
  non évaluée. Les points de contrôle ANSSI sont déduits de `references.anssi` des règles ;
  les contrôles CIS viennent de `requirements/cis-ws2022-dc.yaml` (benchmark Windows
  Server 2022 v5.1.0, 23 exigences) et `requirements/cis-ws2025-dc.yaml` (Windows Server
  2025 v2.1.1, 22 exigences). Numéros de section et profils relevés dans les PDF des
  benchmarks ; une règle plus souple que le CIS (seuil plus bas, périmètre réduit) est liée
  en « related », donc l'exigence est marquée partielle. Le 2025 n'a plus le contrôle sur le
  hachage LM et renumérote le niveau d'authentification LAN Manager (2.3.11.6).
- Une exigence sans défaut mais seulement partielle (règles liées plus souples que le CIS)
  s'affiche « Aucun défaut mesuré » et non « Conforme », dans le CSV et le HTML.
- `analyze --matrix-csv <fichier>` : export CSV (une ligne par exigence, règle et objet en
  défaut ; mêmes options `--csv-delimiter` et `--csv-no-bom`). Sur une collecte de forêt,
  toutes les lignes portent le domaine.
- Rapport HTML : section « Conformité aux référentiels » (synthèse par référentiel et
  détail par exigence). Rapport JSON : bloc facultatif `compliance` (`report_version` reste
  1, schéma complété).

## [1.9.0] - 2026-12-18

111 règles (2 nouvelles). Chiffrement SMB des contrôleurs de domaine et audit avancé
évalué avec les défauts de Windows. Une nouvelle collecte est nécessaire pour les valeurs
SMB du registre des DC ; le format du snapshot reste en version 1 (champs facultatifs
`legacy_audit` et `smb_*`). Un ancien snapshot reste lisible.

### Ajouté

- Chiffrement SMB des contrôleurs de domaine (v1.9, étape 1). Le registre de chaque DC
  fournit en plus `EncryptData` et `RejectUnencryptedAccess` (LanmanServer\Parameters)
  et `RequireEncryption` du client SMB (stratégie LanmanWorkstation, puis réglage local).
  Windows n'écrit pas une valeur restée au défaut : absente = chiffrement non exigé
  (vérifié sur Windows Server 2022). Champs facultatifs du snapshot `smb_encrypt_data`,
  `smb_reject_unencrypted_access`, `smb_client_require_encryption`,
  `smb_client_require_encryption_policy`.
- `RMP-PROTO-036` (low) : chiffrement SMB non exigé par un DC, ou exigé en acceptant les
  clients sans chiffrement.
- `RMP-PROTO-037` (low) : client SMB d'un DC Windows Server 2025 (build 26100 et plus)
  sans chiffrement exigé ; les DC plus anciens ne sont pas relevés.

### Modifié

- Audit avancé des DC et des autorités (`RMP-PROTO-034` et `RMP-PKI-025`, révision 2,
  v1.9 étape 2) : une sous-catégorie qu'aucune stratégie avancée ne définit n'est plus
  comptée « sans audit ». Elle prend la valeur de la stratégie d'audit de base
  (`[Event Audit]` de GptTmpl.inf, champ facultatif `legacy_audit` du snapshot) quand
  Windows l'applique (aucune stratégie avancée sur le serveur, ou
  `SCENoApplyLegacyAuditPolicy` réglé à 0 par GPO), sinon la valeur par défaut de
  Windows Server relevée avec auditpol sur Windows Server 2022. Moins de faux positifs
  sur les serveurs sans GPO d'audit ; l'origine « défaut de Windows » signale qu'un
  réglage local (auditpol) n'est pas lisible à distance.

## [1.8.0] - 2026-12-18

109 règles (19 nouvelles). Environnements isolés et alignement ANSSI/CIS : modèle de
tiering renforcé (silos d'authentification, Protected Users, blindage Kerberos), PKI hors
ligne (CRL, NTAuth, registre des autorités, points HTTP de CDP, AIA et OCSP), comptes de
secours, mappage fort des certificats et coercition RPC sur les DC, journalisation (audit
avancé des DC et des autorités) et reprise (corbeille AD, rotation de krbtgt).

Nouvelles options : `analyze --emergency-account` (comptes de secours),
`collect --rpc-coercion-probe` (test facultatif des interfaces RPC de coercition) et
`collect --no-pki-http` (désactive les requêtes HTTP vers CDP, AIA et OCSP).

Une nouvelle collecte est nécessaire pour les nouvelles sources (`ldap_authn`, `ldap_cdp`,
`http_pki`, `rpc_coercion`) et les nouvelles valeurs du registre des DC et des autorités ;
le format du snapshot reste en version 1 (champs facultatifs `authn`,
`assigned_authn_policy_silo`, `assigned_authn_policy`, `kerberos_policy`, `crls`,
`cdp_read`, `role_separation_enabled`, `audit_filter`, `crl_period*`,
`crl_publication_urls`, `cacert_publication_urls`, `extended`, `pki_endpoints`,
`strong_certificate_binding_enforcement`, `certificate_mapping_methods`, `build_number`,
`ubr`, `rpc_probes`, `rpc_filters`, `rpc_filters_read`, `recycle_bin`,
`key_version_number`). Un ancien snapshot reste lisible : les règles qui dépendent d'une
source absente sont marquées non évaluées.

### Ajouté

#### Tier 0 : silos d'authentification et Kerberos

- **Préfixe de règle `TIER`** dans le schéma des règles et des rapports. Les règles TIER
  restent rangées dans la catégorie « Comptes privilégiés » du score.
- **Silos et stratégies d'authentification** (source `ldap_authn`) : objets
  `msDS-AuthNPolicySilo` et `msDS-AuthNPolicy` de `CN=AuthN Policy Configuration`,
  attributs `msDS-AssignedAuthNPolicySilo` et `msDS-AssignedAuthNPolicy` des comptes.
  Chaque utilisateur reçoit son silo, sa stratégie effective ([MS-KILE] §3.3.5.4 et
  §3.3.5.5 : le silo l'emporte sur la stratégie directe quand le compte y est autorisé)
  et la durée de vie effective de son TGT (stratégie appliquée, sinon 4 h pour Protected
  Users, sinon stratégie Kerberos du domaine). Résumé de collecte : ligne « silos ».
- **Stratégie Kerberos du domaine** : section `[Kerberos Policy]` de GptTmpl.inf
  (`MaxTicketAge`, `MaxRenewAge`, `MaxServiceAge`, `MaxClockSkew`), résolue sur les GPO
  liées à la racine du domaine (collection `domains`).
- **Blindage Kerberos (FAST) des DC** : `EnableCbacAndArmor` et `CbacAndArmorLevel` lus
  dans le registre de chaque DC et dans Registry.pol (collection `dc_hardening`).
- RMP-TIER-001 compte Tier 0 hors Protected Users (medium, niveau 3).
- RMP-TIER-002 compte Tier 0 sans silo appliqué, stratégie en audit ou sans condition
  d'origine, ou TGT de plus de 240 minutes (medium, niveau 4).
- RMP-KRB-011 contrôleur de domaine sans blindage Kerberos (medium, niveau 4).
- RMP-KRB-012 stratégie Kerberos du domaine au-delà de 10 h / 600 min / 7 jours, ou
  illimitée (low, niveau 3).

#### Comptes de secours

- **`analyze --emergency-account`** (et `inspect`), répétable, « compte » ou
  « DOMAINE\compte ». Le RID 500 l'est toujours. Ces comptes sont exclus de RMP-TIER-001
  et RMP-TIER-002 ; un compte déclaré introuvable ou non privilégié est signalé dans les
  avertissements.
- RMP-PRIV-015 compte de secours sans protections compensatoires : utilisé depuis le
  dernier changement de mot de passe, mot de passe de plus d'un an, SPN, délégation
  possible, RC4/DES, pré-authentification désactivée (medium, niveau 3).

#### PKI en environnement isolé

- **CRL de l'annuaire** (source `ldap_cdp`) : objets `cRLDistributionPoint` de
  `CN=CDP,CN=Public Key Services`, CRL de base et delta décodées (numéro, dates,
  extension « Next CRL Publish » 1.3.6.1.4.1.311.21.4, indicateur delta) et signature
  vérifiée avec les certificats d'autorité de l'annuaire ; seul un résumé est conservé.
  Collection `crls`, résumé de collecte : ligne « CRL ».
- **Registre des autorités** : `RoleSeparationEnabled`, `AuditFilter`, `CRLPeriod(Units)`
  et `CRLDeltaPeriod(Units)` (collection `cert_authorities` : `roleSeparation`,
  `auditFilter`, `auditMissing`, `crlPeriod`, `deltaCrlPeriod`, `registryExtended`).
- **Collection `ntauth_certificates`** : chaque certificat de NTAuthCertificates avec
  l'autorité d'entreprise correspondante (certificat actuel, ou ancien certificat de
  même sujet publié sous CN=AIA). Un certificat qui porte le nom (CN) d'une autorité
  d'entreprise sans être le sien est signalé comme une ancienne installation probable.
- **Points HTTP de la PKI** (source `http_pki`, `collect --no-pki-http` pour la
  désactiver) : URL CDP, AIA et OCSP des certificats d'autorité de l'annuaire et des
  emplacements `CRLPublicationURLs` / `CACertPublicationURLs` du registre des autorités
  (variables %1 à %11 remplacées). Requêtes GET sans authentification ni proxy : CRL
  décodée et vérifiée (ajoutée à `crls` avec la source `http`, comparée au numéro de la
  CRL de l'annuaire), certificat AIA comparé à celui de l'autorité, requête OCSP pour un
  numéro fictif (RFC 6960 §A.1) avec vérification de la signature et du certificat de
  signature ; une réponse refusée nomme le signataire et l'autorité qui a émis son
  certificat. Collection `pki_endpoints`, résumé de collecte : ligne « PKI HTTP ».
- RMP-PKI-015 CRL de base expirée, non republiée à la date prévue (plus de 2 h de
  retard) ou, sans date de publication planifiée, expirant dans moins de 48 h (high,
  niveau 3).
- RMP-PKI-016 CDP HTTP injoignable, invalide ou plus ancien que l'annuaire (medium,
  niveau 3).
- RMP-PKI-017 AIA HTTP injoignable ou qui sert un autre certificat (low, niveau 3).
- RMP-PKI-018 certificat expiré ou d'une autorité hors service d'inscription dans
  NTAuthCertificates (medium, niveau 3).
- RMP-PKI-019 séparation des rôles non imposée sur l'autorité (low, niveau 4).
- RMP-PKI-020 audit de l'autorité incomplet, `AuditFilter` différent de 127 (medium,
  niveau 3).
- RMP-PKI-022 répondeur OCSP injoignable, en erreur ou dont le certificat de signature
  expire sous 14 jours (medium, niveau 3).

#### Contrôleurs de domaine : mappage des certificats et coercition

- **Mappage des certificats** (registre des DC) : `StrongCertificateBindingEnforcement`
  (clé `Services\Kdc`), `CertificateMappingMethods` (Schannel), `CurrentBuildNumber` et
  `UBR`. Le mode effectif du mappage fort (KB5014754) tient compte des mises à jour de
  février 2025 (application complète sans la valeur) et de septembre 2025 (valeur
  ignorée, application complète imposée).
- **Test facultatif des interfaces RPC de coercition** (`collect --rpc-coercion-probe`,
  source `rpc_coercion`, Windows avec `--auth sspi`) : requête de liaison DCE/RPC sans
  appel de méthode vers MS-EFSR (`\pipe\efsrpc`, `\pipe\lsarpc`) et MS-DFSNM
  (`\pipe\netdfs`) sur chaque DC. Résumé de collecte : ligne « RPC coercion » (DC testés,
  joignables et liaisons acceptées).
- **Filtres RPC persistants** des DC (`netsh rpc filter`) : lus en lecture seule dans
  `BFE\Parameters\Policy\Persistent\Filter` et décodés (action, condition sur le jeton,
  interface). Un filtre RPC bloque l'appel de méthode mais pas la liaison : une interface
  bloquée ou réservée par filtre (MS-DFSNM aux Admins du domaine) n'est pas retenue.
- RMP-PKI-023 mappage fort des certificats non appliqué par un DC (high, niveau 2).
- RMP-PKI-024 ESC10 : mappage UPN accepté par Schannel sur un DC (high, niveau 3).
- RMP-PROTO-033 interface RPC de coercition joignable sur un DC (medium, niveau 3).

#### Journalisation et reprise

- **Audit avancé des GPO** (`audit.csv`, par GUID de sous-catégorie, y compris les
  fichiers localisés : cible « Système », en-têtes traduits) évalué sur chaque DC et
  chaque serveur d'autorité (collection `audit_policy`) : la GPO la plus prioritaire qui
  définit une sous-catégorie l'emporte ; une sous-catégorie qu'aucune GPO ne définit est
  comptée sans audit (valeurs par défaut de Windows et `auditpol` local non lus).
- **Corbeille Active Directory** (`msDS-EnabledFeatureBL`, lue avec la forêt, champ
  facultatif `recycle_bin`).
- **Version de clé de krbtgt** (`msDS-KeyVersionNumber`, champ facultatif
  `key_version_number`).
- RMP-PROTO-034 audit avancé insuffisant sur un DC (medium, niveau 2).
- RMP-PKI-025 audit avancé insuffisant sur un serveur d'autorité (medium, niveau 3).
- RMP-PROTO-035 corbeille Active Directory non activée (low, niveau 3).
- RMP-KRB-013 krbtgt sans double rotation récente : plus de 180 jours (jusqu'à 365, au-delà
  RMP-PRIV-003) ou version de clé inférieure à 4 (medium, niveau 2).

### Modifié

- docs/RULES.md liste toutes les sources de collecte (`rpc_dc_registry`, `rpc_coercion`,
  `ldap_forest`, `ldap_authn`, `ldap_cdp`, `http_ca`, `http_pki`) et l'option qui
  désactive chacune.
- README : nombre de règles par catégorie, nouvelles collectes, droits nécessaires et
  options de la v1.8.

## [1.7.0] - 2026-12-16

90 règles. Forêts multi-domaines : `collect --forest` collecte tous les domaines dans un
seul fichier, `analyze` produit un rapport de forêt (score du domaine le plus faible) et
quatre règles inter-domaines s'ajoutent. Une nouvelle collecte est utile pour enregistrer
la forêt (source `ldap_forest`) ; le format du snapshot reste en version 1 (champ
facultatif `forest`). Sur une forêt d'un seul domaine, les résultats ne changent pas.

### Ajouté

- **Forêt multi-domaines, collecte** : `rempart collect --forest` lit la liste des domaines
  de la forêt dans la partition de configuration (objets crossRef de `CN=Partitions`, DC
  déclarés dans `CN=Sites`), puis collecte chaque domaine à son tour dans un seul fichier
  `rempart-foret-<racine>-<date>.json` (un snapshot complet par domaine). Les DC d'un
  domaine sont trouvés par DNS, sinon parmi ceux déclarés dans la configuration (RODC
  exclus), ou imposés par `--domain-server domaine=DC`. Un refus d'authentification
  n'entraîne pas d'essai sur un autre DC (verrouillage du compte d'audit). Un domaine en
  échec n'arrête pas les autres : le fichier est écrit et le code de sortie signale l'échec.
  Le registre des autorités et l'inscription web AD CS, communs à la forêt, ne sont
  interrogés qu'une fois.
- **Forêt dans chaque snapshot** : la liste des domaines et de leurs DC est aussi enregistrée
  dans les collectes simples (champ `forest`, source `ldap_forest`) ; le résumé de collecte
  l'affiche et suggère `--forest` quand la forêt compte plusieurs domaines.
- `rempart inspect` lit une collecte de forêt (liste des domaines, puis chaque domaine ;
  `--domain` pour n'en afficher qu'un) ; `rempart analyze --domain` analyse un domaine d'une
  collecte de forêt.
- **Forêt multi-domaines, analyse** : `rempart analyze` sur une collecte de forêt (sans
  `--domain`) analyse chaque domaine et produit un rapport de forêt : score de la forêt égal à
  celui de son domaine le plus faible (la forêt est la frontière de sécurité), indicatif si un
  domaine l'est ou n'a pas été collecté ; tableau des domaines ; constats AD CS (partition de
  configuration commune) regroupés une seule fois avec les domaines concernés, tout en restant
  comptés dans le score de chaque domaine. Sortie texte : seules les règles en défaut, non
  évaluées ou en erreur sont détaillées pour chaque domaine.
- Rapport de forêt dans tous les formats : JSON (`kind` = `forest`, schéma
  `schemas/forest-report.schema.json`, un rapport de domaine complet par domaine), HTML
  autonome (synthèse de la forêt puis une section par domaine, filtres communs), CSV (une
  seule en-tête, colonne `domaine`), SARIF (un `run` par domaine).
- `rempart diff` compare deux rapports de forêt : score et niveau de la forêt, domaines
  apparus ou disparus, puis comparaison de chaque domaine. `--fail-on-regression` signale
  aussi un domaine qui n'est plus analysé.
- **Règles inter-domaines** (90 règles, dossier `rules/ad/forest`) :
  - **RMP-PRIV-011** (critique) : principal d'une autre forêt (ForeignSecurityPrincipal)
    membre direct d'un groupe Tier 0. Évaluable sur une collecte simple.
  - **RMP-PRIV-012** (élevée) : compte ou groupe d'un autre domaine de la forêt membre direct
    d'un groupe Tier 0, hors appartenances par défaut (Enterprise Admins, Schema Admins et
    Enterprise Key Admins de la racine). Non évaluée tant que tous les domaines de la forêt
    ne sont pas dans la collecte (`collect --forest`), sauf forêt d'un seul domaine.
  - **RMP-PRIV-013** (moyenne) : membres permanents d'Enterprise Admins ou de Schema Admins
    (domaine racine, Administrateur intégré exclu).
  - **RMP-ACL-021** (élevée) : administrateurs d'un autre domaine de la forêt qui contrôlent
    un objet Tier 0 (droit direct ou chemin). Ces chemins ne relèvent plus de RMP-ACL-003 à
    006 (révisions incrémentées).
- Sur une collecte de forêt, les comptes et groupes des autres domaines sont résolus (nom
  `DOMAINE\compte`, domaine, privilégié chez lui) ; Enterprise Admins, Schema Admins et
  Enterprise Key Admins de la racine sont Tier 0 dans chaque domaine. `rempart inspect`
  affiche les membres Tier 0 venus d'ailleurs et les membres permanents d'Enterprise Admins
  et de Schema Admins.

## [1.6.0] - 2026-12-16

86 règles. Nouvelle collecte requise pour lire `msDS-GroupMSAMembership` (source
`ldap_msa`, toutes plateformes). Le format du snapshot reste en version 1 (champ facultatif
`group_msa_membership`).

### Ajouté

- **Lecteurs des mots de passe de gMSA et dMSA** : `msDS-GroupMSAMembership`
  (PrincipalsAllowedToRetrieveManagedPassword) est collecté avec les comptes (source
  `ldap_msa`) ; le mot de passe n'est jamais lu. Le contrôle d'accès est rejoué avec le jeton
  de chaque principal cité (refus et appartenances compris). Collection
  `managed_service_accounts`, bloc « Comptes de service gérés » dans `rempart inspect`, ligne
  « gMSA/dMSA » dans le résumé de collecte.
- **Chemins de contrôle** : nouveaux droits `ReadGMSAPassword` (lecteur du mot de passe) et
  `WriteGMSAMembership` (écriture de `msDS-GroupMSAMembership`). Un gMSA privilégié lisible
  par un principal non privilégié est signalé par RMP-ACL-003/005/006, un gMSA du Tier 1 par
  RMP-ACL-009/010.
- **RMP-ACL-012** (élevée) : mot de passe d'un gMSA ou dMSA lisible par un principal ouvert à
  tous (Domain Computers, Domain Users…).
- **RMP-ACL-013** (élevée) : gMSA ou dMSA rangé dans le Tier 0 lisible hors du Tier 0.
- **RMP-ACL-014** (faible) : compte utilisateur autorisé à récupérer le mot de passe d'un gMSA
  ou dMSA.
- **Lecteurs des mots de passe LAPS** : pour chaque ordinateur géré par LAPS, le contrôle
  d'accès est rejoué sur `ms-Mcs-AdmPwd`, `msLAPS-Password`, `msLAPS-EncryptedPassword` et
  `msLAPS-EncryptedDSRMPassword` (attributs confidentiels : ReadProperty et ControlAccess,
  jeux de propriétés compris), avec les GUID lus dans le schéma. Aucun mot de passe n'est
  lu. Collection `laps_readers`, bloc « Lecteurs des mots de passe LAPS » dans
  `rempart inspect`, droit `ReadLAPSPassword` dans les chemins de contrôle (un serveur du
  Tier 1 lisible hors tiering est signalé par RMP-ACL-009).
- **RMP-ACL-015** (critique) : mot de passe LAPS d'un ordinateur du Tier 0 (autorité de
  certification, UO Tier 0) lisible hors du Tier 0.
- **RMP-ACL-016** (élevée) : mot de passe LAPS lisible par un principal ouvert à tous.
- **RMP-ACL-017** (moyenne) : mot de passe LAPS d'un poste du Tier 2 lisible par un principal
  hors tiering (helpdesk non classé).
- **Chemins de contrôle vers le Tier 2** : collection `tier2_paths`, calculée comme pour le
  Tier 1 (UO T2 détectée ou `--tier2-ou`). Un chemin qui atteint déjà le Tier 0 ou le Tier 1
  n'est pas compté deux fois. Bloc « Chemins vers le Tier 2 » dans `rempart inspect`.
- **Délégations sur les UO et le domaine** : collection `delegations`, une entrée par ACE
  explicite (non héritée) qui accorde un droit de contrôle à un principal non privilégié sur
  la racine du domaine, une UO ou un conteneur (réinitialisation de mot de passe, membres de
  groupe, création et suppression d'objets, écriture d'attributs, contrôle total). Les
  groupes intégrés et les délégations par défaut de Windows sont écartés (Propriétaires
  créateurs de la stratégie de groupe, DnsAdmins sur `CN=MicrosoftDNS`, droits étendus sans
  effet propre comme Apply-Group-Policy ou Unexpire-Password). Bloc
  « Délégations » dans `rempart inspect`.
- **RMP-ACL-018** (moyenne) : principal hors tiering qui contrôle un poste, un compte ou un
  groupe du Tier 2.
- **RMP-ACL-019** (élevée) : délégation de réinitialisation de mot de passe posée à la racine
  du domaine ou sur `CN=Users`.
- **RMP-ACL-020** (faible) : délégation accordée directement à un compte utilisateur plutôt
  qu'à un groupe.

## [1.5.0] - 2026-12-16

77 règles (68 en 1.4.0). Nouvelle collecte requise (Windows, `--auth sspi`) pour lire
`Registry.pol`, les préférences de registre, les nouvelles valeurs du registre des DC et
sonder l'inscription web AD CS. Le format du snapshot reste en version 1 (`web_enrollment`,
`enrollment_servers` et les nouveaux champs du registre sont facultatifs) ; le rapport JSON
reste en `report_version` 1.

### Ajouté

- **Registry.pol** : la partie ordinateur des modèles d'administration de chaque GPO
  (`Machine/Registry.pol`, format PReg) est lue, pour les clés de sécurité suivies (`Lsa`,
  `MSV1_0`, `Netlogon`, `NTDS`, `LanManServer`, `LanmanWorkstation`). Une valeur écrite par
  `Set-GPRegistryValue` (scripts de correction de Rempart) est donc désormais vue, y compris
  pour les règles des contrôleurs de domaine ; dans une même GPO, le modèle de sécurité
  l'emporte.
- **Durcissement NTLM des ordinateurs actifs** (DC, serveurs membres et postes connectés
  depuis 90 jours) : collection `host_hardening`, valeurs déduites des GPO (registre lu pour
  les DC), bloc « Durcissement NTLM des ordinateurs actifs » dans `rempart inspect`. Le
  registre des DC lit en plus NoLMHash, NTLMMinClientSec, NTLMMinServerSec,
  RestrictSendingNTLMTraffic, AuditReceivingNTLMTraffic, AuditNTLMInDomain et
  RestrictNTLMInDomain.
- **RMP-PROTO-026** (élevée) : serveur membre ou poste qui envoie des réponses NTLMv1 ou LM
  (LmCompatibilityLevel < 3).
- **RMP-PROTO-027** (élevée) : hachage LM des mots de passe conservé (NoLMHash = 0).
- **RMP-PROTO-028** (moyenne) : sécurité de session NTLM minimale sans NTLMv2 ou sans
  128 bits.
- **RMP-PROTO-029** (faible) : contrôleur de domaine sans audit de NTLM.
- **Préférences de registre** (`Machine/Preferences/Registry/Registry.xml`) : valeurs des clés
  suivies ; une préférence désactivée ou supprimée est ignorée, une préférence soumise à un
  ciblage n'est pas retenue. Dans une GPO, les préférences l'emportent sur le modèle de
  sécurité, qui l'emporte sur `Registry.pol`.
- **Protection de LSA et Credential Guard** dans `host_hardening` : RunAsPPL (stratégie
  « Configure LSASS to run as a protected process » ou valeur directe ; registre des DC),
  LsaCfgFlags et EnableVirtualizationBasedSecurity (stratégie DeviceGuard ou valeurs
  directes), défauts de Windows 11 et Windows Server 2025 pris en compte.
- **RMP-PROTO-030** (élevée) : protection de LSA absente sur un DC ou un ordinateur Tier 0.
- **RMP-PROTO-031** (moyenne) : protection de LSA absente sur un serveur ou un poste hors
  Tier 0.
- **RMP-PROTO-032** (moyenne) : Credential Guard ni imposé ni actif par défaut sur un serveur
  ou un poste.
- **Inscription web AD CS (ESC8)** : source `http_ca`, collection `web_enrollment`. Les
  points sondés sont `/certsrv/` de chaque autorité d'entreprise, en HTTP et en HTTPS, et les
  services d'inscription (CES) de `msPKI-Enrollment-Servers`. Une requête sans identifiants
  lit les schémas d'authentification ; sous Windows avec `--auth sspi`, deux jetons Kerberos
  (avec et sans liaison de canal tls-server-end-point) testent la protection étendue, et
  seulement si le certificat du serveur est vérifié. Aucune redirection n'est suivie, aucun
  proxy n'est utilisé. Bloc « Inscription web AD CS » dans `rempart inspect`, option
  `--no-web-enrollment`, ligne « inscription web » dans le résumé de collecte.
- **RMP-PKI-013** (critique) : inscription web AD CS en HTTP avec authentification NTLM
  (relais NTLM vers AD CS, ESC8).
- **RMP-PKI-014** (élevée) : inscription web AD CS en HTTPS qui accepte NTLM sans exiger la
  protection étendue (EPA).
- Règles : champ facultatif `condition.scope`, objets concernés par la règle (seuls ceux-là
  sont évalués et comptés comme examinés).

## [1.4.0] - 2026-12-15

68 règles (59 en 1.3.0). Nouvelle collecte requise (Windows, `--auth sspi`) pour les groupes
imposés par GPO et le durcissement des contrôleurs de domaine. Le format du snapshot reste
en version 1 (`dc_registry` et les nouveaux champs de `content` sont facultatifs) ; le
rapport JSON reste en `report_version` 1.

### Ajouté

- **Groupes locaux imposés par GPO** : groupes restreints (section `[Group Membership]` de
  `GptTmpl.inf`, lignes `__Members` et `__Memberof`) et préférences « Groupes locaux »
  (`Machine/Preferences/Groups/Groups.xml`) ; collection `gpo_local_groups` avec la portée
  de chaque GPO par tier. Groupes suivis : Administrateurs, Opérateurs de sauvegarde, de
  serveur, de compte et d'impression, Administrateurs Hyper-V, Utilisateurs du Bureau à
  distance et de gestion à distance, et groupes Tier 0 du domaine sur les DC.
- **RMP-PROTO-017** (critique) : principal hors Tier 0 ajouté à un groupe d'administration
  de DC ou d'ordinateurs Tier 0.
- **RMP-PROTO-018** (élevée) : groupe ouvert à tous ajouté aux administrateurs ou au Bureau
  à distance d'ordinateurs hors Tier 0.
- **RMP-PROTO-019** (moyenne) : comptes Tier 0 ajoutés aux administrateurs ou au Bureau à
  distance d'ordinateurs hors Tier 0.
- **RMP-PROTO-020** (élevée) : principal ni Tier 0 ni Tier 1 ajouté aux administrateurs de
  serveurs Tier 1.
- Bloc « Groupes locaux imposés par GPO » dans `rempart inspect`.
- **Durcissement des contrôleurs de domaine** (source `rpc_dc_registry`, `--no-dc-registry`) :
  registre de chaque DC (LDAPServerIntegrity, LdapEnforceChannelBinding,
  LmCompatibilityLevel, RequireSecuritySignature, démarrage du Spouleur) et état du
  Spouleur ; à défaut, valeurs déduites des GPO appliquées aux DC (`GptTmpl.inf`, sections
  `[Registry Values]` et `[Service General Setting]`) puis des défauts de Windows.
  Collection `dc_hardening`, bloc « Durcissement des contrôleurs de domaine » dans
  `rempart inspect`.
- **RMP-PROTO-021** (élevée) : signature LDAP non exigée par un DC.
- **RMP-PROTO-022** (moyenne) : liaison de canal LDAP (EPA) non exigée toujours.
- **RMP-PROTO-023** (élevée) : NTLMv1 ou LM accepté par un DC (LmCompatibilityLevel < 5).
- **RMP-PROTO-024** (élevée) : Spouleur d'impression actif sur un DC (PrinterBug).
- **RMP-PROTO-025** (élevée) : signature SMB non exigée par un DC.

## [1.3.0] - 2026-12-15

59 règles (54 en 1.2.0). Nouvelle collecte requise (Windows, `--auth sspi`) pour les règles
de contenu des GPO. Le format du snapshot reste en version 1 : `content` (GPO) et
`netlogon` sont des ajouts facultatifs ; le rapport JSON reste en `report_version` 1.

### Ajouté

- **Contenu des GPO dans SYSVOL** (source `smb_gpo_content`) : lecture des fichiers de
  préférences (`Machine/Preferences` et `User/Preferences`) de chaque GPO, avec
  l'identité de la session ; `--no-gpo-content` pour la désactiver. Bloc « Contenu des
  GPO » dans `rempart inspect`.
- **RMP-PROTO-012** (critique) : mots de passe des préférences de GPO (cpassword), y
  compris dans une GPO non liée ou un élément désactivé. Le compte est rattaché à
  l'annuaire (privilégié, désactivé, mot de passe changé depuis) ; le mot de passe n'est
  jamais conservé ni affiché.
- **Scripts des GPO et du partage NETLOGON** : analyse des scripts (`.bat`, `.cmd`, `.ps1`,
  `.psm1`, `.psd1`, `.vbs`, `.js`, `.wsf`, `.kix`, `scripts.ini`, `psscripts.ini`).
- **RMP-PROTO-013** (élevée) : identifiants en clair dans ces scripts (`net use`/`net user`
  avec mot de passe, `psexec -p`, `cmdkey /pass`, `schtasks /rp`, `MapNetworkDrive`,
  `ConvertTo-SecureString -AsPlainText`, `-Password`, chaînes de connexion, variables de
  mot de passe). Extrait conservé avec le secret masqué.
- **Droits d'utilisateur accordés par GPO** : section `[Privilege Rights]` de `GptTmpl.inf`,
  avec la portée de chaque GPO (ordinateurs atteints d'après les liens, le blocage
  d'héritage, les liens appliqués et la partie ordinateur désactivée ; collection
  `gpo_user_rights`).
- **RMP-PROTO-014** (critique) : privilège sensible (SeDebug, SeTcb, SeBackup, SeRestore,
  SeTakeOwnership, SeLoadDriver, SeImpersonate, SeEnableDelegation, SeSyncAgent…) accordé
  hors Tier 0 par une GPO qui s'applique à des DC ou à des ordinateurs Tier 0.
- **RMP-PROTO-015** (élevée) : privilège sensible accordé à un groupe ouvert à tous sur des
  ordinateurs hors Tier 0.
- **RMP-PROTO-016** (élevée) : comptes Tier 0 autorisés à ouvrir une session en tant que
  service, en tant que tâche, en local ou par le Bureau à distance sur des ordinateurs hors
  Tier 0.

### Corrigé

- RMP-PROTO-012 affiche le nombre de GPO lues comme objets examinés (au lieu du nombre de
  mots de passe trouvés).
- `rempart inspect` nomme LOCAL SERVICE, NETWORK SERVICE et SERVICE au lieu de leurs SID.

## [1.2.0] - 2026-12-15

54 règles (51 en 1.1.0). Aucune nouvelle collecte n'est requise. Le rapport JSON reste en
`report_version` 1 : le bloc `tiering` est un ajout facultatif.

### Ajouté

- **Export CSV des défauts** : `rempart analyze --csv defauts.csv` (ou `--format csv`), une
  ligne par objet en défaut avec règle, sévérité, objet, DN, Tier 0, message, correction,
  références ANSSI et MITRE, et l'empreinte SARIF pour suivre un constat d'un audit à
  l'autre. Séparateur `;` et BOM UTF-8 par défaut (Excel en français) ; `--csv-delimiter`
  (`;`, `,`, `tab`) et `--csv-no-bom`. Les cellules commençant par `=`, `+`, `-` ou `@`
  sont neutralisées (injection de formules).
- **Tiering étendu au Tier 1**, déduit des UO : une UO nommée `T1`, `Tier 1`, `Tier1` ou
  `Tier-1` (`T0`… pour le Tier 0, `T2`… pour les postes de travail) délimite les objets du
  tier ; `--tier0-ou`, `--tier1-ou` et `--tier2-ou` imposent les UO. Les DC et les serveurs
  d'autorités de certification sont Tier 0. Le bloc « Tiering détecté » (texte, JSON `tiering`, HTML, `inspect`) montre les UO retenues et
  leur contenu. Nouvelles collections `tier1_paths` et `member_servers`, non évaluées
  sans UO Tier 1 :
  - RMP-ACL-009 principal hors tiering contrôlant directement un objet Tier 1 (UO, GPO
    liée, compte, groupe, serveur) ou membre direct d'un groupe Tier 1 ;
  - RMP-ACL-010 chemin de contrôle indirect vers le Tier 1 ;
  - RMP-ACL-011 serveur membre actif rangé hors des UO de tiering (T0, T1 ou T2 : un
    serveur rangé sous l'UO Tier 2 est un classement délibéré et n'est pas signalé).
  Les chemins qui atteignent déjà le Tier 0 restent signalés par RMP-ACL-003 à 006
  seulement. Aucune nouvelle collecte n'est requise (snapshots 1.0 et suivants).

## [1.1.0] - 2026-12-15

51 règles (38 en 1.0.0). Nouvelle collecte recommandée : les snapshots 1.0.0 n'ont ni les
approbations ni les PSO, et les règles correspondantes y sont « non évaluées ».

### Ajouté

- **Restrictions d'agents d'inscription (ESC3).** Décodage de `EnrollmentAgentRights` dans
  le registre des autorités (ACE de rappel) : RMP-PKI-003 ne signale plus un modèle d'agent
  d'inscription quand toutes les autorités qui le publient restreignent les agents.
- **Relations d'approbation** (source `ldap_trusts`, collection `trusts`) :
  - RMP-ACL-007 approbation externe sortante sans filtrage des SID ;
  - RMP-ACL-008 approbation de forêt sortante acceptant l'historique des SID ;
  - RMP-KRB-008 approbation de forêt entrante autorisant la délégation de TGT ;
  - RMP-KRB-009 mot de passe d'approbation non renouvelé depuis plus d'un an ;
  - RMP-KRB-010 approbation limitée à RC4.
- **Historique des SID** : RMP-PRIV-008 (SID dangereux dans sIDHistory) et RMP-PRIV-009
  (inventaire des comptes actifs avec un historique).
- **Stratégies de mot de passe affinées (PSO)** (source `ldap_pso`, collection
  `password_policies`) : calcul de la PSO résultante de chaque compte, comme
  msDS-ResultantPSO.
  - RMP-PROTO-007 PSO trop faible ;
  - RMP-PROTO-008 PSO avec chiffrement réversible ;
  - RMP-PROTO-009 PSO sans verrouillage ;
  - RMP-PRIV-010 compte privilégié soumis à une PSO plus faible que la politique du domaine.
- **LAPS** : RMP-PROTO-010 ordinateurs Windows actifs sans LAPS, RMP-PROTO-011 mot de passe
  LAPS non renouvelé. Aucun mot de passe LAPS n'est lu.
- Résumé de collecte : lignes « approbations » et « PSO ».

### Modifié

- RMP-PKI-003 révision 2 (restrictions d'agents), RMP-PROTO-002 révision 2 (description).

## [1.0.0] - 2026-12-15

Première version publique : collecte LDAP en lecture seule (LDAPS, StartTLS, SSPI,
Kerberos, NTLM), ACL SYSVOL et registre des autorités sous Windows, 38 règles, score de
maturité, rapports JSON, HTML et SARIF, comparaison de rapports, scripts de remédiation
PowerShell.

[1.8.0]: https://github.com/adham75/rempart/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/adham75/rempart/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/adham75/rempart/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/adham75/rempart/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/adham75/rempart/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/adham75/rempart/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/adham75/rempart/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/adham75/rempart/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/adham75/rempart/releases/tag/v1.0.0
