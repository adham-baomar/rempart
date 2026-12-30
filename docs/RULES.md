<!-- docs/RULES.md : généré par « rempart rules --format markdown », ne pas modifier à la main. -->

# Règles de Rempart

150 règles intégrées. Chaque règle est un fichier YAML de `rules/` ; une règle de même identifiant passée avec `--rules-dir` remplace la règle intégrée.

Une règle dont une source manque dans le snapshot est **non évaluée** et sort du score. Sources :

| Source | Contenu | Collecte |
|---|---|---|
| `ldap` | comptes, groupes, ordinateurs, domaine | toujours |
| `ldap_sd` | descripteurs de sécurité (ACL) | sauf `--no-acl` |
| `ldap_schema` | schéma et droits étendus | toujours |
| `ldap_adcs` | modèles, autorités, NTAuth | toujours |
| `ldap_containers` | UO, conteneurs, GPO, AdminSDHolder | toujours |
| `ldap_trusts` | relations d'approbation | toujours |
| `ldap_msa` | lecteurs des mots de passe de gMSA et dMSA (msDS-GroupMSAMembership) | toujours (v1.6 et suivantes) |
| `ldap_pso` | stratégies de mot de passe affinées (PSO) | toujours (lecture réservée par défaut aux Admins du domaine) |
| `ldap_sacl` | SACL (audit des accès) des objets sensibles | `--collect-sacl`, compte avec SeSecurityPrivilege (v2.0-beta.4) |
| `smb_sysvol` | ACL des dossiers de GPO dans SYSVOL | Windows, `--auth sspi` |
| `smb_gpo_content` | contenu des GPO dans SYSVOL (préférences…) | Windows, `--auth sspi`, sauf `--no-gpo-content` |
| `rpc_registry` | registre des autorités de certification | Windows, `--auth sspi`, sauf `--no-ca-registry` |
| `rpc_dc_registry` | registre des contrôleurs de domaine (durcissement, mappage des certificats, filtres RPC) | Windows, `--auth sspi`, sauf `--no-dc-registry` |
| `rpc_coercion` | liaison des interfaces RPC de coercition (MS-EFSR, MS-DFSNM) sur les DC | Windows, `--auth sspi`, avec `--probe rpc` |
| `ldap_forest` | domaines de la forêt et leurs DC (partition de configuration) | toujours (v1.7 et suivantes) |
| `ldap_authn` | silos et stratégies d'authentification | toujours (v1.8 et suivantes) |
| `ldap_sites` | sous-réseaux AD et adresses des DC (résolues par DNS) | toujours (v2.3 et suivantes) |
| `ldap_backup` | date de la dernière sauvegarde de la partition du domaine | toujours (v2.3 et suivantes) |
| `ldap_rodc` | réplication des mots de passe des RODC | toujours (v2.3 et suivantes) |
| `ldap_dns` | zones DNS intégrées à l'AD | toujours (v2.3 et suivantes) |
| `ldap_dmsa` | succession des dMSA (msDS-ManagedAccountPrecededByLink) | toujours (v2.4 et suivantes) |
| `ldap_pwdmeta` | dates de réplication du mot de passe des comptes privilégiés (jamais le mot de passe) | toujours (v2.4 et suivantes) |
| `ldap_cdp` | CRL publiées dans l'annuaire (CN=CDP) | toujours (v1.8 et suivantes) |
| `http_ca` | inscription web AD CS (/certsrv/, CES) | avec `--probe web` (v3.2) |
| `http_pki` | points HTTP de CDP, AIA et OCSP | avec `--probe pki` (v3.2) |

## Sommaire

| Règle | Sévérité | Titre |
|---|---|---|
| **Comptes privilégiés** | | |
| [RMP-PRIV-011](#rmp-priv-011) | critique | Principal d'une autre forêt membre d'un groupe Tier 0 |
| [RMP-PRIV-022](#rmp-priv-022) | critique | userPrincipalName égal au nom de connexion d'un autre compte |
| [RMP-PRIV-023](#rmp-priv-023) | critique | dNSHostName d'un contrôleur de domaine porté par un autre ordinateur |
| [RMP-HYB-001](#rmp-hyb-001) | élevée | Compte de synchronisation Entra Connect hors du Tier 0 |
| [RMP-HYB-003](#rmp-hyb-003) | élevée | Serveur Entra Connect hors du Tier 0 |
| [RMP-PRIV-001](#rmp-priv-001) | élevée | Comptes privilégiés dont le mot de passe n'expire jamais |
| [RMP-PRIV-002](#rmp-priv-002) | élevée | Comptes privilégiés dont le mot de passe a plus de trois ans |
| [RMP-PRIV-003](#rmp-priv-003) | élevée | Mot de passe du compte krbtgt non renouvelé depuis plus d'un an |
| [RMP-PRIV-005](#rmp-priv-005) | élevée | Utilisateurs dont le groupe principal n'est pas celui par défaut |
| [RMP-PRIV-006](#rmp-priv-006) | élevée | Le groupe DnsAdmins contient des membres |
| [RMP-PRIV-008](#rmp-priv-008) | élevée | Historique de SID dangereux sur un compte |
| [RMP-PRIV-010](#rmp-priv-010) | élevée | Comptes privilégiés soumis à une politique de mot de passe plus faible que celle du domaine |
| [RMP-PRIV-012](#rmp-priv-012) | élevée | Compte d'un autre domaine de la forêt membre d'un groupe Tier 0 |
| [RMP-PRIV-017](#rmp-priv-017) | élevée | Compte Invité du domaine activé |
| [RMP-PRIV-020](#rmp-priv-020) | élevée | Mot de passe apparent dans la description d'un compte |
| [RMP-PRIV-021](#rmp-priv-021) | élevée | Contrôleur en lecture seule autorisé à stocker des secrets sensibles |
| [RMP-PRIV-024](#rmp-priv-024) | élevée | Date du mot de passe d'un compte privilégié réécrite sans changement de mot de passe |
| [RMP-PRIV-004](#rmp-priv-004) | moyenne | Comptes privilégiés actifs mais inutilisés depuis plus de 90 jours |
| [RMP-PRIV-013](#rmp-priv-013) | moyenne | Membres permanents dans Enterprise Admins ou Schema Admins |
| [RMP-PRIV-015](#rmp-priv-015) | moyenne | Compte de secours Tier 0 sans protections compensatoires |
| [RMP-PRIV-016](#rmp-priv-016) | moyenne | Comptes utilisateur actifs autorisés à avoir un mot de passe vide |
| [RMP-TIER-001](#rmp-tier-001) | moyenne | Compte d'administration Tier 0 absent du groupe Protected Users |
| [RMP-TIER-002](#rmp-tier-002) | moyenne | Compte d'administration Tier 0 sans silo d'authentification appliqué ou avec un TGT de plus de 4 heures |
| [RMP-PRIV-007](#rmp-priv-007) | faible | Comptes marqués adminCount sans appartenance privilégiée |
| [RMP-PRIV-009](#rmp-priv-009) | faible | Comptes actifs avec un historique de SID |
| [RMP-PRIV-018](#rmp-priv-018) | faible | Comptes utilisateur actifs inutilisés depuis plus de 180 jours |
| [RMP-PRIV-019](#rmp-priv-019) | faible | Comptes d'ordinateur actifs inutilisés depuis plus de 180 jours |
| **Kerberos** | | |
| [RMP-KRB-001](#rmp-krb-001) | critique | Comptes privilégiés exposés au Kerberoasting (SPN) |
| [RMP-KRB-002](#rmp-krb-002) | critique | Comptes privilégiés sans pré-authentification Kerberos (AS-REP roasting) |
| [RMP-KRB-004](#rmp-krb-004) | critique | Délégation Kerberos non contrainte hors contrôleurs de domaine |
| [RMP-KRB-006](#rmp-krb-006) | critique | Délégation contrainte vers un service d'un contrôleur de domaine |
| [RMP-KRB-015](#rmp-krb-015) | critique | Délégation contrainte vers le service krbtgt |
| [RMP-HYB-002](#rmp-hyb-002) | élevée | Clé du compte de connexion unique fluide (AZUREADSSOACC$) non renouvelée |
| [RMP-HYB-004](#rmp-hyb-004) | élevée | Compte de service AD FS qui n'est pas un compte de service géré |
| [RMP-KRB-003](#rmp-krb-003) | élevée | Comptes sans pré-authentification Kerberos (AS-REP roasting) |
| [RMP-KRB-005](#rmp-krb-005) | élevée | Comptes autorisant le chiffrement DES pour Kerberos |
| [RMP-KRB-009](#rmp-krb-009) | élevée | Approbation dont le mot de passe n'est plus renouvelé depuis plus d'un an |
| [RMP-KRB-014](#rmp-krb-014) | élevée | SPN contenant des caractères invisibles |
| [RMP-KRB-007](#rmp-krb-007) | moyenne | Comptes de service (SPN) acceptant RC4 |
| [RMP-KRB-008](#rmp-krb-008) | moyenne | Approbation de forêt entrante autorisant la délégation de TGT |
| [RMP-KRB-010](#rmp-krb-010) | moyenne | Approbation limitée au chiffrement RC4 |
| [RMP-KRB-011](#rmp-krb-011) | moyenne | Blindage Kerberos (FAST) non pris en charge par un contrôleur de domaine |
| [RMP-KRB-013](#rmp-krb-013) | moyenne | Compte krbtgt sans double rotation récente (plus de 180 jours ou moins de deux changements) |
| [RMP-KRB-012](#rmp-krb-012) | faible | Stratégie Kerberos du domaine plus permissive que les valeurs par défaut |
| **PKI / AD CS** | | |
| [RMP-PKI-001](#rmp-pki-001) | critique | ESC1 : modèle de certificat permettant l'usurpation d'identité par sujet fourni |
| [RMP-PKI-002](#rmp-pki-002) | critique | ESC2 : modèle de certificat « tout usage » ouvert à l'inscription |
| [RMP-PKI-003](#rmp-pki-003) | critique | ESC3 : modèle d'agent d'inscription ouvert à tous |
| [RMP-PKI-004](#rmp-pki-004) | critique | ESC4 : modèle de certificat modifiable par des utilisateurs non privilégiés |
| [RMP-PKI-007](#rmp-pki-007) | critique | Objet d'autorité de certification modifiable par des utilisateurs non privilégiés |
| [RMP-PKI-010](#rmp-pki-010) | critique | ESC7 : gestion de l'autorité de certification déléguée hors Tier 0 |
| [RMP-PKI-013](#rmp-pki-013) | critique | ESC8 : inscription web AD CS en HTTP avec authentification NTLM |
| [RMP-PKI-005](#rmp-pki-005) | élevée | ESC9 : modèle d'authentification sans extension de sécurité |
| [RMP-PKI-006](#rmp-pki-006) | élevée | ESC13 : modèle lié à un groupe par stratégie d'émission |
| [RMP-PKI-008](#rmp-pki-008) | élevée | Certificat d'autorité faible, expiré ou signé en SHA-1/MD5 |
| [RMP-PKI-009](#rmp-pki-009) | élevée | ESC6 : l'autorité accepte un nom alternatif (SAN) fourni dans la requête |
| [RMP-PKI-012](#rmp-pki-012) | élevée | ESC16 : extension de sécurité désactivée sur l'autorité |
| [RMP-PKI-014](#rmp-pki-014) | élevée | ESC8 : inscription web AD CS en HTTPS sans protection étendue (EPA) |
| [RMP-PKI-015](#rmp-pki-015) | élevée | Liste de révocation de base expirée, non republiée à temps ou expirant dans moins de 48 heures |
| [RMP-PKI-023](#rmp-pki-023) | élevée | Mappage fort des certificats (KB5014754) non appliqué par un contrôleur de domaine |
| [RMP-PKI-024](#rmp-pki-024) | élevée | ESC10 : mappage des certificats par UPN accepté par Schannel sur un contrôleur de domaine |
| [RMP-PKI-026](#rmp-pki-026) | élevée | ESC15 : modèle de schéma v1 à sujet fourni, ouvert à l'inscription |
| [RMP-PKI-027](#rmp-pki-027) | élevée | Mappage de certificat faible dans altSecurityIdentities (ESC14) |
| [RMP-PKI-011](#rmp-pki-011) | moyenne | ESC11 : chiffrement des requêtes RPC non exigé par l'autorité |
| [RMP-PKI-016](#rmp-pki-016) | moyenne | Point de distribution HTTP des CRL injoignable, invalide ou en retard sur l'annuaire |
| [RMP-PKI-018](#rmp-pki-018) | moyenne | Certificat expiré ou d'une autorité hors service d'inscription dans NTAuthCertificates |
| [RMP-PKI-020](#rmp-pki-020) | moyenne | Audit de l'autorité de certification incomplet (AuditFilter différent de 127) |
| [RMP-PKI-022](#rmp-pki-022) | moyenne | Répondeur OCSP injoignable, en erreur ou dont le certificat de signature expire sous 14 jours |
| [RMP-PKI-025](#rmp-pki-025) | moyenne | Audit avancé insuffisant sur un serveur d'autorité de certification |
| [RMP-PKI-017](#rmp-pki-017) | faible | Point AIA HTTP injoignable ou qui ne sert pas le certificat de l'autorité |
| [RMP-PKI-019](#rmp-pki-019) | faible | Séparation des rôles non imposée sur l'autorité de certification |
| **ACL et délégations** | | |
| [RMP-ACL-001](#rmp-acl-001) | critique | Délégation basée sur les ressources (RBCD) configurée sur un compte Tier 0 |
| [RMP-ACL-003](#rmp-acl-003) | critique | Principaux non privilégiés contrôlant directement un objet Tier 0 |
| [RMP-ACL-004](#rmp-acl-004) | critique | Droits de réplication (DCSync) accordés à un principal non privilégié |
| [RMP-ACL-006](#rmp-acl-006) | critique | Chemin vers le Tier 0 ouvert à tous les utilisateurs |
| [RMP-ACL-007](#rmp-acl-007) | critique | Approbation externe sortante sans filtrage des SID |
| [RMP-ACL-008](#rmp-acl-008) | critique | Approbation de forêt sortante acceptant l'historique des SID |
| [RMP-ACL-015](#rmp-acl-015) | critique | Mot de passe LAPS d'un serveur Tier 0 lisible hors du Tier 0 |
| [RMP-ACL-025](#rmp-acl-025) | critique | Clé racine KDS accessible hors administrateurs de la forêt (Golden gMSA) |
| [RMP-ACL-027](#rmp-acl-027) | critique | dMSA déclaré successeur d'un compte privilégié |
| [RMP-ACL-005](#rmp-acl-005) | élevée | Chemins de contrôle indirects vers le Tier 0 |
| [RMP-ACL-009](#rmp-acl-009) | élevée | Principaux hors tiering contrôlant directement un objet Tier 1 |
| [RMP-ACL-012](#rmp-acl-012) | élevée | Mot de passe d'un compte de service géré lisible par tous |
| [RMP-ACL-013](#rmp-acl-013) | élevée | Compte de service géré du Tier 0 lisible hors du Tier 0 |
| [RMP-ACL-016](#rmp-acl-016) | élevée | Mot de passe LAPS lisible par tous |
| [RMP-ACL-019](#rmp-acl-019) | élevée | Réinitialisation des mots de passe déléguée sur tout le domaine |
| [RMP-ACL-021](#rmp-acl-021) | élevée | Administrateurs d'un autre domaine de la forêt contrôlant un objet Tier 0 |
| [RMP-ACL-022](#rmp-acl-022) | élevée | Chemin vers le Tier 0 passant par une délégation Kerberos |
| [RMP-ACL-023](#rmp-acl-023) | élevée | Chemin vers le Tier 0 passant par AD CS |
| [RMP-ACL-024](#rmp-acl-024) | élevée | Chemin vers le Tier 0 passant par un administrateur local imposé par GPO |
| [RMP-ACL-026](#rmp-acl-026) | élevée | Compte hors Tier 0 pouvant créer un dMSA dans une UO ou un conteneur |
| [RMP-ACL-002](#rmp-acl-002) | moyenne | Identifiants de clé (msDS-KeyCredentialLink) sur des comptes privilégiés |
| [RMP-ACL-010](#rmp-acl-010) | moyenne | Chemins de contrôle indirects vers le Tier 1 |
| [RMP-ACL-017](#rmp-acl-017) | moyenne | Mot de passe LAPS d'un poste du Tier 2 lisible hors tiering |
| [RMP-ACL-018](#rmp-acl-018) | moyenne | Principaux hors tiering contrôlant des objets du Tier 2 |
| [RMP-ACL-011](#rmp-acl-011) | faible | Serveurs membres rangés hors des UO de tiering |
| [RMP-ACL-014](#rmp-acl-014) | faible | Compte utilisateur autorisé à récupérer le mot de passe d'un compte de service géré |
| [RMP-ACL-020](#rmp-acl-020) | faible | Délégation accordée directement à un compte utilisateur |
| **Protocoles et GPO** | | |
| [RMP-PROTO-012](#rmp-proto-012) | critique | Mots de passe dans les préférences de GPO (cpassword) |
| [RMP-PROTO-014](#rmp-proto-014) | critique | Privilège sensible accordé hors Tier 0 sur des contrôleurs de domaine ou des serveurs Tier 0 |
| [RMP-PROTO-017](#rmp-proto-017) | critique | Groupe d'administration de contrôleurs de domaine ou de serveurs Tier 0 rempli hors Tier 0 par GPO |
| [RMP-PROTO-041](#rmp-proto-041) | critique | Contrôleur de domaine sous un système hors support |
| [RMP-PROTO-046](#rmp-proto-046) | critique | Contrôleur de domaine sans les correctifs de sécurité critiques pour l'annuaire |
| [RMP-AUDIT-005](#rmp-audit-005) | élevée | SACL de la racine du domaine sans audit des accès critiques |
| [RMP-AUDIT-006](#rmp-audit-006) | élevée | SACL d'AdminSDHolder, des groupes privilégiés ou de krbtgt sans audit des modifications |
| [RMP-PROTO-003](#rmp-proto-003) | élevée | Stockage des mots de passe avec chiffrement réversible |
| [RMP-PROTO-006](#rmp-proto-006) | élevée | Accès anonyme via le groupe « Accès compatible pré-Windows 2000 » |
| [RMP-PROTO-008](#rmp-proto-008) | élevée | Stratégie de mot de passe affinée (PSO) avec chiffrement réversible |
| [RMP-PROTO-013](#rmp-proto-013) | élevée | Identifiants en clair dans les scripts de GPO ou de NETLOGON |
| [RMP-PROTO-015](#rmp-proto-015) | élevée | Privilège sensible accordé par GPO à un groupe ouvert à tous |
| [RMP-PROTO-016](#rmp-proto-016) | élevée | Comptes Tier 0 autorisés à ouvrir une session sur des machines hors Tier 0 |
| [RMP-PROTO-018](#rmp-proto-018) | élevée | Groupe ouvert à tous ajouté par GPO aux administrateurs ou au Bureau à distance |
| [RMP-PROTO-020](#rmp-proto-020) | élevée | Principal hors Tier 0 et Tier 1 ajouté par GPO aux administrateurs de serveurs Tier 1 |
| [RMP-PROTO-021](#rmp-proto-021) | élevée | Signature LDAP non exigée par un contrôleur de domaine |
| [RMP-PROTO-023](#rmp-proto-023) | élevée | NTLMv1 ou LM accepté par un contrôleur de domaine |
| [RMP-PROTO-024](#rmp-proto-024) | élevée | Service Spouleur d'impression actif sur un contrôleur de domaine |
| [RMP-PROTO-025](#rmp-proto-025) | élevée | Signature SMB non exigée par un contrôleur de domaine |
| [RMP-PROTO-026](#rmp-proto-026) | élevée | Ordinateurs qui envoient des réponses NTLMv1 ou LM |
| [RMP-PROTO-027](#rmp-proto-027) | élevée | Hachage LM des mots de passe conservé |
| [RMP-PROTO-030](#rmp-proto-030) | élevée | Protection de LSA absente sur les contrôleurs de domaine et le Tier 0 |
| [RMP-PROTO-038](#rmp-proto-038) | élevée | Protections de l'annuaire affaiblies par dSHeuristics |
| [RMP-PROTO-039](#rmp-proto-039) | élevée | SMBv1 activé ou non désactivé sur un ordinateur Windows |
| [RMP-PROTO-040](#rmp-proto-040) | élevée | WDigest conserve les mots de passe en mémoire |
| [RMP-PROTO-042](#rmp-proto-042) | élevée | Ordinateurs actifs sous un système hors support |
| [RMP-PROTO-045](#rmp-proto-045) | élevée | Zone DNS acceptant les mises à jour non sécurisées |
| [RMP-AUDIT-001](#rmp-audit-001) | moyenne | Journal Sécurité d'un contrôleur de domaine trop petit |
| [RMP-AUDIT-002](#rmp-audit-002) | moyenne | Ligne de commande des processus non journalisée sur un contrôleur de domaine |
| [RMP-AUDIT-003](#rmp-audit-003) | moyenne | Journalisation des blocs de script PowerShell absente sur un contrôleur de domaine |
| [RMP-AUDIT-007](#rmp-audit-007) | moyenne | SACL d'une autorité de certification sans audit des modifications |
| [RMP-PROTO-001](#rmp-proto-001) | moyenne | Tout utilisateur peut joindre des ordinateurs au domaine (MachineAccountQuota) |
| [RMP-PROTO-002](#rmp-proto-002) | moyenne | Politique de mots de passe du domaine trop faible |
| [RMP-PROTO-004](#rmp-proto-004) | moyenne | Aucun verrouillage de compte après échecs d'authentification |
| [RMP-PROTO-007](#rmp-proto-007) | moyenne | Stratégie de mot de passe affinée (PSO) trop faible |
| [RMP-PROTO-009](#rmp-proto-009) | moyenne | Stratégie de mot de passe affinée (PSO) sans verrouillage de compte |
| [RMP-PROTO-010](#rmp-proto-010) | moyenne | Ordinateurs Windows actifs sans LAPS |
| [RMP-PROTO-019](#rmp-proto-019) | moyenne | Comptes Tier 0 ajoutés par GPO aux administrateurs ou au Bureau à distance de machines hors Tier 0 |
| [RMP-PROTO-022](#rmp-proto-022) | moyenne | Liaison de canal LDAP (EPA) non exigée par un contrôleur de domaine |
| [RMP-PROTO-028](#rmp-proto-028) | moyenne | Sécurité de session NTLM minimale insuffisante |
| [RMP-PROTO-031](#rmp-proto-031) | moyenne | Protection de LSA absente sur les serveurs et postes |
| [RMP-PROTO-032](#rmp-proto-032) | moyenne | Credential Guard inactif sur les serveurs et postes |
| [RMP-PROTO-033](#rmp-proto-033) | moyenne | Interface RPC de coercition (EFSRPC, MS-DFSNM) joignable sur un contrôleur de domaine |
| [RMP-PROTO-034](#rmp-proto-034) | moyenne | Audit avancé insuffisant sur un contrôleur de domaine |
| [RMP-PROTO-044](#rmp-proto-044) | moyenne | Aucune sauvegarde récente de l'annuaire |
| [RMP-AUDIT-004](#rmp-audit-004) | faible | Aucun transfert d'événements natif configuré sur un contrôleur de domaine |
| [RMP-PROTO-005](#rmp-proto-005) | faible | Niveau fonctionnel du domaine inférieur à Windows Server 2016 |
| [RMP-PROTO-011](#rmp-proto-011) | faible | Mot de passe LAPS expiré depuis plus de 30 jours sur un ordinateur actif |
| [RMP-PROTO-029](#rmp-proto-029) | faible | Contrôleurs de domaine sans audit de NTLM |
| [RMP-PROTO-035](#rmp-proto-035) | faible | Corbeille Active Directory non activée |
| [RMP-PROTO-036](#rmp-proto-036) | faible | Chiffrement SMB non exigé par un contrôleur de domaine |
| [RMP-PROTO-037](#rmp-proto-037) | faible | Client SMB d'un contrôleur de domaine sans chiffrement exigé |
| [RMP-PROTO-043](#rmp-proto-043) | faible | Contrôleur de domaine hors des sous-réseaux déclarés |

## Comptes privilégiés

### RMP-PRIV-011

**Principal d'une autre forêt membre d'un groupe Tier 0**

*Principal from another forest is a member of a Tier 0 group*

| | |
|---|---|
| Sévérité | critique |
| Niveau ANSSI | 1 |
| Poids | 9 |
| Statut | stable (révision 1) |
| Collection | `external_tier0_members` |
| Sources requises | `ldap` |
| Références | MITRE ATT&CK T1199, T1078.002 |

Un principal de sécurité étranger (objet de CN=ForeignSecurityPrincipals, venu d'une forêt ou d'un domaine approuvé hors de la forêt) est membre direct d'un groupe Tier 0 du domaine (Admins du domaine, Administrateurs, Opérateurs de compte…). Quiconque compromet le domaine partenaire, ou ce seul compte, obtient le contrôle total du domaine audité : la frontière de sécurité de la forêt est contournée.

Condition :

```
obj.origin == "external"
```

**Correction** (effort 2) : Retirer le principal étranger du groupe Tier 0. Si un besoin d'administration croisée existe, créer dans le domaine audité un compte d'administration dédié, protégé comme un compte Tier 0, plutôt que d'accorder les droits à un compte d'une autre forêt. Activer le filtrage des SID sur l'approbation.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PRIV-011 - Liste et retire les principaux étrangers des groupes Tier 0.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. Les membres de chaque groupe
    traité sont sauvegardés (Export-Clixml) avant toute modification. Sans
    -Sid, le script liste les principaux étrangers membres d'un groupe Tier 0.
.EXAMPLE
    .\RMP-PRIV-011.ps1 -Sid S-1-5-21-1111-2222-3333-1105 -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string] $Sid,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$domainSid = (Get-ADDomain -Server $Server).DomainSID.Value
$tier0 = @("$domainSid-512", "$domainSid-518", "$domainSid-519", "$domainSid-520", "$domainSid-526", "$domainSid-527",
    'S-1-5-32-544', 'S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-550', 'S-1-5-32-551')
$found = foreach ($g in $tier0) {
    $group = Get-ADGroup -Filter "objectSid -eq '$g'" -Server $Server -Properties member
    if (-not $group) { continue }
    foreach ($dn in $group.member) {
        if ($dn -notmatch ',CN=ForeignSecurityPrincipals,') { continue }
        [pscustomobject]@{ Groupe = $group.Name; GroupeDN = $group.DistinguishedName; Membre = ($dn -split ',')[0] -replace '^CN=', ''; DN = $dn }
    }
}
@($found) | Format-Table Groupe, Membre -AutoSize
if (-not $Sid) { return }
foreach ($f in @($found | Where-Object { $_.Membre -eq $Sid })) {
    $backup = Join-Path $BackupDirectory "RMP-PRIV-011_$($f.Groupe)_$(Get-Date -Format 'yyyyMMdd-HHmmss').xml"
    Get-ADGroupMember -Identity $f.GroupeDN -Server $Server | Export-Clixml -Path $backup -WhatIf:$false
    if ($PSCmdlet.ShouldProcess($f.Groupe, "Retirer $Sid")) {
        Set-ADGroup -Identity $f.GroupeDN -Remove @{ member = $f.DN } -Server $Server
        Write-Host "$Sid retiré de $($f.Groupe) (sauvegarde : $backup)"
    }
}
```

</details>

### RMP-PRIV-022

**userPrincipalName égal au nom de connexion d'un autre compte**

*userPrincipalName matching another account's logon name*

| | |
|---|---|
| Sévérité | critique |
| Niveau ANSSI | 1 |
| Poids | 9 |
| Statut | stable (révision 1) |
| Collection | `users` |
| Sources requises | `ldap` |
| Références | MITRE ATT&CK T1098, T1078.002 ; <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-27912> |

Le userPrincipalName d'un utilisateur, sans suffixe « @domaine », est le sAMAccountName d'un autre compte. Cette collision permet de se faire passer pour ce compte lors d'un changement de mot de passe Kerberos (CVE-2026-27912, corrigée en avril 2026). L'administration normale ne produit pas cette situation. Seuls les comptes du même domaine sont comparés.

Condition :

```
obj.upnCollision != ""
```

**Correction** (effort 1) : Remettre un userPrincipalName de la forme nom@domaine, vérifier qui l'a écrit et installer les mises à jour des contrôleurs de domaine.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PRIV-022 - Remplace le userPrincipalName en collision.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. L'ancienne valeur est sauvegardée.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $SamAccountName,
    [Parameter(Mandatory = $true)] [string] $NewUserPrincipalName,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$o = Get-ADObject -Server $Server -LDAPFilter "(sAMAccountName=$SamAccountName)" -Properties servicePrincipalName, userPrincipalName, dNSHostName, 'msDS-AllowedToDelegateTo'
if (-not $o) { throw "$SamAccountName introuvable." }
$backup = Join-Path $BackupDirectory "RMP-PRIV-022_$($SamAccountName.TrimEnd('$')).txt"
if ($NewUserPrincipalName -notmatch '^[^@]+@[^@]+$') { throw 'Forme attendue : nom@domaine.' }
[string]$o.userPrincipalName | Set-Content -Path $backup -Encoding UTF8 -WhatIf:$false
if ($PSCmdlet.ShouldProcess($o.DistinguishedName, "userPrincipalName = $NewUserPrincipalName")) {
    Set-ADObject -Identity $o -Server $Server -Replace @{ userPrincipalName = $NewUserPrincipalName }
}
```

</details>

### RMP-PRIV-023

**dNSHostName d'un contrôleur de domaine porté par un autre ordinateur**

*Domain controller dNSHostName borrowed by another computer*

| | |
|---|---|
| Sévérité | critique |
| Niveau ANSSI | 1 |
| Poids | 9 |
| Statut | stable (révision 1) |
| Collection | `computers` |
| Sources requises | `ldap` |
| Références | MITRE ATT&CK T1649, T1036.005 ; <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-26923> |

Un ordinateur qui n'est pas un contrôleur de domaine porte le dNSHostName d'un DC. C'est la trace laissée par Certifried (CVE-2022-26923) : un certificat demandé sous ce nom permet de s'authentifier comme le DC. Ce peut aussi être un ancien objet ou un clone mal renommé.

Condition :

```
obj.borrowedDcName != ""
```

**Correction** (effort 2) : Identifier le propriétaire de l'objet. S'il n'est pas légitime, le désactiver, révoquer les certificats émis à son nom et enquêter ; sinon corriger son nom.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PRIV-023 - Désactive l'ordinateur qui porte le nom d'un DC.
.DESCRIPTION
    Simulation par défaut ; -Apply pour désactiver. Rien n'est supprimé. Les certificats
    déjà émis restent valides : les révoquer sur l'autorité.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $SamAccountName,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$o = Get-ADObject -Server $Server -LDAPFilter "(sAMAccountName=$SamAccountName)" -Properties servicePrincipalName, userPrincipalName, dNSHostName, 'msDS-AllowedToDelegateTo'
if (-not $o) { throw "$SamAccountName introuvable." }
$backup = Join-Path $BackupDirectory "RMP-PRIV-023_$($SamAccountName.TrimEnd('$')).txt"
if ((Get-ADObject -Identity $o -Server $Server -Properties userAccountControl).userAccountControl -band 0x2000) { throw "$SamAccountName est un contrôleur de domaine : rien n'est fait." }
[string]$o.dNSHostName | Set-Content -Path $backup -Encoding UTF8 -WhatIf:$false
if ($PSCmdlet.ShouldProcess($o.DistinguishedName, 'Désactiver le compte')) {
    Disable-ADAccount -Identity $o.DistinguishedName -Server $Server
}
```

</details>

### RMP-HYB-001

**Compte de synchronisation Entra Connect hors du Tier 0**

*Entra Connect synchronisation account outside Tier 0*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 1 |
| Poids | 8 |
| Statut | stable (révision 2) |
| Collection | `hybrid_assets` |
| Sources requises | `ldap` |
| Références | MITRE ATT&CK T1556.007 ; <https://learn.microsoft.com/entra/identity/hybrid/connect/plan-connect-design-concepts> |

Un compte de synchronisation d'Entra Connect ou d'Entra Cloud Sync (MSOL_, AAD_, Sync_) lit l'annuaire pour le locataire Entra ID et, avec la synchronisation des hachages de mot de passe, détient les droits de réplication (équivalents à DCSync). Qui compromet ce compte, ou le serveur qui le porte, obtient les secrets du domaine. Il est donc un actif Tier 0 ; ranger son compte hors d'une UO Tier 0 le soumet aux règles d'administration d'un niveau plus bas. Le constat n'existe que si une UO Tier 0 est détectée (sinon le tier d'un compte est inconnu).

Condition :

```
obj.role == "sync" && obj.enabled && obj.tierKnown && !obj.inTier0
```

**Correction** (effort 2) : Déplacer le compte de synchronisation dans une UO Tier 0 et appliquer les restrictions d'ouverture de session du Tier 0. Le serveur Entra Connect suit la même règle (RMP-HYB-003).

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-HYB-001 - Déplace un compte de synchronisation Entra vers une UO Tier 0.
.DESCRIPTION
    Simulation par défaut ; -Apply pour déplacer. Le déplacement n'efface aucun droit : à vérifier
    avec l'équipe qui administre Entra Connect (le compte peut être ciblé par une stratégie d'UO).
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $AccountDN,
    [Parameter(Mandatory = $true)] [string] $Tier0OU,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
if ($PSCmdlet.ShouldProcess($AccountDN, "Déplacer vers $Tier0OU")) {
    Move-ADObject -Identity $AccountDN -TargetPath $Tier0OU
}
```

</details>

### RMP-HYB-003

**Serveur Entra Connect hors du Tier 0**

*Entra Connect server outside Tier 0*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 1 |
| Poids | 7 |
| Statut | stable (révision 2) |
| Collection | `hybrid_assets` |
| Sources requises | `ldap` |
| Références | MITRE ATT&CK T1556.007 ; <https://learn.microsoft.com/entra/identity/hybrid/connect/plan-connect-design-concepts> |

La description du compte de synchronisation nomme le serveur qui l'héberge (« running on computer ... »). Ce serveur détient les secrets de synchronisation : le compromettre équivaut à compromettre le domaine. S'il n'est ni un contrôleur de domaine ni rangé dans une UO Tier 0, il suit des règles d'administration trop faibles. Le constat n'existe que si une UO Tier 0 est détectée et que le serveur nommé existe dans l'annuaire.

Condition :

```
obj.role == "sync" && obj.tierKnown && obj.host != "" && obj.hostFound && !obj.hostInTier0
```

**Correction** (effort 3) : Ranger le serveur Entra Connect dans une UO Tier 0 : mêmes administrateurs, mêmes restrictions d'ouverture de session, mêmes protections (Credential Guard, protection de LSA) que les contrôleurs de domaine.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-HYB-003 - Déplace un serveur Entra Connect vers une UO Tier 0.
.DESCRIPTION
    Simulation par défaut ; -Apply pour déplacer. Les stratégies de l'UO de destination s'appliquent
    au prochain cycle : vérifier d'abord qu'elles n'empêchent pas la synchronisation.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $Server,
    [Parameter(Mandatory = $true)] [string] $Tier0OU,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$c = Get-ADComputer -Identity $Server
if ($PSCmdlet.ShouldProcess($c.DistinguishedName, "Déplacer vers $Tier0OU")) {
    Move-ADObject -Identity $c.DistinguishedName -TargetPath $Tier0OU
}
```

</details>

### RMP-PRIV-001

**Comptes privilégiés dont le mot de passe n'expire jamais**

*Privileged accounts whose password never expires*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 1 |
| Poids | 7 |
| Statut | stable (révision 1) |
| Collection | `users` |
| Sources requises | `ldap` |
| Références | ANSSI `vuln1_dont_expire_priv` (exact) ; MITRE ATT&CK T1078.002 ; <https://cyber.gouv.fr/publications/points-de-controle-active-directory> |

Un compte utilisateur actif et privilégié porte le drapeau DONT_EXPIRE_PASSWORD. Son mot de passe n'est jamais renouvelé : une empreinte ou un mot de passe volés restent exploitables indéfiniment. Les comptes de secours (bris de glace) sont concernés aussi : leur mot de passe doit être changé après chaque usage et au moins une fois par an, ce qui doit être tracé hors de l'annuaire.

Condition :

```
obj.enabled
&& obj.privileged
&& obj.passwordNeverExpires
&& !obj.isManagedServiceAccount
&& obj.rid != 502
```

**Correction** (effort 1) : Retirer le drapeau « Le mot de passe n'expire jamais » des comptes privilégiés et changer leur mot de passe. Pour un compte de secours, conserver le drapeau seulement si une procédure documentée de rotation existe.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PRIV-001 - Retire DONT_EXPIRE_PASSWORD des comptes privilégiés.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier l'annuaire. Le mot de passe
    n'est pas changé par ce script : le faire ensuite, compte par compte.
.EXAMPLE
    .\RMP-PRIV-001.ps1 -SamAccountName adm-jdupont -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string[]] $SamAccountName,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
foreach ($sam in $SamAccountName) {
    $u = Get-ADUser -Identity $sam -Server $Server -Properties PasswordNeverExpires, PasswordLastSet
    if (-not $u.PasswordNeverExpires) { Write-Host "[$sam] déjà conforme."; continue }
    if ($PSCmdlet.ShouldProcess($u.DistinguishedName, 'Activer l''expiration du mot de passe')) {
        Set-ADUser -Identity $u -Server $Server -PasswordNeverExpires $false
        Write-Host "[$sam] expiration activée (dernier changement : $($u.PasswordLastSet)). Changez maintenant son mot de passe."
    }
}
```

</details>

### RMP-PRIV-002

**Comptes privilégiés dont le mot de passe a plus de trois ans**

*Privileged accounts with a password older than three years*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 1 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `users` |
| Sources requises | `ldap` |
| Références | ANSSI `vuln1_password_change_priv` (exact) ; MITRE ATT&CK T1078.002, T1110.002 ; <https://cyber.gouv.fr/publications/points-de-controle-active-directory> |

Le mot de passe d'un compte utilisateur actif et privilégié n'a pas été changé depuis plus de 1 095 jours. Plus un secret est ancien, plus il a de chances d'avoir été exposé (anciennes empreintes NTLM, sauvegardes, postes compromis), et plus il risque d'avoir été choisi selon des règles aujourd'hui insuffisantes.

Condition :

```
obj.enabled
&& obj.privileged
&& !obj.isManagedServiceAccount
&& obj.rid != 502
&& obj.passwordAgeDays > 1095
```

**Correction** (effort 1) : Changer le mot de passe des comptes concernés (secret long et aléatoire), puis imposer une rotation au moins annuelle des comptes d'administration, ou les passer sous LAPS / gestionnaire de comptes à privilèges.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PRIV-002 - Liste les comptes privilégiés dont le mot de passe a plus de N jours.
.DESCRIPTION
    Lecture seule : le changement de mot de passe d'un compte d'administration
    doit être fait par son titulaire (Set-ADAccountPassword ou Ctrl+Alt+Suppr).
    Avec -ForceChangeAtLogon et -Apply, impose le changement à la prochaine ouverture
    de session (inopérant pour une ouverture par carte à puce ou Kerberos seul).
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [int] $MaxAgeDays = 1095,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [switch] $ForceChangeAtLogon,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true }
$limit = (Get-Date).AddDays(-$MaxAgeDays)
$users = Get-ADUser -Server $Server -LDAPFilter '(&(adminCount=1)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))' -Properties PasswordLastSet |
    Where-Object { $_.PasswordLastSet -and $_.PasswordLastSet -lt $limit -and $_.SamAccountName -ne 'krbtgt' }
$users | Sort-Object PasswordLastSet | Format-Table SamAccountName, PasswordLastSet, DistinguishedName -AutoSize
if ($ForceChangeAtLogon) {
    foreach ($u in $users) {
        if ($PSCmdlet.ShouldProcess($u.DistinguishedName, 'Imposer le changement de mot de passe')) {
            Set-ADUser -Identity $u -Server $Server -ChangePasswordAtLogon $true
        }
    }
}
```

</details>

### RMP-PRIV-003

**Mot de passe du compte krbtgt non renouvelé depuis plus d'un an**

*krbtgt password not changed for more than a year*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `users` |
| Sources requises | `ldap` |
| Références | ANSSI `vuln2_krbtgt` (related) ; MITRE ATT&CK T1558.001 ; <https://learn.microsoft.com/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password> |

Le compte krbtgt chiffre et signe tous les tickets Kerberos du domaine. Quiconque a obtenu sa clé (DCSync, sauvegarde de DC, ancien administrateur) peut forger des « Golden Tickets » valides tant que le mot de passe n'a pas été changé deux fois. Un renouvellement régulier limite la durée de vie d'une telle compromission.

Condition :

```
obj.rid == 502 && obj.passwordAgeDays > 365
```

**Correction** (effort 2) : Renouveler le mot de passe de krbtgt deux fois, en laissant entre les deux au moins la durée de vie maximale d'un ticket (10 heures par défaut) et la fin de la réplication, avec le script officiel New-KrbtgtKeys.ps1. Planifier ensuite une rotation au moins annuelle (semestrielle recommandée).

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PRIV-003 - Diagnostic du compte krbtgt avant rotation.
.DESCRIPTION
    Lecture seule. Affiche la date du dernier changement et l'état de réplication
    de pwdLastSet sur chaque DC. La rotation elle-même doit se faire avec
    New-KrbtgtKeys.ps1 (mode simulation puis réel), deux fois, à au moins
    10 heures d'intervalle et après réplication complète.
#>
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$domain = Get-ADDomain
$sid = "$($domain.DomainSID)-502"
foreach ($dc in Get-ADDomainController -Filter *) {
    try {
        $k = Get-ADUser -Identity $sid -Server $dc.HostName -Properties PasswordLastSet
        [pscustomobject]@{ DC = $dc.HostName; PasswordLastSet = $k.PasswordLastSet; AgeDays = [int]((Get-Date) - $k.PasswordLastSet).TotalDays }
    } catch {
        [pscustomobject]@{ DC = $dc.HostName; PasswordLastSet = $null; AgeDays = "injoignable : $($_.Exception.Message)" }
    }
}
```

</details>

### RMP-PRIV-005

**Utilisateurs dont le groupe principal n'est pas celui par défaut**

*Users with a non-default primary group*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 1 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `users` |
| Sources requises | `ldap` |
| Références | ANSSI `vuln1_primary_group_id_1000` (related) ; MITRE ATT&CK T1098 |

L'attribut primaryGroupID d'un utilisateur désigne un autre groupe que Domain Users (513) ou Domain Guests (514). L'appartenance par groupe principal n'apparaît pas dans l'attribut member du groupe : elle échappe à la plupart des outils et revues d'administration, et sert de technique de dissimulation de privilèges (par exemple primaryGroupID = 512, Domain Admins).

Condition :

```
!(obj.primaryGroupId in [513, 514])
&& !(obj.isManagedServiceAccount && obj.primaryGroupId == 515)
```

**Correction** (effort 1) : Rétablir Domain Users comme groupe principal. Si l'appartenance au groupe actuel est légitime, l'exprimer par l'attribut member du groupe, visible de tous.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PRIV-005 - Rétablit Domain Users (513) comme groupe principal.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. Le compte est d'abord ajouté
    à Domain Users (condition requise par AD), puis primaryGroupID est remis à 513.
    L'ancien groupe principal n'est PAS ajouté en membre explicite : le faire
    à la main s'il est légitime.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string[]] $SamAccountName,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$du = Get-ADGroup -Identity "$((Get-ADDomain -Server $Server).DomainSID)-513" -Server $Server
foreach ($sam in $SamAccountName) {
    $u = Get-ADUser -Identity $sam -Server $Server -Properties primaryGroupID, MemberOf
    Write-Host "[$sam] primaryGroupID actuel : $($u.primaryGroupID)"
    if ($u.primaryGroupID -eq 513) { continue }
    if ($PSCmdlet.ShouldProcess($u.DistinguishedName, 'Rétablir primaryGroupID = 513')) {
        if ($u.MemberOf -notcontains $du.DistinguishedName) { Add-ADGroupMember -Identity $du -Members $u -Server $Server }
        Set-ADUser -Identity $u -Server $Server -Replace @{ primaryGroupID = 513 }
    }
}
```

</details>

### RMP-PRIV-006

**Le groupe DnsAdmins contient des membres**

*DnsAdmins group has members*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 1 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `groups` |
| Sources requises | `ldap` |
| Références | ANSSI `vuln1_dnsadmins` (exact) ; MITRE ATT&CK T1574.002 |

Les membres de DnsAdmins peuvent configurer le service DNS des contrôleurs de domaine, notamment lui faire charger une DLL arbitraire (ServerLevelPluginDll) exécutée en SYSTEM au redémarrage du service. L'appartenance à ce groupe équivaut donc à un accès Tier 0 bien qu'il ne soit pas protégé par AdminSDHolder.

Condition :

```
lower(obj.sAMAccountName) == "dnsadmins" && len(obj.members) > 0
```

**Correction** (effort 1) : Vider DnsAdmins et confier l'administration DNS à des comptes Tier 0, ou par délégation limitée sur les zones (sans droit sur le serveur DNS lui-même).

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PRIV-006 - Retire les membres de DnsAdmins (sauvegarde préalable).
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$members = @(Get-ADGroupMember -Identity DnsAdmins -Server $Server)
if ($members.Count -eq 0) { Write-Host 'DnsAdmins est vide.'; return }
$backup = Join-Path $BackupDirectory "RMP-PRIV-006_DnsAdmins_$(Get-Date -Format 'yyyyMMdd-HHmmss').txt"
$members.DistinguishedName | Set-Content -Path $backup -Encoding UTF8 -WhatIf:$false
Write-Host "$($members.Count) membre(s) sauvegardé(s) dans $backup"
if ($PSCmdlet.ShouldProcess('DnsAdmins', "Retirer $($members.Count) membre(s)")) {
    Remove-ADGroupMember -Identity DnsAdmins -Members $members -Server $Server -Confirm:$false
}
```

</details>

### RMP-PRIV-008

**Historique de SID dangereux sur un compte**

*Dangerous SID history on an account*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 7 |
| Statut | stable (révision 1) |
| Collection | `accounts` |
| Sources requises | `ldap` |
| Références | ANSSI `vuln2_sidhistory_dangerous` (exact) ; MITRE ATT&CK T1134.005 |

Un compte porte dans son attribut sIDHistory un SID qui lui donne des droits inattendus : un SID du domaine audité lui-même (l'historique de SID ne sert qu'aux migrations entre domaines), un SID bien connu d'un domaine (RID inférieur à 1000 : Administrator, Admins du domaine, Admins de l'entreprise) ou un SID de groupe intégré (S-1-5-32-…). C'est une technique de persistance connue : le compte obtient les droits du SID injecté sans apparaître dans le groupe correspondant.

Condition :

```
len(obj.dangerousSidHistory) > 0
```

**Correction** (effort 2) : Vérifier l'origine de l'historique (migration documentée ou compromission) puis retirer les SID en cause de l'attribut sIDHistory. Traiter le compte comme compromis tant que l'origine n'est pas établie.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PRIV-008 - Diagnostic en lecture seule de l'historique de SID d'un compte.
.DESCRIPTION
    Un SID retiré de sIDHistory ne peut pas y être remis sans nouvelle
    migration : le script n'enlève rien. Il sauvegarde l'historique et
    affiche la commande de retrait, à lancer après validation.
.EXAMPLE
    .\RMP-PRIV-008.ps1 -Identity jdupont
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $Identity,
    [string] $BackupDirectory = $env:TEMP
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$obj = Get-ADObject -Filter "sAMAccountName -eq '$Identity'" -Properties sIDHistory
if (-not $obj) { throw "Compte $Identity introuvable" }
$backup = Join-Path $BackupDirectory "RMP-PRIV-008_$($Identity)_$(Get-Date -Format 'yyyyMMdd-HHmmss').txt"
$obj.sIDHistory | ForEach-Object { $_.Value } | Set-Content -Path $backup -Encoding UTF8
Write-Host "Historique de SID sauvegardé dans $backup :"
foreach ($sid in $obj.sIDHistory) {
    $name = try { $sid.Translate([System.Security.Principal.NTAccount]).Value } catch { '(inconnu)' }
    Write-Host "  $($sid.Value) $name"
    Write-Host "    Retrait : Set-ADObject -Identity '$($obj.DistinguishedName)' -Remove @{ sIDHistory = '$($sid.Value)' }"
}
```

</details>

### RMP-PRIV-010

**Comptes privilégiés soumis à une politique de mot de passe plus faible que celle du domaine**

*Privileged accounts with a weaker password policy than the domain's*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `accounts` |
| Sources requises | `ldap`, `ldap_pso` |
| Références | ANSSI `vuln2_privileged_members_password` (related) ; MITRE ATT&CK T1110 |

Un compte privilégié (Tier 0) actif a pour stratégie résultante une PSO moins exigeante que la politique du domaine : longueur minimale plus courte, complexité non exigée ou chiffrement réversible. Les comptes à privilèges devraient au contraire recevoir la politique la plus stricte du domaine. Le calcul suit celui de Windows (msDS-ResultantPSO) : PSO liée directement au compte, sinon la PSO de plus petite priorité parmi ses groupes globaux.

Condition :

```
obj.enabled && obj.privileged && obj.weakerPasswordPolicy
```

**Correction** (effort 2) : Appliquer aux comptes privilégiés une PSO plus stricte que la politique du domaine (14 caractères au moins, complexité, pas de chiffrement réversible), liée au groupe d'administration et de priorité plus forte (valeur plus petite) que la PSO actuelle. Retirer le compte de la portée de la PSO faible s'il n'a rien à y faire.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PRIV-010 - Diagnostic en lecture seule de la politique effective d'un compte privilégié.
.DESCRIPTION
    Le choix de la PSO à appliquer dépend de l'organisation des comptes :
    le script ne modifie rien. Il affiche la PSO résultante calculée par
    Windows, la PSO qui l'a emporté et les PSO candidates.
.EXAMPLE
    .\RMP-PRIV-010.ps1 -Identity adm-alice
#>
[CmdletBinding()]
param([Parameter(Mandatory = $true)] [string] $Identity)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$domain = Get-ADDefaultDomainPasswordPolicy
$resultant = Get-ADUserResultantPasswordPolicy -Identity $Identity
Write-Host 'Politique du domaine :'
$domain | Format-List MinPasswordLength, ComplexityEnabled, ReversibleEncryptionEnabled, LockoutThreshold
if ($null -eq $resultant) { Write-Host "Aucune PSO ne s'applique à $Identity."; return }
Write-Host "PSO résultante de $Identity :"
$resultant | Format-List Name, Precedence, MinPasswordLength, ComplexityEnabled, ReversibleEncryptionEnabled, LockoutThreshold, AppliesTo
Write-Host 'Toutes les PSO, par priorité :'
Get-ADFineGrainedPasswordPolicy -Filter * | Sort-Object Precedence |
    Format-Table Name, Precedence, MinPasswordLength, ComplexityEnabled, ReversibleEncryptionEnabled -AutoSize
```

</details>

### RMP-PRIV-012

**Compte d'un autre domaine de la forêt membre d'un groupe Tier 0**

*Account from another domain of the forest is a member of a Tier 0 group*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `forest_tier0_members` |
| Sources requises | `ldap`, `ldap_forest` |
| Références | MITRE ATT&CK T1078.002, T1484 |

Un compte ou un groupe d'un autre domaine de la même forêt est membre direct d'un groupe Tier 0 du domaine audité, en dehors des appartenances par défaut (Enterprise Admins et Schema Admins du domaine racine dans les groupes Administrateurs). Un administrateur, ou un attaquant, qui contrôle l'autre domaine contrôle aussi celui-ci : le cloisonnement entre domaines n'est plus qu'apparent. La règle n'est évaluée que sur une collecte de forêt complète (collect --forest).

Condition :

```
!obj.forestAdmin
```

**Correction** (effort 2) : Retirer le compte ou le groupe de l'autre domaine du groupe Tier 0. Chaque domaine doit avoir ses propres administrateurs Tier 0 ; l'administration de toute la forêt relève d'Enterprise Admins, dont l'appartenance doit rester vide hors des opérations ponctuelles.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PRIV-012 - Liste et retire les membres venus d'autres domaines de la forêt des groupes Tier 0.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. Les membres de chaque groupe
    traité sont sauvegardés (Export-Clixml) avant toute modification. Sans
    -MemberDN, le script liste les membres d'autres domaines.
.EXAMPLE
    .\RMP-PRIV-012.ps1 -MemberDN 'CN=adm-x,OU=Admins,DC=emea,DC=corp,DC=local' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string] $MemberDN,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$domain = Get-ADDomain -Server $Server
$sid = $domain.DomainSID.Value
$suffix = ',' + $domain.DistinguishedName
$rootSid = (Get-ADDomain -Identity (Get-ADForest -Server $Server).RootDomain).DomainSID.Value
$expected = @("$rootSid-518", "$rootSid-519", "$rootSid-527")
$tier0 = @("$sid-512", "$sid-518", "$sid-519", "$sid-520", "$sid-526", "$sid-527",
    'S-1-5-32-544', 'S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-550', 'S-1-5-32-551')
$found = foreach ($g in $tier0) {
    $group = Get-ADGroup -Filter "objectSid -eq '$g'" -Server $Server -Properties member
    if (-not $group) { continue }
    foreach ($dn in $group.member) {
        if ($dn.EndsWith($suffix, [StringComparison]::OrdinalIgnoreCase) -or $dn -match ',CN=ForeignSecurityPrincipals,') { continue }
        $obj = Get-ADObject -Identity $dn -Server ((($dn -split ',') | Where-Object { $_ -like 'DC=*' }) -replace '^DC=', '' -join '.') -Properties objectSid
        if ($expected -contains $obj.objectSid.Value) { continue }
        [pscustomobject]@{ Groupe = $group.Name; GroupeDN = $group.DistinguishedName; Membre = $dn }
    }
}
@($found) | Format-Table Groupe, Membre -AutoSize
if (-not $MemberDN) { return }
foreach ($f in @($found | Where-Object { $_.Membre -eq $MemberDN })) {
    $backup = Join-Path $BackupDirectory "RMP-PRIV-012_$($f.Groupe)_$(Get-Date -Format 'yyyyMMdd-HHmmss').xml"
    Get-ADGroup -Identity $f.GroupeDN -Server $Server -Properties member | Select-Object -ExpandProperty member | Export-Clixml -Path $backup -WhatIf:$false
    if ($PSCmdlet.ShouldProcess($f.Groupe, "Retirer $MemberDN")) {
        Set-ADGroup -Identity $f.GroupeDN -Remove @{ member = $MemberDN } -Server $Server
        Write-Host "$MemberDN retiré de $($f.Groupe) (sauvegarde : $backup)"
    }
}
```

</details>

### RMP-PRIV-017

**Compte Invité du domaine activé**

*Domain Guest account is enabled*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 1 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `users` |
| Sources requises | `ldap` |
| Références | MITRE ATT&CK T1078.001 |

Le compte Invité du domaine (RID 501) est activé. Il permet un accès sans identité propre, souvent sans mot de passe, à tout ce qui est ouvert à « Tout le monde » ou aux utilisateurs du domaine.

Condition :

```
obj.rid == 501 && obj.enabled
```

**Correction** (effort 1) : Désactiver le compte Invité.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PRIV-017 - Désactive le compte Invité du domaine.
.DESCRIPTION
    Simulation par défaut ; retour arrière : Enable-ADAccount.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$guest = Get-ADUser -Identity "$((Get-ADDomain -Server $Server).DomainSID.Value)-501" -Server $Server
if ($PSCmdlet.ShouldProcess($guest.DistinguishedName, 'Désactiver le compte Invité')) {
    Disable-ADAccount -Identity $guest -Server $Server
}
```

</details>

### RMP-PRIV-020

**Mot de passe apparent dans la description d'un compte**

*Apparent password in an account description*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 1 |
| Poids | 7 |
| Statut | stable (révision 1) |
| Collection | `accounts` |
| Sources requises | `ldap` |
| Références | MITRE ATT&CK T1552, T1087.002 |

La description d'un compte d'utilisateur ou d'ordinateur paraît contenir un mot de passe. Tout utilisateur authentifié peut la lire par LDAP. La détection repose sur les mots qui annoncent un mot de passe : la valeur n'est ni testée ni recopiée dans le rapport. Le fichier de collecte, lui, contient la description.

Condition :

```
obj.descriptionSecret
```

**Correction** (effort 1) : Changer le mot de passe du compte, puis effacer la description. L'effacer seule ne suffit pas : la valeur a pu être lue.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PRIV-020 - Efface la description des comptes indiqués.
.DESCRIPTION
    Simulation par défaut. Changer le mot de passe d'abord : ce script ne le fait pas.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string[]] $SamAccountName,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
foreach ($sam in $SamAccountName) {
    $o = Get-ADObject -LDAPFilter "(sAMAccountName=$sam)" -Server $Server
    if ($PSCmdlet.ShouldProcess($o.DistinguishedName, 'Effacer la description')) {
        Set-ADObject -Identity $o -Server $Server -Clear description
    }
}
```

</details>

### RMP-PRIV-021

**Contrôleur en lecture seule autorisé à stocker des secrets sensibles**

*Read-only domain controller allowed to cache sensitive secrets*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 3 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `rodc_policies` |
| Sources requises | `ldap`, `ldap_rodc` |
| Références | ANSSI `vuln3_rodc_never_reveal` (related) ; MITRE ATT&CK T1003.006 |

La politique de réplication des mots de passe d'un RODC permet de mettre en cache le secret d'un compte privilégié ou d'un groupe ouvert à tous, ou un des refus par défaut (Administrators, groupes d'opérateurs, « Denied RODC Password Replication Group ») a été retiré. Un RODC se trouve sur un site moins protégé : sa compromission livre les secrets qu'il conserve.

Condition :

```
len(obj.privilegedAllowed) > 0 || len(obj.openAllowed) > 0 || len(obj.missingDenied) > 0
```

**Correction** (effort 2) : Rétablir les refus par défaut, retirer les groupes ouverts et les comptes privilégiés de la liste autorisée, puis changer le mot de passe des comptes déjà mis en cache.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PRIV-021 - Affiche la politique de réplication des RODC.
.DESCRIPTION
    Lecture seule : aucun changement.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
Get-ADDomainController -Filter 'IsReadOnly -eq $true' -Server $Server | ForEach-Object {
    $_.Name
    Get-ADDomainControllerPasswordReplicationPolicy -Identity $_ -Allowed -Server $Server | Select-Object Name
    Get-ADDomainControllerPasswordReplicationPolicy -Identity $_ -Denied -Server $Server | Select-Object Name
}
```

</details>

### RMP-PRIV-024

**Date du mot de passe d'un compte privilégié réécrite sans changement de mot de passe**

*Privileged account password date reset without a password change*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `users` |
| Sources requises | `ldap`, `ldap_pwdmeta` |
| Références | MITRE ATT&CK T1098, T1078.002 |

Cocher puis décocher « L'utilisateur doit changer le mot de passe à la prochaine ouverture de session » (pwdLastSet = 0 puis -1) rajeunit la date du mot de passe sans le changer : l'ancien mot de passe reste valable et échappe aux contrôles d'ancienneté. Les métadonnées de réplication gardent la date du dernier changement réel. Seuls les comptes privilégiés sont lus.

Condition :

```
obj.privileged && obj.pwdDateForged
```

**Correction** (effort 1) : Vérifier qui a réécrit la date et pourquoi, puis changer réellement le mot de passe du compte.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PRIV-024 - Impose un vrai changement de mot de passe au compte.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. Le nouveau mot de passe est
    saisi au clavier et jamais enregistré. Pour krbtgt, utiliser le script
    officiel de rotation, pas celui-ci.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $SamAccountName,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
if ($SamAccountName -eq 'krbtgt') { throw 'krbtgt : utiliser New-KrbtgtKeys.ps1.' }
$u = Get-ADUser -Identity $SamAccountName -Server $Server
Get-ADReplicationAttributeMetadata -Object $u.DistinguishedName -Server $Server -Properties pwdLastSet, unicodePwd |
    Format-Table AttributeName, LastOriginatingChangeTime, LastOriginatingChangeDirectoryServerIdentity -AutoSize
if ($PSCmdlet.ShouldProcess($u.DistinguishedName, 'Définir un nouveau mot de passe')) {
    $pwd = Read-Host -AsSecureString "Nouveau mot de passe de $SamAccountName"
    Set-ADAccountPassword -Identity $u -Server $Server -Reset -NewPassword $pwd
}
```

</details>

### RMP-PRIV-004

**Comptes privilégiés actifs mais inutilisés depuis plus de 90 jours**

*Enabled privileged accounts unused for more than 90 days*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 2 |
| Poids | 4 |
| Statut | stable (révision 1) |
| Collection | `users` |
| Sources requises | `ldap` |
| Références | ANSSI `vuln1_user_accounts_dormant` (related) ; MITRE ATT&CK T1078.002 |

Un compte utilisateur privilégié est activé alors qu'il ne s'est pas connecté depuis plus de 90 jours (ou jamais, s'il a été créé il y a plus de 90 jours). Un compte d'administration dormant n'est surveillé par personne : son utilisation par un attaquant passe inaperçue. lastLogonTimestamp n'est répliqué qu'avec une précision d'environ 14 jours, d'où le seuil large.

Condition :

```
obj.enabled
&& obj.privileged
&& !obj.isManagedServiceAccount
&& obj.rid != 502
&& (obj.lastLogonDays > 90 || (obj.lastLogonDays < 0 && obj.createdDays > 90))
```

**Correction** (effort 1) : Désactiver les comptes privilégiés inutilisés, ou les retirer des groupes privilégiés. Les comptes de secours doivent être exclus par une procédure documentée et surveillés (alerte sur chaque ouverture de session).

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PRIV-004 - Désactive les comptes privilégiés dormants indiqués.
.DESCRIPTION
    Simulation par défaut ; -Apply pour désactiver. La description du compte
    est complétée avec la date et la raison, pour faciliter la réactivation.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string[]] $SamAccountName,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
foreach ($sam in $SamAccountName) {
    $u = Get-ADUser -Identity $sam -Server $Server -Properties LastLogonDate, Description
    Write-Host "[$sam] dernière connexion : $($u.LastLogonDate)"
    if ($PSCmdlet.ShouldProcess($u.DistinguishedName, 'Désactiver le compte')) {
        $note = "Désactivé le $(Get-Date -Format 'yyyy-MM-dd') (RMP-PRIV-004, compte dormant). $($u.Description)"
        Set-ADUser -Identity $u -Server $Server -Description $note.Trim()
        Disable-ADAccount -Identity $u -Server $Server
    }
}
```

</details>

### RMP-PRIV-013

**Membres permanents dans Enterprise Admins ou Schema Admins**

*Permanent members in Enterprise Admins or Schema Admins*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 3 |
| Poids | 4 |
| Statut | stable (révision 1) |
| Collection | `forest_admin_groups` |
| Sources requises | `ldap`, `ldap_forest` |
| Références | MITRE ATT&CK T1078.002 |

Enterprise Admins donne le contrôle de tous les domaines de la forêt, Schema Admins celui du schéma, qu'aucune opération ne permet de restaurer partiellement. Ces groupes du domaine racine doivent rester vides hors des opérations ponctuelles (ajout d'un domaine, extension de schéma) : tout compte qui y reste en permanence multiplie les occasions de vol de ses identifiants. L'Administrateur intégré du domaine racine, membre par défaut, n'est pas signalé.

Condition :

```
obj.count > 0
```

**Correction** (effort 1) : Vider Enterprise Admins et Schema Admins et n'y placer un compte Tier 0 que le temps d'une opération qui l'exige, puis le retirer (ou utiliser l'appartenance temporaire de la fonctionnalité Privileged Access Management, avec une durée de vie). Les administrateurs de chaque domaine restent membres des Admins de leur domaine.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PRIV-013 - Vide Enterprise Admins et Schema Admins (hors Administrateur intégré).
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. Les membres de chaque groupe
    sont sauvegardés (Export-Clixml) avant toute modification. À lancer dans
    le domaine racine de la forêt. -Keep conserve des membres nommés.
.EXAMPLE
    .\RMP-PRIV-013.ps1 -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string[]] $Keep = @(),
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$forest = Get-ADForest
$root = Get-ADDomain -Identity $forest.RootDomain
$server = (Get-ADDomainController -DomainName $root.DNSRoot -Discover).HostName[0]
$rid500 = "$($root.DomainSID.Value)-500"
foreach ($rid in 519, 518) {
    $group = Get-ADGroup -Identity "$($root.DomainSID.Value)-$rid" -Server $server -Properties member
    $backup = Join-Path $BackupDirectory "RMP-PRIV-013_$($group.Name)_$(Get-Date -Format 'yyyyMMdd-HHmmss').xml"
    @($group.member) | Export-Clixml -Path $backup -WhatIf:$false
    Write-Host "$($group.Name) : $(@($group.member).Count) membre(s), sauvegarde $backup"
    foreach ($dn in @($group.member)) {
        $dc = (($dn -split ',') | Where-Object { $_ -like 'DC=*' }) -replace '^DC=', '' -join '.'
        $m = Get-ADObject -Identity $dn -Server $dc -Properties objectSid, sAMAccountName
        if ($m.objectSid.Value -eq $rid500 -or $Keep -contains $m.sAMAccountName) { continue }
        if ($PSCmdlet.ShouldProcess($group.Name, "Retirer $($m.sAMAccountName)")) {
            Set-ADGroup -Identity $group -Remove @{ member = $dn } -Server $server
        }
    }
}
```

</details>

### RMP-PRIV-015

**Compte de secours Tier 0 sans protections compensatoires**

*Tier 0 emergency account without compensating controls*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 3 |
| Poids | 4 |
| Statut | stable (révision 1) |
| Collection | `users` |
| Sources requises | `ldap` |
| Références | MITRE ATT&CK T1078.002, T1558.003 |

Les comptes de secours (« bris de glace » : Administrateur intégré RID 500 et comptes déclarés par --emergency-account) restent volontairement hors de Protected Users et des silos d'authentification pour rester utilisables quand l'authentification du Tier 0 est en panne. Ils doivent alors être protégés autrement : secret sous scellé et jamais utilisé en exploitation courante, mot de passe changé après chaque usage et au moins une fois par an, aucun SPN, délégation interdite (« compte sensible »), AES seulement et pré-authentification Kerberos exigée. La règle signale chaque protection manquante ; un compte déclaré introuvable ou non privilégié est signalé dans les avertissements de l'analyse.

Condition :

```
obj.enabled && obj.emergency && len(obj.emergencyGaps) > 0
```

**Correction** (effort 2) : Changer le mot de passe du compte (longue phrase de passe générée, placée sous scellé en deux parties) après chaque usage et au moins une fois par an, retirer ses SPN, cocher « Le compte est sensible et ne peut pas être délégué », limiter msDS-SupportedEncryptionTypes à AES (0x18), exiger la pré-authentification, et surveiller toute ouverture de session de ce compte (événements 4624 et 4768 sur les DC). Le laisser hors de Protected Users et des silos.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PRIV-015 - Durcit les comptes de secours Tier 0.
.DESCRIPTION
    Lecture seule par défaut : affiche pour chaque compte (RID 500 du domaine
    et comptes de -Identity) la date du mot de passe, la dernière connexion,
    les SPN, l'indicateur « sensible », les types de chiffrement et la
    pré-authentification.
    -Apply : sauvegarde les attributs en CSV, puis coche « sensible », limite
    les types de chiffrement à AES et exige la pré-authentification. Les SPN
    ne sont retirés qu'avec -RemoveSpn. Le mot de passe n'est jamais changé
    par ce script (procédure de mise sous scellé à suivre).
    Simulation par défaut (équivalent de -WhatIf) ; -Apply pour modifier.
.EXAMPLE
    .\RMP-PRIV-015.ps1 -Identity brk-glass-t0
    .\RMP-PRIV-015.ps1 -Identity brk-glass-t0 -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string[]] $Identity,
    [switch] $RemoveSpn,
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true }

$domain = Get-ADDomain
$ids = @("$($domain.DomainSID.Value)-500") + @($Identity | Where-Object { $_ })
$props = 'pwdLastSet', 'lastLogonTimestamp', 'servicePrincipalName', 'userAccountControl',
    'msDS-SupportedEncryptionTypes', 'AccountNotDelegated', 'DoesNotRequirePreAuth', 'Enabled'
$accounts = foreach ($id in $ids) { Get-ADUser -Identity $id -Properties $props }
$rows = foreach ($u in $accounts) {
    $pwd = if ($u.pwdLastSet) { [datetime]::FromFileTimeUtc($u.pwdLastSet) } else { $null }
    $logon = if ($u.lastLogonTimestamp) { [datetime]::FromFileTimeUtc($u.lastLogonTimestamp) } else { $null }
    [pscustomobject]@{
        Account         = $u.SamAccountName
        Enabled         = $u.Enabled
        PasswordSet     = $pwd
        LastLogon       = $logon
        UsedSinceRotate = [bool]($pwd -and $logon -and $logon -gt $pwd.AddDays(1))
        Spn             = ($u.servicePrincipalName -join ', ')
        Sensitive       = $u.AccountNotDelegated
        EncTypes        = '0x{0:X}' -f [int]$u.'msDS-SupportedEncryptionTypes'
        NoPreAuth       = $u.DoesNotRequirePreAuth
    }
}
$rows | Format-Table -AutoSize
$rows | Where-Object UsedSinceRotate | ForEach-Object {
    Write-Warning "$($_.Account) a été utilisé depuis le dernier changement de mot de passe : appliquer la procédure de renouvellement et de mise sous scellé."
}

$backup = Join-Path $BackupDirectory ("RMP-PRIV-015-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.csv')
if ($Apply) {
    $accounts | Select-Object SamAccountName, DistinguishedName, userAccountControl, 'msDS-SupportedEncryptionTypes', @{ n = 'servicePrincipalName'; e = { $_.servicePrincipalName -join ';' } } |
        Export-Csv -Path $backup -NoTypeInformation -Encoding UTF8
    Write-Host "Sauvegarde : $backup"
}
foreach ($u in $accounts) {
    if (-not $u.AccountNotDelegated -and $PSCmdlet.ShouldProcess($u.SamAccountName, 'Compte sensible, ne peut pas être délégué')) {
        Set-ADAccountControl -Identity $u -AccountNotDelegated $true
    }
    if ($u.DoesNotRequirePreAuth -and $PSCmdlet.ShouldProcess($u.SamAccountName, 'Exiger la pré-authentification Kerberos')) {
        Set-ADAccountControl -Identity $u -DoesNotRequirePreAuth $false
    }
    if ([int]$u.'msDS-SupportedEncryptionTypes' -ne 0x18 -and $PSCmdlet.ShouldProcess($u.SamAccountName, 'msDS-SupportedEncryptionTypes = 0x18 (AES)')) {
        Set-ADUser -Identity $u -Replace @{ 'msDS-SupportedEncryptionTypes' = 0x18 }
        Write-Host "$($u.SamAccountName) : AES seulement ; changer le mot de passe pour garantir des clés AES."
    }
    if ($RemoveSpn -and $u.servicePrincipalName -and $PSCmdlet.ShouldProcess($u.SamAccountName, 'Retrait des SPN')) {
        Set-ADUser -Identity $u -Clear servicePrincipalName
    }
}
```

</details>

### RMP-PRIV-016

**Comptes utilisateur actifs autorisés à avoir un mot de passe vide**

*Enabled user accounts allowed to have an empty password (PASSWD_NOTREQD)*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 2 |
| Poids | 5 |
| Statut | stable (révision 1) |
| Collection | `users` |
| Sources requises | `ldap` |
| Références | MITRE ATT&CK T1078.002 ; <https://learn.microsoft.com/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties> |

Un compte utilisateur actif porte le drapeau PASSWD_NOTREQD (userAccountControl 0x20). La politique de mots de passe ne s'applique pas à lui : un administrateur, ou un outil de provisionnement, peut lui donner un mot de passe vide ou trop court, et il l'a peut-être déjà. Rempart ne teste pas le mot de passe : seul le drapeau est constaté.

Condition :

```
obj.enabled
&& obj.passwordNotRequired
&& !obj.isManagedServiceAccount
```

**Correction** (effort 1) : Retirer le drapeau PASSWD_NOTREQD, puis définir un mot de passe conforme à la politique (le retrait du drapeau ne change pas le mot de passe existant). Vérifier l'outil de provisionnement qui crée les comptes avec ce drapeau.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PRIV-016 - Retire PASSWD_NOTREQD des comptes utilisateur.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier l'annuaire. Le mot de passe
    n'est pas changé par ce script : le faire ensuite, compte par compte.
    Retour arrière : Set-ADAccountControl -PasswordNotRequired $true.
.EXAMPLE
    .\RMP-PRIV-016.ps1 -SamAccountName svc-app -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string[]] $SamAccountName,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
foreach ($sam in $SamAccountName) {
    $u = Get-ADUser -Identity $sam -Server $Server -Properties PasswordNotRequired, PasswordLastSet
    if (-not $u.PasswordNotRequired) { Write-Host "[$sam] déjà conforme."; continue }
    if ($PSCmdlet.ShouldProcess($u.DistinguishedName, 'Exiger un mot de passe (retirer PASSWD_NOTREQD)')) {
        Set-ADAccountControl -Identity $u -Server $Server -PasswordNotRequired $false
        Write-Host "[$sam] drapeau retiré (dernier changement : $($u.PasswordLastSet)). Changez maintenant son mot de passe."
    }
}
```

</details>

### RMP-TIER-001

**Compte d'administration Tier 0 absent du groupe Protected Users**

*Tier 0 administrative account not in Protected Users*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 3 |
| Poids | 4 |
| Statut | stable (révision 1) |
| Collection | `users` |
| Sources requises | `ldap` |
| Références | MITRE ATT&CK T1550.002, T1003.001 ; <https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/protected-users-security-group> |

Le groupe Protected Users (RID 525) impose aux comptes membres des protections que le contrôleur de domaine et les postes appliquent sans configuration : aucune authentification NTLM, Digest ni CredSSP, aucun secret mis en cache (connexion hors ligne impossible), Kerberos limité à AES, aucune délégation, et TGT non renouvelable de 4 heures. Un compte Tier 0 qui n'en est pas membre laisse son empreinte NT réutilisable (pass-the-hash) et ses tickets délégables sur toute machine où il s'est connecté. Le compte Administrateur intégré (RID 500), les comptes de secours déclarés par --emergency-account (contrôlés par RMP-PRIV-015), krbtgt et les comptes de service gérés sont exclus.

Condition :

```
obj.enabled && obj.privileged && !obj.protectedUsers
&& !obj.isManagedServiceAccount && !obj.emergency && obj.rid != 500 && obj.rid != 502
```

**Correction** (effort 2) : Ajouter chaque compte d'administration Tier 0 au groupe Protected Users, après avoir vérifié qu'il n'utilise ni NTLM, ni RC4/DES, ni délégation, ni connexion hors ligne (le niveau fonctionnel du domaine doit être au moins 2012 R2). Tester d'abord sur un compte d'administration secondaire et garder le compte RID 500 hors du groupe comme compte de secours.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-TIER-001 - Ajoute les comptes d'administration Tier 0 à Protected Users.
.DESCRIPTION
    Simulation par défaut (équivalent de -WhatIf) ; -Apply pour modifier.
    Sans -Identity, prend les membres utilisateurs transitifs des groupes Tier 0
    (Admins du domaine, Administrateurs de l'entreprise et du schéma, Key Admins,
    Administrators, opérateurs de comptes, de sauvegarde, de serveur et
    d'impression). Exclut RID 500, krbtgt, les comptes de secours de
    -EmergencyAccount, les comptes désactivés et, sauf
    -IncludeServiceAccounts, les comptes portant un SPN.
    Les membres actuels de Protected Users sont sauvegardés en CSV avant tout ajout.
.EXAMPLE
    .\RMP-TIER-001.ps1                      # simulation
    .\RMP-TIER-001.ps1 -Identity adm-t0-alice -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string[]] $Identity,
    [string[]] $EmergencyAccount,
    [switch] $IncludeServiceAccounts,
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true }

$domain = Get-ADDomain
$forest = Get-ADForest
$rootSid = (Get-ADDomain -Identity $forest.RootDomain).DomainSID.Value
$protected = Get-ADGroup -Identity "$($domain.DomainSID.Value)-525"
if ($domain.DomainMode -notmatch '2012R2|2016|2025|Threshold') {
    Write-Warning "Niveau fonctionnel $($domain.DomainMode) : les protections côté DC de Protected Users exigent au moins Windows2012R2Domain."
}

if (-not $Identity) {
    $tier0Sids = @(
        "$($domain.DomainSID.Value)-512", "$($domain.DomainSID.Value)-526",
        "$rootSid-518", "$rootSid-519", "$rootSid-527",
        'S-1-5-32-544', 'S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-550', 'S-1-5-32-551'
    ) | Select-Object -Unique
    $Identity = foreach ($sid in $tier0Sids) {
        try {
            $server = if ($sid.StartsWith($rootSid) -and $rootSid -ne $domain.DomainSID.Value) { $forest.RootDomain } else { $domain.DNSRoot }
            Get-ADGroupMember -Identity $sid -Server $server -Recursive |
                Where-Object { $_.objectClass -eq 'user' -and $_.SID.Value.StartsWith($domain.DomainSID.Value) } |
                ForEach-Object { $_.SID.Value }
        } catch {
            Write-Verbose "Groupe $sid ignoré : $($_.Exception.Message)"
        }
    }
    $Identity = @($Identity | Select-Object -Unique)
}

$current = @(Get-ADGroupMember -Identity $protected | ForEach-Object { $_.SID.Value })
$backup = Join-Path $BackupDirectory ("RMP-TIER-001-ProtectedUsers-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.csv')
Get-ADGroupMember -Identity $protected | Select-Object Name, SamAccountName, SID, objectClass |
    Export-Csv -Path $backup -NoTypeInformation -Encoding UTF8 -WhatIf:$false
Write-Host "Sauvegarde des membres actuels : $backup"

foreach ($id in $Identity) {
    $u = Get-ADUser -Identity $id -Properties Enabled, ServicePrincipalName, 'msDS-SupportedEncryptionTypes', TrustedForDelegation, TrustedToAuthForDelegation
    $rid = [int]($u.SID.Value.Split('-')[-1])
    if ($rid -in 500, 502 -or -not $u.Enabled -or $current -contains $u.SID.Value) { continue }
    if ($EmergencyAccount -contains $u.SamAccountName) {
        Write-Host "$($u.SamAccountName) : compte de secours, laissé hors de Protected Users."
        continue
    }
    if ($u.ServicePrincipalName.Count -gt 0 -and -not $IncludeServiceAccounts) {
        Write-Warning "$($u.SamAccountName) porte un SPN : ignoré (vérifier RMP-KRB-001, utiliser -IncludeServiceAccounts pour forcer)."
        continue
    }
    $etypes = $u.'msDS-SupportedEncryptionTypes'
    if ($etypes -and -not ($etypes -band 0x18)) {
        Write-Warning "$($u.SamAccountName) : aucun type AES déclaré (msDS-SupportedEncryptionTypes=0x$('{0:X}' -f $etypes)) ; changer son mot de passe après l'ajout."
    }
    if ($u.TrustedForDelegation -or $u.TrustedToAuthForDelegation) {
        Write-Warning "$($u.SamAccountName) est configuré pour la délégation : elle cessera de fonctionner."
    }
    if ($PSCmdlet.ShouldProcess($u.SamAccountName, "Ajout au groupe $($protected.Name)")) {
        Add-ADGroupMember -Identity $protected -Members $u -Confirm:$false
        Write-Host "$($u.SamAccountName) ajouté à $($protected.Name). Effet à la prochaine ouverture de session."
    }
}
```

</details>

### RMP-TIER-002

**Compte d'administration Tier 0 sans silo d'authentification appliqué ou avec un TGT de plus de 4 heures**

*Tier 0 administrative account without an enforced authentication silo or with a TGT longer than 4 hours*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 4 |
| Poids | 3 |
| Statut | stable (révision 1) |
| Collection | `users` |
| Sources requises | `ldap`, `ldap_authn` |
| Références | MITRE ATT&CK T1550.003, T1078.002 ; <https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/authentication-policies-and-authentication-policy-silos> ; <https://learn.microsoft.com/openspecs/windows_protocols/ms-ada2/51b8ff85-94b4-43cf-b5b2-087814548cef> |

Un silo de stratégies d'authentification appliqué (msDS-AuthNPolicySiloEnforced) associé à une stratégie appliquée restreint l'émission du TGT d'un compte Tier 0 aux seules machines Tier 0 (condition de contrôle d'accès évaluée par le KDC) et borne sa durée de vie. Sans lui, un identifiant d'administrateur volé sur un serveur ou un poste Tier 1/2 reste utilisable partout dans le domaine, ce qui rend le cloisonnement en tiers déclaratif. La règle signale aussi une durée de vie effective du TGT supérieure à 240 minutes ou illimitée (stratégie appliquée, sinon 4 h de Protected Users, sinon MaxTicketAge du domaine). Pour un seuil plus strict (120 minutes), surcharger la règle par --rules-dir.

Condition :

```
obj.enabled && obj.privileged && !obj.isManagedServiceAccount
&& !obj.emergency && obj.rid != 500 && obj.rid != 502
&& (!obj.authnSiloEnforced || !obj.authnPolicyEnforced || !obj.authnPolicyRestrictsFrom
    || obj.tgtLifetimeMinutes == 0 || obj.tgtLifetimeMinutes > 240)
```

**Correction** (effort 4) : Créer (ou réutiliser) un silo Tier 0 et une stratégie d'authentification dont la condition n'autorise l'émission du TGT que depuis les machines du silo (DC, PAW et serveurs Tier 0), avec UserTGTLifetimeMins de 240 au plus. Activer d'abord le support des revendications et du blindage Kerberos (FAST) sur les DC et les clients, laisser silo et stratégie en mode audit en surveillant le journal Microsoft-Windows-Authentication/AuthenticationPolicyFailures-DomainController (événements 105 et 305), puis les appliquer. Garder le compte RID 500 et les comptes de secours déclarés par --emergency-account hors silo (RMP-PRIV-015 contrôle leurs protections).

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-TIER-002 - Diagnostic des silos Tier 0 et rattachement d'un compte à un silo existant.
.DESCRIPTION
    Sans -SiloName : diagnostic en lecture seule (silo, stratégie, application,
    durée de vie du TGT) des comptes indiqués.
    Avec -SiloName : simulation par défaut (équivalent de -WhatIf), -Apply pour
    autoriser le compte dans le silo (msDS-AuthNPolicySiloMembers) puis l'y
    assigner (msDS-AssignedAuthNPolicySilo). L'état précédent est sauvegardé en
    CSV. Le script ne crée ni silo ni stratégie : leur conception (machines
    autorisées, condition SDDL) relève de l'architecture Tier 0.
.EXAMPLE
    .\RMP-TIER-002.ps1 -Identity adm-t0-alice
    .\RMP-TIER-002.ps1 -Identity adm-t0-alice -SiloName 'Silo-T0' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string[]] $Identity,
    [string] $SiloName,
    [int] $MaxTgtMinutes = 240,
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true }

$props = 'msDS-AssignedAuthNPolicySilo', 'msDS-AssignedAuthNPolicy', 'msDS-AuthNPolicySiloMembersBL'
$state = foreach ($id in $Identity) {
    $u = Get-ADUser -Identity $id -Properties $props
    $silo = $null; $policy = $null
    if ($u.'msDS-AssignedAuthNPolicySilo') {
        $silo = Get-ADAuthenticationPolicySilo -Identity $u.'msDS-AssignedAuthNPolicySilo'
    }
    $policyDn = $u.'msDS-AssignedAuthNPolicy'
    if (-not $policyDn -and $silo) { $policyDn = $silo.UserAuthenticationPolicy }
    if ($policyDn) { $policy = Get-ADAuthenticationPolicy -Identity $policyDn }
    $memberOfSilo = $silo -and (@($u.'msDS-AuthNPolicySiloMembersBL') -contains $silo.DistinguishedName)
    [pscustomobject]@{
        Account          = $u.SamAccountName
        Silo             = if ($silo) { $silo.Name } else { '' }
        SiloEnforced     = [bool]($silo -and $silo.Enforce -and $memberOfSilo)
        Policy           = if ($policy) { $policy.Name } else { '' }
        PolicyEnforced   = [bool]($policy -and $policy.Enforce)
        RestrictsFrom    = [bool]($policy -and $policy.UserAllowedToAuthenticateFrom)
        UserTgtMinutes   = if ($policy -and $policy.UserTGTLifetimeMins) { $policy.UserTGTLifetimeMins } else { $null }
        DistinguishedName = $u.DistinguishedName
    }
}
$state | Format-Table Account, Silo, SiloEnforced, Policy, PolicyEnforced, RestrictsFrom, UserTgtMinutes -AutoSize
$state | Where-Object { $_.UserTgtMinutes -gt $MaxTgtMinutes } | ForEach-Object {
    Write-Warning "$($_.Account) : TGT de $($_.UserTgtMinutes) min (> $MaxTgtMinutes) dans la stratégie $($_.Policy)."
}
if (-not $SiloName) { return }

$target = Get-ADAuthenticationPolicySilo -Identity $SiloName -Properties Enforce, UserAuthenticationPolicy
if (-not $target.Enforce) { Write-Warning "Le silo $SiloName est en mode audit : l'assignation ne bloquera rien tant qu'il n'est pas appliqué." }
$backup = Join-Path $BackupDirectory ("RMP-TIER-002-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.csv')
$state | Export-Csv -Path $backup -NoTypeInformation -Encoding UTF8 -WhatIf:$false
Write-Host "Sauvegarde de l'état actuel : $backup"
foreach ($s in $state) {
    if ($PSCmdlet.ShouldProcess($s.Account, "Autoriser et assigner au silo $SiloName")) {
        Grant-ADAuthenticationPolicySiloAccess -Identity $target -Account $s.DistinguishedName -Confirm:$false
        Set-ADAccountAuthenticationPolicySilo -Identity $s.DistinguishedName -AuthenticationPolicySilo $target -Confirm:$false
        Write-Host "$($s.Account) rattaché au silo $SiloName (effet au prochain TGT)."
    }
}
```

</details>

### RMP-PRIV-007

**Comptes marqués adminCount sans appartenance privilégiée**

*Accounts with adminCount set but no privileged membership*

| | |
|---|---|
| Sévérité | faible |
| Niveau ANSSI | 3 |
| Poids | 2 |
| Statut | stable (révision 1) |
| Collection | `users` |
| Sources requises | `ldap` |
| Références | ANSSI `vuln1_permissions_adminsdholder` (related) ; <https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory> |

L'attribut adminCount = 1 reste positionné sur un utilisateur actif qui n'est plus membre d'aucun groupe privilégié. SDProp a désactivé l'héritage des ACL sur ce compte quand il était protégé et ne le rétablit pas : le compte garde des permissions figées, hors des délégations de son unité d'organisation, et signale souvent un ancien administrateur dont le compte n'a pas été revu.

Condition :

```
obj.enabled && obj.adminCount && !obj.privileged && obj.rid != 502
```

**Correction** (effort 1) : Vérifier que l'ancien statut privilégié a pris fin, puis remettre adminCount à zéro et réactiver l'héritage des permissions sur le compte.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PRIV-007 - Efface adminCount et réactive l'héritage des ACL.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. L'ACL actuelle est sauvegardée
    en SDDL avant modification.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string[]] $SamAccountName,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
Import-Module ActiveDirectory
$drive = 'RMPAD'
if (-not (Get-PSDrive -Name $drive -ErrorAction SilentlyContinue)) {
    New-PSDrive -Name $drive -PSProvider ActiveDirectory -Root '//RootDSE/' -Server $Server -WhatIf:$false | Out-Null
}
foreach ($sam in $SamAccountName) {
    $u = Get-ADUser -Identity $sam -Server $Server -Properties adminCount
    $path = "${drive}:\$($u.DistinguishedName)"
    $acl = Get-Acl -Path $path
    $acl.Sddl | Set-Content -Path (Join-Path $BackupDirectory "RMP-PRIV-007_${sam}.sddl") -Encoding UTF8 -WhatIf:$false
    if ($PSCmdlet.ShouldProcess($u.DistinguishedName, 'Effacer adminCount et réactiver l''héritage')) {
        Set-ADUser -Identity $u -Server $Server -Clear adminCount
        $acl.SetAccessRuleProtection($false, $true)
        Set-Acl -Path $path -AclObject $acl
    }
}
```

</details>

### RMP-PRIV-009

**Comptes actifs avec un historique de SID**

*Enabled accounts with SID history*

| | |
|---|---|
| Sévérité | faible |
| Niveau ANSSI | 3 |
| Poids | 2 |
| Statut | stable (révision 1) |
| Collection | `accounts` |
| Sources requises | `ldap` |
| Références | ANSSI `vuln3_sidhistory_present` (exact) ; MITRE ATT&CK T1134.005 |

Un compte actif conserve un historique de SID (sIDHistory) issu d'une migration. Tant que l'historique existe, le compte garde les droits de son ancien SID dans les domaines qui l'acceptent, et chaque SID est une possibilité d'abus si le filtrage des SID est relâché. Une fois les ACL reprises dans le domaine cible, l'historique doit être nettoyé. Les SID dangereux sont traités par RMP-PRIV-008.

Condition :

```
obj.enabled && obj.sidHistoryCount > 0 && len(obj.dangerousSidHistory) == 0
```

**Correction** (effort 3) : Une fois la migration terminée et les ACL reprises avec les SID du domaine cible, retirer l'historique de SID des comptes migrés.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PRIV-009 - Inventaire en lecture seule des comptes ayant un historique de SID.
.DESCRIPTION
    Le retrait d'un SID de sIDHistory ne peut pas être annulé : le script
    exporte l'inventaire (CSV) pour préparer le nettoyage et ne modifie rien.
#>
[CmdletBinding()]
param([string] $BackupDirectory = $env:TEMP)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$out = Join-Path $BackupDirectory "RMP-PRIV-009_$(Get-Date -Format 'yyyyMMdd-HHmmss').csv"
Get-ADObject -LDAPFilter '(sIDHistory=*)' -Properties sAMAccountName, sIDHistory |
    Select-Object sAMAccountName, DistinguishedName, @{ n = 'SIDHistory'; e = { ($_.sIDHistory | ForEach-Object Value) -join ';' } } |
    Export-Csv -Path $out -NoTypeInformation -Encoding UTF8
Write-Host "Inventaire écrit dans $out"
```

</details>

### RMP-PRIV-018

**Comptes utilisateur actifs inutilisés depuis plus de 180 jours**

*Enabled user accounts unused for more than 180 days*

| | |
|---|---|
| Sévérité | faible |
| Niveau ANSSI | 3 |
| Poids | 3 |
| Statut | stable (révision 1) |
| Collection | `users` |
| Sources requises | `ldap` |
| Références | ANSSI `vuln1_user_accounts_dormant` (related) ; MITRE ATT&CK T1078.002 |

Un compte utilisateur non privilégié reste activé sans connexion depuis plus de 180 jours. Personne ne remarque son utilisation par un attaquant. Les comptes privilégiés relèvent de RMP-PRIV-004. lastLogonTimestamp est répliqué avec une précision d'environ 14 jours.

Condition :

```
obj.enabled && !obj.privileged && !obj.isManagedServiceAccount
&& obj.rid != 501 && obj.rid != 502
&& (obj.lastLogonDays > 180 || (obj.lastLogonDays < 0 && obj.createdDays > 180))
```

**Correction** (effort 2) : Désactiver les comptes inutilisés, puis les supprimer après une période de garde.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PRIV-018 - Désactive les comptes utilisateur inactifs indiqués.
.DESCRIPTION
    Simulation par défaut ; retour arrière : Enable-ADAccount.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string[]] $SamAccountName,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
foreach ($sam in $SamAccountName) {
    $o = Get-ADUser -Identity $sam -Server $Server -Properties LastLogonDate
    Write-Host "[$sam] dernière connexion : $($o.LastLogonDate)"
    if ($PSCmdlet.ShouldProcess($o.DistinguishedName, 'Désactiver le compte')) {
        Disable-ADAccount -Identity $o -Server $Server
    }
}
```

</details>

### RMP-PRIV-019

**Comptes d'ordinateur actifs inutilisés depuis plus de 180 jours**

*Enabled computer accounts unused for more than 180 days*

| | |
|---|---|
| Sévérité | faible |
| Niveau ANSSI | 3 |
| Poids | 3 |
| Statut | stable (révision 1) |
| Collection | `computers` |
| Sources requises | `ldap` |
| Références | ANSSI `vuln3_password_change_inactive_servers` (related) ; MITRE ATT&CK T1078.002 |

Un compte d'ordinateur reste activé sans authentification depuis plus de 180 jours : machine retirée dont le compte, et son secret, restent utilisables. Les contrôleurs de domaine sont exclus.

Condition :

```
obj.enabled && !obj.domainController
&& (obj.lastLogonDays > 180 || (obj.lastLogonDays < 0 && obj.createdDays > 180))
```

**Correction** (effort 2) : Désactiver les comptes des machines retirées, puis les supprimer après une période de garde.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PRIV-019 - Désactive les comptes d'ordinateur inactifs indiqués.
.DESCRIPTION
    Simulation par défaut ; retour arrière : Enable-ADAccount.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string[]] $SamAccountName,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
foreach ($sam in $SamAccountName) {
    $o = Get-ADComputer -Identity $sam -Server $Server -Properties LastLogonDate
    Write-Host "[$sam] dernière connexion : $($o.LastLogonDate)"
    if ($PSCmdlet.ShouldProcess($o.DistinguishedName, 'Désactiver le compte d''ordinateur')) {
        Disable-ADAccount -Identity $o -Server $Server
    }
}
```

</details>

## Kerberos

### RMP-KRB-001

**Comptes privilégiés exposés au Kerberoasting (SPN)**

*Privileged accounts exposed to Kerberoasting (SPN)*

| | |
|---|---|
| Sévérité | critique |
| Niveau ANSSI | 1 |
| Poids | 10 |
| Statut | stable (révision 1) |
| Collection | `users` |
| Sources requises | `ldap` |
| Références | ANSSI `vuln1_spn_priv` (exact) ; MITRE ATT&CK T1558.003 ; <https://cyber.gouv.fr/publications/points-de-controle-active-directory> ; <https://attack.mitre.org/techniques/T1558/003/> |

Un compte utilisateur actif, membre direct ou indirect d'un groupe privilégié, possède au moins un servicePrincipalName. N'importe quel utilisateur authentifié peut demander un ticket de service (TGS) pour ce SPN et tenter de casser hors ligne le mot de passe du compte. En cas de succès, l'attaquant obtient directement des privilèges élevés sur le domaine. Le risque est aggravé si le compte accepte RC4 ou si son mot de passe n'a pas été changé depuis longtemps.

Condition :

```
obj.enabled
&& len(obj.servicePrincipalNames) > 0
&& obj.privileged
&& !obj.isManagedServiceAccount
&& obj.rid != 502
```

**Correction** (effort 2) : Supprimer les SPN des comptes privilégiés. Si le service est nécessaire, le faire tourner sous un gMSA non privilégié, ou à défaut retirer le compte des groupes privilégiés, imposer un mot de passe aléatoire de 30+ caractères et AES uniquement.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-KRB-001 - Retire les SPN des comptes privilégiés (Kerberoasting).
.DESCRIPTION
    Simulation par défaut. Ajouter -Apply pour modifier l'annuaire.
    Les SPN existants sont sauvegardés avant toute modification.
    À exécuter depuis un poste d'administration Tier 0.
.EXAMPLE
    .\RMP-KRB-001.ps1 -SamAccountName svc_sql_adm            # simulation
    .\RMP-KRB-001.ps1 -SamAccountName svc_sql_adm -Apply     # application
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string[]] $SamAccountName,
    [string] $Server = (Get-ADDomainController -Discover -Service PrimaryDC).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }

foreach ($sam in $SamAccountName) {
    $user = Get-ADUser -Identity $sam -Server $Server -Properties servicePrincipalName, 'msDS-SupportedEncryptionTypes'
    $spns = @($user.servicePrincipalName)
    if ($spns.Count -eq 0) { Write-Verbose "$sam : aucun SPN, rien à faire."; continue }

    $stamp  = Get-Date -Format 'yyyyMMdd-HHmmss'
    $backup = Join-Path $BackupDirectory "RMP-KRB-001_${sam}_${stamp}.txt"
    $spns | Set-Content -Path $backup -Encoding UTF8 -WhatIf:$false
    Write-Host "[$sam] $($spns.Count) SPN sauvegardés dans $backup"

    if ($PSCmdlet.ShouldProcess($user.DistinguishedName, "Supprimer $($spns.Count) SPN")) {
        Set-ADUser -Identity $user -Server $Server -Clear servicePrincipalName
        Write-Host "[$sam] SPN supprimés. Restauration : Set-ADUser $sam -ServicePrincipalNames @{Add=(Get-Content '$backup')}"
    }
}
# Si le SPN doit être conservé temporairement, durcir le compte (AES128 + AES256 uniquement) :
#   Set-ADUser <sam> -Replace @{'msDS-SupportedEncryptionTypes' = 24}
# puis changer son mot de passe pour un secret aléatoire de 30+ caractères.
```

</details>

### RMP-KRB-002

**Comptes privilégiés sans pré-authentification Kerberos (AS-REP roasting)**

*Privileged accounts without Kerberos pre-authentication (AS-REP roasting)*

| | |
|---|---|
| Sévérité | critique |
| Niveau ANSSI | 1 |
| Poids | 9 |
| Statut | stable (révision 1) |
| Collection | `accounts` |
| Sources requises | `ldap` |
| Références | ANSSI `vuln1_kerberos_properties_preauth_priv` (exact) ; MITRE ATT&CK T1558.004 |

Un compte privilégié actif porte le drapeau DONT_REQ_PREAUTH. N'importe qui, sans identifiant, peut demander un TGT à son nom et obtenir une réponse chiffrée avec la clé dérivée de son mot de passe, puis la casser hors ligne. Pour un compte privilégié, le succès donne directement le contrôle du domaine.

Condition :

```
obj.enabled && obj.privileged && obj.preauthNotRequired
```

**Correction** (effort 1) : Réactiver la pré-authentification Kerberos, puis changer le mot de passe du compte : il faut le considérer comme potentiellement cassé.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-KRB-002 / RMP-KRB-003 - Réactive la pré-authentification Kerberos.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. Fonctionne pour les
    utilisateurs comme pour les ordinateurs (nom avec $).
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string[]] $SamAccountName,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
foreach ($sam in $SamAccountName) {
    $a = Get-ADObject -Server $Server -LDAPFilter "(sAMAccountName=$sam)" -Properties userAccountControl
    if (-not $a) { Write-Warning "[$sam] introuvable."; continue }
    if ($PSCmdlet.ShouldProcess($a.DistinguishedName, 'Exiger la pré-authentification Kerberos')) {
        Set-ADAccountControl -Identity $a.DistinguishedName -Server $Server -DoesNotRequirePreAuth $false
        Write-Host "[$sam] pré-authentification exigée. Changez maintenant son mot de passe."
    }
}
```

</details>

### RMP-KRB-004

**Délégation Kerberos non contrainte hors contrôleurs de domaine**

*Unconstrained Kerberos delegation outside domain controllers*

| | |
|---|---|
| Sévérité | critique |
| Niveau ANSSI | 2 |
| Poids | 9 |
| Statut | stable (révision 1) |
| Collection | `accounts` |
| Sources requises | `ldap` |
| Références | ANSSI `vuln2_delegation_t4d` (exact) ; MITRE ATT&CK T1558, T1187 |

Un compte actif autre qu'un contrôleur de domaine est approuvé pour la délégation non contrainte (TRUSTED_FOR_DELEGATION). Tout utilisateur qui s'authentifie auprès de ce service lui laisse une copie de son TGT. Un attaquant qui compromet ce serveur récupère ces TGT, et peut forcer un DC à s'y authentifier (coercition « PrinterBug », « PetitPotam ») pour obtenir le TGT du DC, donc le contrôle du domaine.

Condition :

```
obj.enabled && obj.unconstrainedDelegation && !obj.domainController
```

**Correction** (effort 3) : Remplacer la délégation non contrainte par une délégation contrainte (vers les seuls services nécessaires) ou par RBCD. En attendant, ajouter les comptes privilégiés au groupe Protected Users ou cocher « Le compte est sensible et ne peut pas être délégué ».

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-KRB-004 - Retire la délégation non contrainte d'un compte.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. Vérifier auparavant avec
    l'équipe applicative quels services le compte doit joindre au nom des
    utilisateurs, et configurer -AllowedTo pour une délégation contrainte.
.EXAMPLE
    .\RMP-KRB-004.ps1 -SamAccountName 'WEB01$' -AllowedTo 'HTTP/intranet.corp.local' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $SamAccountName,
    [string[]] $AllowedTo = @(),
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$a = Get-ADObject -Server $Server -LDAPFilter "(sAMAccountName=$SamAccountName)" -Properties 'msDS-AllowedToDelegateTo'
if (-not $a) { throw "$SamAccountName introuvable." }
if ($PSCmdlet.ShouldProcess($a.DistinguishedName, 'Retirer la délégation non contrainte')) {
    Set-ADAccountControl -Identity $a.DistinguishedName -Server $Server -TrustedForDelegation $false
    if ($AllowedTo.Count -gt 0) {
        Set-ADObject -Identity $a -Server $Server -Add @{ 'msDS-AllowedToDelegateTo' = $AllowedTo }
        Write-Host "Délégation contrainte configurée vers : $($AllowedTo -join ', ')"
    }
}
```

</details>

### RMP-KRB-006

**Délégation contrainte vers un service d'un contrôleur de domaine**

*Constrained delegation to a domain controller service*

| | |
|---|---|
| Sévérité | critique |
| Niveau ANSSI | 1 |
| Poids | 9 |
| Statut | stable (révision 1) |
| Collection | `accounts` |
| Sources requises | `ldap` |
| Références | ANSSI `vuln1_delegation_a2d2` (related) ; ANSSI `vuln1_delegation_t2a4d` (related) ; MITRE ATT&CK T1558, T1134.001 |

Un compte autre qu'un contrôleur de domaine peut obtenir, par délégation contrainte (msDS-AllowedToDelegateTo), un ticket pour un service hébergé sur un DC au nom de n'importe quel utilisateur non protégé, administrateurs compris. Avec la transition de protocole (TRUSTED_TO_AUTH_FOR_DELEGATION), aucune authentification préalable de l'utilisateur n'est même nécessaire. Le nom de service du SPN peut en outre être remplacé dans le ticket (LDAP, CIFS…) : la compromission du compte donne le contrôle du DC.

Condition :

```
obj.enabled && obj.delegatesToDc && !obj.domainController
```

**Correction** (effort 2) : Retirer de msDS-AllowedToDelegateTo les SPN des contrôleurs de domaine et la transition de protocole si elle n'est pas indispensable. Traiter le compte comme un compte Tier 0 tant que la délégation demeure.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-KRB-006 - Retire les SPN de DC de la délégation contrainte d'un compte.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. La liste actuelle est
    sauvegardée. Les SPN dont l'hôte est un DC du domaine sont retirés ;
    -DisableProtocolTransition retire aussi TRUSTED_TO_AUTH_FOR_DELEGATION.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $SamAccountName,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $DisableProtocolTransition,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$dcNames = @()
foreach ($dc in Get-ADDomainController -Filter * -Server $Server) { $dcNames += $dc.HostName.ToLower(); $dcNames += $dc.Name.ToLower() }
$a = Get-ADObject -Server $Server -LDAPFilter "(sAMAccountName=$SamAccountName)" -Properties 'msDS-AllowedToDelegateTo'
if (-not $a) { throw "$SamAccountName introuvable." }
$spns = @($a.'msDS-AllowedToDelegateTo')
$spns | Set-Content -Path (Join-Path $BackupDirectory "RMP-KRB-006_$($SamAccountName.TrimEnd('$')).txt") -Encoding UTF8 -WhatIf:$false
$toDc = @($spns | Where-Object { $h = ($_ -split '/')[1]; $h = ($h -split ':')[0].ToLower(); $dcNames -contains $h })
Write-Host "SPN vers un DC : $($toDc -join ', ')"
if ($toDc.Count -gt 0 -and $PSCmdlet.ShouldProcess($a.DistinguishedName, "Retirer $($toDc.Count) SPN de DC")) {
    Set-ADObject -Identity $a -Server $Server -Remove @{ 'msDS-AllowedToDelegateTo' = $toDc }
}
if ($DisableProtocolTransition -and $PSCmdlet.ShouldProcess($a.DistinguishedName, 'Retirer la transition de protocole')) {
    Set-ADAccountControl -Identity $a.DistinguishedName -Server $Server -TrustedToAuthForDelegation $false
}
```

</details>

### RMP-KRB-015

**Délégation contrainte vers le service krbtgt**

*Constrained delegation to the krbtgt service*

| | |
|---|---|
| Sévérité | critique |
| Niveau ANSSI | 1 |
| Poids | 9 |
| Statut | stable (révision 1) |
| Collection | `accounts` |
| Sources requises | `ldap` |
| Références | MITRE ATT&CK T1558, T1134.001 ; <https://learn.microsoft.com/windows-server/security/kerberos/kerberos-constrained-delegation-overview> |

msDS-AllowedToDelegateTo désigne un SPN krbtgt. Le compte peut alors obtenir un TGT au nom d'autres utilisateurs, administrateurs non protégés compris : c'est un équivalent d'une prise de contrôle du domaine. Aucun usage normal ne l'exige.

Condition :

```
obj.delegatesToKrbtgt
```

**Correction** (effort 2) : Retirer le SPN krbtgt de la délégation, puis enquêter : qui l'a ajouté, et le compte a-t-il servi à demander des tickets ?

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-KRB-015 - Retire les SPN krbtgt de la délégation contrainte d'un compte.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. Les SPN retirés sont sauvegardés.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $SamAccountName,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$o = Get-ADObject -Server $Server -LDAPFilter "(sAMAccountName=$SamAccountName)" -Properties servicePrincipalName, userPrincipalName, dNSHostName, 'msDS-AllowedToDelegateTo'
if (-not $o) { throw "$SamAccountName introuvable." }
$backup = Join-Path $BackupDirectory "RMP-KRB-015_$($SamAccountName.TrimEnd('$')).txt"
$bad = @($o.'msDS-AllowedToDelegateTo' | Where-Object { $_ -like 'krbtgt/*' })
if ($bad.Count -eq 0) { Write-Host 'Aucune délégation vers krbtgt.'; return }
$bad | Set-Content -Path $backup -Encoding UTF8 -WhatIf:$false
if ($PSCmdlet.ShouldProcess($o.DistinguishedName, "Retirer $($bad.Count) SPN krbtgt")) {
    Set-ADObject -Identity $o -Server $Server -Remove @{ 'msDS-AllowedToDelegateTo' = [string[]]$bad }
}
```

</details>

### RMP-HYB-002

**Clé du compte de connexion unique fluide (AZUREADSSOACC$) non renouvelée**

*Seamless SSO account key not rotated*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `hybrid_assets` |
| Sources requises | `ldap` |
| Références | MITRE ATT&CK T1556.007 ; <https://learn.microsoft.com/entra/identity/hybrid/connect/plan-connect-design-concepts> |

Le compte ordinateur AZUREADSSOACC$ porte la clé Kerberos de la connexion unique fluide d'Entra ID : qui la connaît peut forger des tickets pour les utilisateurs du locataire. Microsoft recommande de la renouveler tous les 30 jours (Update-AzureADSSOForest) ; la règle signale une clé plus ancienne que 90 jours.

Condition :

```
obj.role == "sso" && obj.enabled && obj.passwordAgeDays > 90
```

**Correction** (effort 1) : Renouveler la clé Kerberos du compte (Update-AzureADSSOForest, module AzureADSSO sur le serveur Entra Connect) puis planifier le renouvellement tous les 30 jours.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
<#
.SYNOPSIS
    RMP-HYB-002 - Diagnostic : ancienneté de la clé du compte AZUREADSSOACC$.
.DESCRIPTION
    Lecture seule : le renouvellement exige un compte administrateur d'identité hybride et se fait
    avec Update-AzureADSSOForest depuis le serveur Entra Connect (module AzureADSSO).
#>
Set-StrictMode -Version Latest
$c = Get-ADComputer -Identity 'AZUREADSSOACC' -Properties PasswordLastSet
'{0} : mot de passe défini le {1} ({2} jour(s))' -f $c.Name, $c.PasswordLastSet, [int]((Get-Date) - $c.PasswordLastSet).TotalDays
```

</details>

### RMP-HYB-004

**Compte de service AD FS qui n'est pas un compte de service géré**

*AD FS service account is not a managed service account*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `hybrid_assets` |
| Sources requises | `ldap` |
| Références | MITRE ATT&CK T1556.007 ; <https://learn.microsoft.com/entra/identity/hybrid/connect/plan-connect-design-concepts> |

Un compte dont un SPN désigne le service AD FS (hôte commençant par « adfs » ou « sts ») est un compte utilisateur au lieu d'un gMSA. Son mot de passe, choisi par un humain, peut être récupéré hors ligne (Kerberoasting) et donne la clé de signature des jetons de la fédération (attaque « Golden SAML »). Reconnaissance par heuristique : un service AD FS dont le SPN porte un autre nom n'est pas vu.

Condition :

```
obj.role == "adfs" && obj.enabled && obj.accountKind == "user"
```

**Correction** (effort 4) : Migrer le service AD FS vers un gMSA (Update-AdfsServiceAccount ou installation avec -GroupServiceAccountIdentifier) et supprimer le compte utilisateur.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
<#
.SYNOPSIS
    RMP-HYB-004 - Diagnostic : compte du service AD FS et SPN associés.
.DESCRIPTION
    Lecture seule : la migration vers un gMSA touche la ferme AD FS et se planifie.
#>
Set-StrictMode -Version Latest
Get-ADUser -LDAPFilter '(servicePrincipalName=*/adfs*)' -Properties ServicePrincipalName, PasswordLastSet |
    Select-Object SamAccountName, PasswordLastSet, ServicePrincipalName
```

</details>

### RMP-KRB-003

**Comptes sans pré-authentification Kerberos (AS-REP roasting)**

*Accounts without Kerberos pre-authentication (AS-REP roasting)*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 5 |
| Statut | stable (révision 1) |
| Collection | `accounts` |
| Sources requises | `ldap` |
| Références | ANSSI `vuln2_kerberos_properties_preauth` (exact) ; MITRE ATT&CK T1558.004 |

Un compte actif non privilégié porte le drapeau DONT_REQ_PREAUTH : son mot de passe peut être attaqué hors ligne par n'importe qui, sans identifiant. Un compte cassé donne un premier accès authentifié au domaine, point de départ de la plupart des escalades de privilèges.

Condition :

```
obj.enabled && !obj.privileged && obj.preauthNotRequired
```

**Correction** (effort 1) : Réactiver la pré-authentification. Si une application ancienne l'exige réellement, lui imposer un mot de passe aléatoire de 30+ caractères et AES seul.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-KRB-003 - Liste puis corrige les comptes sans pré-authentification.
.DESCRIPTION
    Simulation par défaut ; -Apply pour réactiver la pré-authentification sur
    tous les comptes actifs concernés. -Exclude permet d'épargner une
    application ancienne identifiée.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string[]] $Exclude = @(),
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$filter = '(&(userAccountControl:1.2.840.113556.1.4.803:=4194304)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))'
foreach ($a in Get-ADObject -Server $Server -LDAPFilter $filter -Properties sAMAccountName) {
    if ($Exclude -contains $a.sAMAccountName) { Write-Host "[$($a.sAMAccountName)] exclu."; continue }
    if ($PSCmdlet.ShouldProcess($a.DistinguishedName, 'Exiger la pré-authentification Kerberos')) {
        Set-ADAccountControl -Identity $a.DistinguishedName -Server $Server -DoesNotRequirePreAuth $false
    }
}
```

</details>

### RMP-KRB-005

**Comptes autorisant le chiffrement DES pour Kerberos**

*Accounts allowing DES for Kerberos*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 5 |
| Statut | stable (révision 1) |
| Collection | `accounts` |
| Sources requises | `ldap` |
| Références | ANSSI `vuln2_kerberos_properties_deskey` (exact) ; MITRE ATT&CK T1558 |

Un compte actif porte le drapeau USE_DES_KEY_ONLY ou déclare DES dans msDS-SupportedEncryptionTypes. DES (56 bits) se casse en quelques heures : les tickets émis pour ce compte, et le mot de passe dont dérive la clé, ne sont plus protégés. DES est désactivé par défaut depuis Windows Server 2008 R2 ; sa présence signale une configuration héritée.

Condition :

```
obj.enabled && (obj.desOnly || obj.desAllowed)
```

**Correction** (effort 2) : Retirer USE_DES_KEY_ONLY, déclarer AES uniquement (msDS-SupportedEncryptionTypes = 24) puis changer le mot de passe du compte pour générer les clés AES.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-KRB-005 - Retire DES d'un compte et n'autorise qu'AES.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. Le mot de passe doit être
    changé ensuite (pour un ordinateur : Reset-ComputerMachinePassword sur la machine).
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string[]] $SamAccountName,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
foreach ($sam in $SamAccountName) {
    $a = Get-ADObject -Server $Server -LDAPFilter "(sAMAccountName=$sam)" -Properties 'msDS-SupportedEncryptionTypes'
    if (-not $a) { Write-Warning "[$sam] introuvable."; continue }
    Write-Host "[$sam] msDS-SupportedEncryptionTypes actuel : $($a.'msDS-SupportedEncryptionTypes')"
    if ($PSCmdlet.ShouldProcess($a.DistinguishedName, 'Retirer DES et n''autoriser qu''AES')) {
        Set-ADAccountControl -Identity $a.DistinguishedName -Server $Server -UseDESKeyOnly $false
        Set-ADObject -Identity $a -Server $Server -Replace @{ 'msDS-SupportedEncryptionTypes' = 24 }
        Write-Host "[$sam] AES uniquement. Changez maintenant le mot de passe du compte."
    }
}
```

</details>

### RMP-KRB-009

**Approbation dont le mot de passe n'est plus renouvelé depuis plus d'un an**

*Trust whose password has not been renewed for over a year*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 5 |
| Statut | stable (révision 1) |
| Collection | `trusts` |
| Sources requises | `ldap`, `ldap_trusts` |
| Références | ANSSI `vuln2_trusts_accounts` (related) ; MITRE ATT&CK T1482 |

Le mot de passe d'une approbation est renouvelé automatiquement tous les 30 jours, ce qui modifie l'objet trustedDomain. Un objet inchangé depuis plus d'un an signale une approbation dont le mot de passe n'est plus renouvelé : le partenaire n'existe plus ou n'est plus joignable. La clé d'approbation reste alors valable indéfiniment, et une approbation inutile élargit la surface d'attaque.

Condition :

```
!obj.mit && obj.direction != "désactivée" && obj.changedDays > 365
```

**Correction** (effort 2) : Vérifier l'approbation (netdom trust /verify). Si le partenaire n'existe plus, supprimer l'approbation des deux côtés ; sinon rétablir la communication entre les contrôleurs de domaine pour que le mot de passe soit de nouveau renouvelé.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-KRB-009 - Diagnostic en lecture seule des approbations inactives.
.DESCRIPTION
    La suppression d'une approbation ne peut pas être annulée : le script ne
    fait que vérifier les approbations et afficher la commande de
    suppression, à lancer après validation.
#>
[CmdletBinding()]
param([int] $Days = 365)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$domain = (Get-ADDomain).DNSRoot
$limit = (Get-Date).AddDays(-$Days)
Get-ADTrust -Filter * -Properties whenChanged | Where-Object { $_.whenChanged -lt $limit } | ForEach-Object {
    Write-Host ("{0} : inchangée depuis le {1:yyyy-MM-dd}" -f $_.Target, $_.whenChanged)
    & netdom.exe trust $domain "/domain:$($_.Target)" /verify
    Write-Host "  Si le partenaire n'existe plus : netdom trust $domain /domain:$($_.Target) /remove"
}
```

</details>

### RMP-KRB-014

**SPN contenant des caractères invisibles**

*Service principal name with invisible characters*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 8 |
| Statut | stable (révision 1) |
| Collection | `accounts` |
| Sources requises | `ldap` |
| Références | MITRE ATT&CK T1558, T1098 ; <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-25177> |

Un servicePrincipalName contient un caractère qui ne s'affiche pas (espace de largeur nulle, marque de format). Deux SPN paraissent alors identiques sans l'être pour l'annuaire, ce qui permet de détourner les tickets destinés à un service (CVE-2026-25177, corrigée en mars 2026). Le correctif bloque les nouvelles écritures de ce type : une valeur déjà présente reste à retirer.

Condition :

```
len(obj.hiddenSpns) > 0
```

**Correction** (effort 2) : Retirer les SPN signalés, vérifier qui a pu les écrire (droits d'écriture sur servicePrincipalName) et installer les mises à jour des contrôleurs de domaine.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-KRB-014 - Retire les SPN contenant des caractères invisibles.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. Les SPN retirés sont sauvegardés.
    Sont retirés les SPN contenant un caractère de contrôle, de format ou d'espacement autre que l'espace.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $SamAccountName,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$o = Get-ADObject -Server $Server -LDAPFilter "(sAMAccountName=$SamAccountName)" -Properties servicePrincipalName, userPrincipalName, dNSHostName, 'msDS-AllowedToDelegateTo'
if (-not $o) { throw "$SamAccountName introuvable." }
$backup = Join-Path $BackupDirectory "RMP-KRB-014_$($SamAccountName.TrimEnd('$')).txt"
$bad = @($o.servicePrincipalName | Where-Object { $_ -match '[\p{C}\u00A0\u00AD\u034F\u2000-\u200F\u2028-\u202F\u2060-\u206F\u3000\uFE00-\uFE0F]' })
if ($bad.Count -eq 0) { Write-Host 'Aucun SPN de ce type.'; return }
$bad | Set-Content -Path $backup -Encoding UTF8 -WhatIf:$false
if ($PSCmdlet.ShouldProcess($o.DistinguishedName, "Retirer $($bad.Count) SPN")) {
    Set-ADObject -Identity $o -Server $Server -Remove @{ servicePrincipalName = [string[]]$bad }
}
```

</details>

### RMP-KRB-007

**Comptes de service (SPN) acceptant RC4**

*Service accounts (SPN) accepting RC4*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 3 |
| Poids | 4 |
| Statut | stable (révision 1) |
| Collection | `users` |
| Sources requises | `ldap` |
| Références | MITRE ATT&CK T1558.003 |

Un compte utilisateur actif possède un SPN et accepte RC4 (msDS-SupportedEncryptionTypes absent ou incluant RC4). Un attaquant authentifié peut demander un ticket de service chiffré en RC4, dont la clé est l'empreinte NT du mot de passe : le cassage hors ligne (Kerberoasting) est alors des centaines de fois plus rapide qu'avec AES.

Condition :

```
obj.enabled
&& len(obj.servicePrincipalNames) > 0
&& obj.rc4Allowed
&& !obj.isManagedServiceAccount
&& obj.rid != 502
```

**Correction** (effort 2) : Déclarer AES uniquement (msDS-SupportedEncryptionTypes = 24) puis changer le mot de passe du compte pour que ses clés AES existent ; vérifier au préalable que l'application supporte AES. Idéalement, migrer le service vers un gMSA.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-KRB-007 - N'autorise qu'AES sur des comptes de service.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. Si le mot de passe date
    d'avant le niveau fonctionnel 2008, il n'existe pas de clé AES : changer
    le mot de passe juste après, sinon le service cessera de fonctionner.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string[]] $SamAccountName,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
foreach ($sam in $SamAccountName) {
    $u = Get-ADUser -Identity $sam -Server $Server -Properties 'msDS-SupportedEncryptionTypes', PasswordLastSet
    Write-Host "[$sam] valeur actuelle : $($u.'msDS-SupportedEncryptionTypes'), mot de passe du $($u.PasswordLastSet)"
    if ($PSCmdlet.ShouldProcess($u.DistinguishedName, 'msDS-SupportedEncryptionTypes = 24 (AES)')) {
        Set-ADUser -Identity $u -Server $Server -Replace @{ 'msDS-SupportedEncryptionTypes' = 24 }
    }
}
```

</details>

### RMP-KRB-008

**Approbation de forêt entrante autorisant la délégation de TGT**

*Inbound forest trust allowing TGT delegation*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 3 |
| Poids | 4 |
| Statut | stable (révision 1) |
| Collection | `trusts` |
| Sources requises | `ldap`, `ldap_trusts` |
| Références | ANSSI `vuln3_trusts_tgt_deleg` (exact) ; MITRE ATT&CK T1558 |

Une forêt partenaire approuve le domaine audité et la délégation de TGT est autorisée sur l'approbation (CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION). Un serveur en délégation non contrainte d'une forêt reçoit alors le TGT des comptes de l'autre forêt qui s'y connectent : compromettre ce serveur donne l'identité de ces comptes, administrateurs compris. Microsoft bloque cette délégation par défaut depuis les mises à jour de juillet 2019.

Condition :

```
obj.inbound && obj.forest && obj.tgtDelegation
```

**Correction** (effort 2) : Désactiver la délégation de TGT sur l'approbation (netdom trust /EnableTGTDelegation:No), sauf besoin documenté d'une application en délégation non contrainte entre forêts. Préférer la délégation contrainte basée sur les ressources.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-KRB-008 - Diagnostic en lecture seule de la délégation de TGT sur les approbations de forêt.
.DESCRIPTION
    Le réglage se fait avec netdom depuis la forêt qui approuve (domaine
    approbateur). Le script liste les approbations concernées et affiche la
    commande à lancer ; il ne modifie rien.
#>
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$forest = (Get-ADForest).RootDomain
Get-ADTrust -Filter 'ForestTransitive -eq $true' -Properties trustAttributes | ForEach-Object {
    $tgt = ($_.trustAttributes -band 0x800) -ne 0
    Write-Host ("{0} : sens {1}, délégation de TGT {2}" -f $_.Target, $_.Direction, $(if ($tgt) { 'autorisée' } else { 'bloquée' }))
    if ($tgt) {
        Write-Host "  À lancer dans la forêt approbatrice : netdom trust <forêt approbatrice> /domain:<forêt approuvée> /EnableTGTDelegation:No"
        Write-Host "  Ici, la forêt approuvée est $forest et la forêt approbatrice est $($_.Target)."
    }
}
```

</details>

### RMP-KRB-010

**Approbation limitée au chiffrement RC4**

*Trust limited to RC4 encryption*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 3 |
| Poids | 3 |
| Statut | stable (révision 1) |
| Collection | `trusts` |
| Sources requises | `ldap`, `ldap_trusts` |
| Références | MITRE ATT&CK T1558 |

L'approbation impose RC4 (USES_RC4_ENCRYPTION) ou déclare des types de chiffrement sans AES. Les tickets inter-domaines sont alors chiffrés avec une clé RC4, dérivée sans sel du mot de passe d'approbation, plus exposée aux attaques hors ligne. Une approbation dont l'attribut msDS-SupportedEncryptionTypes est absent n'est pas signalée : elle suit les types par défaut des contrôleurs de domaine.

Condition :

```
!obj.mit && obj.rc4Only
```

**Correction** (effort 2) : Déclarer AES sur l'approbation, des deux côtés (case « L'autre domaine prend en charge le chiffrement AES Kerberos » ou msDS-SupportedEncryptionTypes = 24), après avoir vérifié que les contrôleurs des deux domaines gèrent AES.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-KRB-010 - Déclare AES (msDS-SupportedEncryptionTypes = 24) sur un objet d'approbation.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. La valeur actuelle est
    sauvegardée avant toute modification. Le même réglage doit être fait
    dans le domaine partenaire.
.EXAMPLE
    .\RMP-KRB-010.ps1 -Partner partenaire.example -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $Partner,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$trust = Get-ADTrust -Identity $Partner -Server $Server -Properties 'msDS-SupportedEncryptionTypes', trustAttributes
$backup = Join-Path $BackupDirectory "RMP-KRB-010_$($Partner)_$(Get-Date -Format 'yyyyMMdd-HHmmss').txt"
"msDS-SupportedEncryptionTypes=$($trust.'msDS-SupportedEncryptionTypes') trustAttributes=$($trust.trustAttributes)" |
    Set-Content -Path $backup -Encoding UTF8 -WhatIf:$false
Write-Host "Valeurs sauvegardées dans $backup"
if ($PSCmdlet.ShouldProcess($trust.DistinguishedName, 'msDS-SupportedEncryptionTypes = 24 (AES128 + AES256)')) {
    Set-ADObject -Identity $trust.DistinguishedName -Server $Server -Replace @{ 'msDS-SupportedEncryptionTypes' = 24 }
}
if (($trust.trustAttributes -band 0x80) -ne 0) {
    Write-Warning 'USES_RC4_ENCRYPTION (0x80) est présent : le retirer avec ksetup /delenctypeattr ou l''interface des approbations.'
}
```

</details>

### RMP-KRB-011

**Blindage Kerberos (FAST) non pris en charge par un contrôleur de domaine**

*Kerberos armoring (FAST) not supported by a domain controller*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 4 |
| Poids | 3 |
| Statut | stable (révision 1) |
| Collection | `dc_hardening` |
| Sources requises | `ldap` |
| Références | MITRE ATT&CK T1558.004 ; <https://learn.microsoft.com/windows/client-management/mdm/policy-csp-admx-kdc> ; <https://learn.microsoft.com/windows-server/security/kerberos/kerberos-authentication-overview> |

La stratégie « Prise en charge du KDC pour les revendications, l'authentification composée et le blindage Kerberos » n'est pas activée sur le contrôleur de domaine (EnableCbacAndArmor différent de 1, ou CbacAndArmorLevel à 0). Sans elle, le KDC ne traite ni le blindage Kerberos (FAST, RFC 6113), qui chiffre l'échange AS avec la clé de la machine et empêche l'attaque hors ligne des demandes de pré-authentification, ni les revendications de machine : les conditions des stratégies d'authentification qui restreignent un compte Tier 0 aux seules machines Tier 0 ne peuvent pas être évaluées sur l'identité de la machine cliente. C'est le prérequis des silos d'authentification (RMP-TIER-002). Le niveau 3 (« Faire échouer les demandes d'authentification non blindées ») n'est à viser qu'une fois tous les clients compatibles. Valeur lue dans le registre de chaque DC quand la collecte tourne sous Windows avec --auth sspi, sinon déduite des GPO qui s'appliquent au DC (Registry.pol), à défaut le défaut de Windows (non configuré).

Condition :

```
!obj.kdcArmorSupported
```

**Correction** (effort 2) : Dans la GPO des contrôleurs de domaine, activer « Prise en charge du KDC pour les revendications, l'authentification composée et le blindage Kerberos » avec l'option « Pris en charge » (1), et dans une GPO des clients « Prise en charge des revendications, de l'authentification composée et du blindage Kerberos par le client Kerberos ». Passer à « Faire échouer les demandes non blindées » (3) seulement après avoir vérifié qu'aucun client ancien ou non Windows ne s'authentifie encore sans blindage.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory, GroupPolicy
<#
.SYNOPSIS
    RMP-KRB-011 - Blindage Kerberos (FAST) des contrôleurs de domaine.
.DESCRIPTION
    Lit EnableCbacAndArmor et CbacAndArmorLevel sous
    HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\KDC\Parameters
    sur chaque contrôleur de domaine (registre à distance).
    Avec -GpoName : simulation par défaut (équivalent de -WhatIf), -Apply pour
    écrire EnableCbacAndArmor = 1 et CbacAndArmorLevel = -Level dans la GPO
    (Set-GPRegistryValue). La GPO est sauvegardée (Backup-GPO) avant toute
    modification.
.EXAMPLE
    .\RMP-KRB-011.ps1
    .\RMP-KRB-011.ps1 -GpoName 'Default Domain Controllers Policy' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string] $GpoName,
    [ValidateRange(1, 3)] [int] $Level = 1,
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true }
$key = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\KDC\Parameters'
$labels = @{ 0 = 'non pris en charge'; 1 = 'pris en charge'; 2 = 'toujours fournir les revendications'; 3 = 'refuser les demandes non blindées' }
foreach ($dc in Get-ADDomainController -Filter *) {
    try {
        $hklm = [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey('LocalMachine', $dc.HostName)
        $k = $hklm.OpenSubKey($key)
        $enable = if ($k) { $k.GetValue('EnableCbacAndArmor') } else { $null }
        $level = if ($k) { $k.GetValue('CbacAndArmorLevel') } else { $null }
        $effective = if ($enable -eq 1) { if ($null -ne $level) { [int]$level } else { 1 } } else { 0 }
        [pscustomobject]@{ DC = $dc.HostName; EnableCbacAndArmor = $enable; CbacAndArmorLevel = $level; Effectif = $labels[$effective] }
        $hklm.Close()
    } catch {
        [pscustomobject]@{ DC = $dc.HostName; EnableCbacAndArmor = $null; CbacAndArmorLevel = $null; Effectif = "illisible : $($_.Exception.Message)" }
    }
}
if (-not $GpoName) { return }
$backup = Backup-GPO -Name $GpoName -Path $BackupDirectory -Comment 'RMP-KRB-011' -WhatIf:$false
Write-Host "Sauvegarde de la GPO : $($backup.BackupDirectory) ($($backup.Id))"
if ($PSCmdlet.ShouldProcess($GpoName, "HKLM\$key : EnableCbacAndArmor = 1, CbacAndArmorLevel = $Level")) {
    Set-GPRegistryValue -Name $GpoName -Key "HKLM\$key" -ValueName 'EnableCbacAndArmor' -Type DWord -Value 1 | Out-Null
    Set-GPRegistryValue -Name $GpoName -Key "HKLM\$key" -ValueName 'CbacAndArmorLevel' -Type DWord -Value $Level | Out-Null
    Write-Host "GPO $GpoName modifiée ; appliquer par gpupdate /force sur les DC puis relancer ce script."
}
```

</details>

### RMP-KRB-013

**Compte krbtgt sans double rotation récente (plus de 180 jours ou moins de deux changements)**

*krbtgt without a recent double rotation (older than 180 days or fewer than two changes)*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 2 |
| Poids | 3 |
| Statut | stable (révision 1) |
| Collection | `users` |
| Sources requises | `ldap` |
| Références | ANSSI `vuln2_krbtgt` (related) ; MITRE ATT&CK T1558.001 ; <https://learn.microsoft.com/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password> |

La clé du compte krbtgt signe tous les tickets Kerberos du domaine. Un attaquant qui l'a obtenue (DCSync, sauvegarde de DC) forge des Golden Tickets tant que le mot de passe n'a pas été changé deux fois : le KDC accepte la clé courante et la précédente. L'ANSSI et Microsoft recommandent une double rotation au moins tous les 180 jours, à l'écart d'au moins la durée de vie maximale d'un ticket. Rempart relève le compte krbtgt du domaine (RID 502) dont le mot de passe a plus de 180 jours (au plus 365 : au-delà, RMP-PRIV-003 s'applique), ou dont la version de clé (msDS-KeyVersionNumber, 2 à la création du domaine, +1 par changement) est inférieure à 4, c'est-à-dire qui n'a jamais été changé deux fois. La version de clé est une estimation : elle repart de 2 si le compte a été recréé et peut être lue avec un retard de réplication.

Condition :

```
obj.rid == 502 && obj.passwordAgeDays <= 365
&& (obj.passwordAgeDays > 180 || (obj.keyVersion > 0 && obj.keyVersion < 4))
```

**Correction** (effort 2) : Planifier une double rotation du mot de passe de krbtgt tous les 180 jours au plus : deux changements successifs, séparés d'au moins la durée de vie maximale d'un ticket (10 heures par défaut) et de la fin de la réplication complète, avec le script officiel New-KrbtgtKeys.ps1 (mode simulation d'abord). Ne jamais enchaîner les deux changements sans attendre : les tickets en cours deviendraient invalides.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-KRB-013 - Diagnostic de la rotation de krbtgt (lecture seule).
.DESCRIPTION
    Affiche, sur chaque contrôleur de domaine inscriptible, la date du
    dernier changement (pwdLastSet) et la version de clé du compte krbtgt,
    pour vérifier la réplication avant et après une rotation. La rotation
    se fait avec New-KrbtgtKeys.ps1 (mode simulation puis réel), deux fois,
    à au moins 10 heures d'intervalle.
#>
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
foreach ($dc in Get-ADDomainController -Filter 'IsReadOnly -eq $false') {
    $u = Get-ADUser -Identity krbtgt -Server $dc.HostName -Properties PasswordLastSet, 'msDS-KeyVersionNumber'
    [pscustomobject]@{
        DC               = $dc.HostName
        PasswordLastSet  = $u.PasswordLastSet
        AgeJours         = [int]((Get-Date) - $u.PasswordLastSet).TotalDays
        VersionDeCle     = $u.'msDS-KeyVersionNumber'
    }
}
```

</details>

### RMP-KRB-012

**Stratégie Kerberos du domaine plus permissive que les valeurs par défaut**

*Domain Kerberos policy more permissive than the defaults*

| | |
|---|---|
| Sévérité | faible |
| Niveau ANSSI | 3 |
| Poids | 3 |
| Statut | stable (révision 1) |
| Collection | `domains` |
| Sources requises | `ldap`, `smb_gpo_content` |
| Références | MITRE ATT&CK T1550.003 ; <https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/maximum-lifetime-for-user-ticket> ; <https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/maximum-lifetime-for-service-ticket> ; <https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/maximum-lifetime-for-user-ticket-renewal> |

La stratégie Kerberos du domaine (section [Kerberos Policy] des GPO liées à la racine du domaine) allonge la durée de vie des tickets au-delà des valeurs par défaut de Windows, que reprennent les guides de durcissement : ticket utilisateur (TGT) de plus de 10 heures, ticket de service de plus de 600 minutes, renouvellement du TGT au-delà de 7 jours, ou l'une de ces durées illimitée (0). Un ticket volé (pass-the-ticket, Golden ou Silver Ticket rejoué) ou les droits d'un compte désactivé restent alors utilisables plus longtemps : le KDC ne réévalue l'appartenance aux groupes et l'état du compte qu'à l'émission ou au renouvellement du ticket.

Condition :

```
obj.maxTicketAgeHours == 0 || obj.maxTicketAgeHours > 10
|| obj.maxServiceAgeMinutes == 0 || obj.maxServiceAgeMinutes > 600
|| obj.maxRenewAgeDays == 0 || obj.maxRenewAgeDays > 7
```

**Correction** (effort 1) : Dans la GPO liée à la racine du domaine qui porte la stratégie Kerberos (en général Default Domain Policy), ramener la durée de vie maximale du ticket utilisateur à 10 heures au plus, celle du ticket de service à 600 minutes au plus et le renouvellement à 7 jours au plus, sans valeur 0.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory, GroupPolicy
<#
.SYNOPSIS
    RMP-KRB-012 - Stratégie Kerberos des GPO liées à la racine du domaine.
.DESCRIPTION
    Lecture seule. Affiche, pour chaque GPO liée à la racine du domaine, la
    section [Kerberos Policy] de son GptTmpl.inf dans SYSVOL. La correction
    se fait dans la console de gestion des stratégies de groupe :
    Configuration ordinateur > Stratégies > Paramètres Windows >
    Paramètres de sécurité > Stratégies de comptes > Stratégie Kerberos
    (aucune cmdlet ne modifie cette section de façon prise en charge).
#>
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$domain = Get-ADDomain
$links = (Get-GPInheritance -Target $domain.DistinguishedName).GpoLinks
foreach ($l in $links) {
    $path = "\\$($domain.DNSRoot)\SYSVOL\$($domain.DNSRoot)\Policies\{$($l.GpoId)}\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
    $values = [ordered]@{}
    if (Test-Path -LiteralPath $path) {
        $section = $false
        foreach ($line in Get-Content -LiteralPath $path) {
            if ($line -match '^\s*\[(.+)\]\s*$') { $section = $Matches[1] -eq 'Kerberos Policy'; continue }
            if ($section -and $line -match '^\s*(Max\w+)\s*=\s*(\d+)') { $values[$Matches[1]] = [int]$Matches[2] }
        }
    }
    [pscustomobject]@{
        GPO           = $l.DisplayName
        Ordre         = $l.Order
        Appliquee     = $l.Enforced
        MaxTicketAge  = $values['MaxTicketAge']
        MaxServiceAge = $values['MaxServiceAge']
        MaxRenewAge   = $values['MaxRenewAge']
    }
}
```

</details>

## PKI / AD CS

### RMP-PKI-001

**ESC1 : modèle de certificat permettant l'usurpation d'identité par sujet fourni**

*ESC1: certificate template allows impersonation through enrollee-supplied subject*

| | |
|---|---|
| Sévérité | critique |
| Niveau ANSSI | 1 |
| Poids | 10 |
| Statut | stable (révision 1) |
| Collection | `cert_templates` |
| Sources requises | `ldap`, `ldap_sd`, `ldap_adcs` |
| Références | ANSSI `vuln1_adcs_template_control` (related) ; MITRE ATT&CK T1649 ; <https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf> ; <https://learn.microsoft.com/openspecs/windows_protocols/ms-crtd/1192823c-d839-4bc3-9b6b-fa8c53507ae1> |

Un modèle de certificat publié par au moins une autorité de certification autorise le demandeur à fournir lui-même le sujet / SAN (CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT), permet l'authentification client (Client Authentication, PKINIT, Smart Card Logon, Any Purpose ou aucun EKU), ne requiert ni approbation d'un gestionnaire ni signature d'agent, et est ouvert à l'inscription pour un principal peu privilégié (Domain Users, Domain Computers, Authenticated Users, Everyone…). Tout utilisateur concerné peut obtenir un certificat au nom d'un administrateur du domaine et s'authentifier avec via PKINIT ou Schannel.

Condition :

```
let authEKUs = [
  "1.3.6.1.5.5.7.3.2",
  "1.3.6.1.5.2.3.4",
  "1.3.6.1.4.1.311.20.2.2",
  "2.5.29.37.0"
];
obj.published
&& hasFlag(obj.certificateNameFlag, 0x1)
&& !hasFlag(obj.enrollmentFlag, 0x2)
&& obj.raSignature == 0
&& (len(obj.effectiveEKUs) == 0 || intersects(obj.effectiveEKUs, authEKUs))
&& any(obj.enrollmentRights, {
     .principal.lowPrivileged && (.enroll || .autoEnroll || .fullControl)
   })
```

**Correction** (effort 2) : Retirer l'option « Fournir dans la demande » (sujet construit depuis l'annuaire), ou à défaut exiger l'approbation d'un gestionnaire de certificats, et limiter le droit Enroll à un groupe dédié. Ensuite, auditer et révoquer les certificats déjà émis avec un SAN ne correspondant pas au demandeur.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PKI-001 - Corrige un modèle de certificat vulnérable à ESC1.
.DESCRIPTION
    Simulation par défaut. Ajouter -Apply pour modifier l'annuaire.
    Mode RemoveSuppliedSubject : retire CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT (0x1) et,
      si aucun mode « construit depuis l'annuaire » n'est défini, ajoute ceux adaptés
      à -SubjectType (User : DN + UPN ; Computer : DNS en CN + SAN DNS).
    Mode RequireManagerApproval : ajoute CT_FLAG_PEND_ALL_REQUESTS (0x2).
    Les valeurs d'origine sont sauvegardées avant modification.
.EXAMPLE
    .\RMP-PKI-001.ps1 -TemplateName VPNUser                    # simulation
    .\RMP-PKI-001.ps1 -TemplateName VPNUser -Apply             # application
    .\RMP-PKI-001.ps1 -TemplateName WebSrv -SubjectType Computer -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $TemplateName,   # attribut cn du modèle
    [ValidateSet('RemoveSuppliedSubject', 'RequireManagerApproval')]
    [string] $Mode = 'RemoveSuppliedSubject',
    [ValidateSet('User', 'Computer')] [string] $SubjectType = 'User',
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }

# Drapeaux [MS-CRTD] (msPKI-Certificate-Name-Flag est un entier signé 32 bits dans AD)
$ENROLLEE_SUPPLIES_SUBJECT = 0x00000001
$SUBJECT_ALT_REQUIRE_UPN   = 0x02000000
$SUBJECT_ALT_REQUIRE_DNS   = 0x08000000
$SUBJECT_REQUIRE_DNS_AS_CN = 0x10000000
$SUBJECT_REQUIRE_DIR_PATH  = [int32]::MinValue          # 0x80000000
# Tous les drapeaux « construit depuis l'annuaire » (0x00400000 à 0x80000000)
$BUILD_FROM_AD_MASK        = [int32]-4194304            # 0xFFC00000
$PEND_ALL_REQUESTS = 0x00000002

$configNC = (Get-ADRootDSE).configurationNamingContext
$dn = "CN=$TemplateName,CN=Certificate Templates,CN=Public Key Services,CN=Services,$configNC"
$tpl = Get-ADObject -Identity $dn -Properties 'msPKI-Certificate-Name-Flag', 'msPKI-Enrollment-Flag'
[int32] $nameFlag   = $tpl.'msPKI-Certificate-Name-Flag'
[int32] $enrollFlag = $tpl.'msPKI-Enrollment-Flag'

$backup = Join-Path $BackupDirectory ("RMP-PKI-001_{0}_{1}.txt" -f $TemplateName, (Get-Date -Format 'yyyyMMdd-HHmmss'))
@("dn=$dn", "msPKI-Certificate-Name-Flag=$nameFlag", "msPKI-Enrollment-Flag=$enrollFlag") |
    Set-Content -Path $backup -Encoding UTF8 -WhatIf:$false
Write-Host "Valeurs d'origine sauvegardées dans $backup"

switch ($Mode) {
    'RemoveSuppliedSubject' {
        if (-not ($nameFlag -band $ENROLLEE_SUPPLIES_SUBJECT)) { Write-Host 'Drapeau déjà absent.'; break }
        [int32] $new = $nameFlag -band (-bnot $ENROLLEE_SUPPLIES_SUBJECT)
        if (-not ($new -band $BUILD_FROM_AD_MASK)) {
            if ($SubjectType -eq 'User') { $new = $new -bor $SUBJECT_REQUIRE_DIR_PATH -bor $SUBJECT_ALT_REQUIRE_UPN }
            else                         { $new = $new -bor $SUBJECT_REQUIRE_DNS_AS_CN -bor $SUBJECT_ALT_REQUIRE_DNS }
        }
        if ($PSCmdlet.ShouldProcess($dn, ("msPKI-Certificate-Name-Flag : 0x{0:X8} -> 0x{1:X8}" -f $nameFlag, $new))) {
            Set-ADObject -Identity $dn -Replace @{ 'msPKI-Certificate-Name-Flag' = $new }
        }
    }
    'RequireManagerApproval' {
        [int32] $new = $enrollFlag -bor $PEND_ALL_REQUESTS
        if ($PSCmdlet.ShouldProcess($dn, ("msPKI-Enrollment-Flag : 0x{0:X8} -> 0x{1:X8}" -f $enrollFlag, $new))) {
            Set-ADObject -Identity $dn -Replace @{ 'msPKI-Enrollment-Flag' = $new }
        }
    }
}
Write-Host 'Étapes suivantes : attendre la réplication vers les CA, puis lister les certificats émis'
Write-Host "avec ce modèle (certutil -view -restrict ""CertificateTemplate=<OID du modèle>"") et révoquer ceux dont le SAN ne correspond pas au demandeur."
```

</details>

### RMP-PKI-002

**ESC2 : modèle de certificat « tout usage » ouvert à l'inscription**

*ESC2: any-purpose certificate template open to enrollment*

| | |
|---|---|
| Sévérité | critique |
| Niveau ANSSI | 1 |
| Poids | 9 |
| Statut | stable (révision 1) |
| Collection | `cert_templates` |
| Sources requises | `ldap`, `ldap_sd`, `ldap_adcs` |
| Références | ANSSI `vuln1_adcs_template_control` (related) ; MITRE ATT&CK T1649 ; <https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf> |

Un modèle publié délivre des certificats portant l'EKU Any Purpose, ou aucun EKU (certificat de sous-autorité), sans approbation ni signature d'agent, et tout utilisateur peut s'y inscrire. Un tel certificat est accepté pour l'ouverture de session et comme certificat d'agent d'inscription : il permet de demander des certificats au nom de n'importe quel utilisateur (voir ESC3), et sans EKU il peut signer d'autres certificats.

Condition :

```
obj.published
&& obj.anyPurpose
&& !obj.managerApproval
&& obj.raSignature == 0
&& len(obj.lowPrivEnrollers) > 0
```

**Correction** (effort 2) : Restreindre l'inscription à un groupe dédié, ou exiger l'approbation d'un gestionnaire de certificats. Si le modèle n'est pas utilisé, le retirer des autorités (certtmpl.msc / certsrv.msc). Remplacer Any Purpose par les seuls EKU nécessaires.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PKI-002 - Ferme l'inscription d'un modèle de certificat aux principaux ouverts à tous.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. L'ACL du modèle est
    sauvegardée en SDDL avant toute modification.
      -RemoveEnrollFrom : retire les ACE Enroll / AutoEnroll / contrôle total
                          accordées à ces principaux (ex. 'Domain Users').
      -RequireManagerApproval : impose l'approbation d'un gestionnaire de
                          certificats (msPKI-Enrollment-Flag |= 0x2).
.EXAMPLE
    .\RMP-PKI-002.ps1 -Template 'SubCA' -RemoveEnrollFrom 'Domain Users' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $Template,
    [string[]] $RemoveEnrollFrom = @(),
    [switch] $RequireManagerApproval,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$config = (Get-ADRootDSE -Server $Server).configurationNamingContext
$dn = "CN=$Template,CN=Certificate Templates,CN=Public Key Services,CN=Services,$config"
$t = Get-ADObject -Identity $dn -Server $Server -Properties 'msPKI-Enrollment-Flag'
if (-not (Get-PSDrive -Name RMPAD -ErrorAction SilentlyContinue)) {
    New-PSDrive -Name RMPAD -PSProvider ActiveDirectory -Root '//RootDSE/' -Server $Server -WhatIf:$false | Out-Null
}
$path = "RMPAD:\$dn"
$acl = Get-Acl -Path $path
$acl.Sddl | Set-Content -Path (Join-Path $BackupDirectory "RMP-PKI-002_$Template.sddl") -Encoding UTF8 -WhatIf:$false

$enroll     = [guid]'0e10c968-78fb-11d2-90d4-00c04f79dc55'
$autoEnroll = [guid]'a05b8cc2-17bc-4802-a710-e7c15ab866a2'
$changed = $false
foreach ($name in $RemoveEnrollFrom) {
    $sid = (New-Object System.Security.Principal.NTAccount($name)).Translate([System.Security.Principal.SecurityIdentifier])
    foreach ($ace in @($acl.Access)) {
        if ($ace.AccessControlType -ne 'Allow' -or $ace.IsInherited) { continue }
        $aceSid = $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier])
        if ($aceSid -ne $sid) { continue }
        $isEnroll = ($ace.ObjectType -eq $enroll -or $ace.ObjectType -eq $autoEnroll -or $ace.ObjectType -eq [guid]::Empty) -and
                    ($ace.ActiveDirectoryRights -band ([System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight -bor [System.DirectoryServices.ActiveDirectoryRights]::GenericAll))
        if ($isEnroll) {
            Write-Host "ACE retirée : $name $($ace.ActiveDirectoryRights) $($ace.ObjectType)"
            [void]$acl.RemoveAccessRuleSpecific($ace); $changed = $true
        }
    }
}
if ($changed -and $PSCmdlet.ShouldProcess($dn, 'Retirer les droits d''inscription')) { Set-Acl -Path $path -AclObject $acl }

$flag = [int]$t.'msPKI-Enrollment-Flag'
$new = $flag
if ($RequireManagerApproval) { $new = $new -bor 0x2 }
if ($new -ne $flag -and $PSCmdlet.ShouldProcess($dn, ('msPKI-Enrollment-Flag 0x{0:X} -> 0x{1:X}' -f $flag, $new))) {
    Set-ADObject -Identity $dn -Server $Server -Replace @{ 'msPKI-Enrollment-Flag' = $new }
}
```

</details>

### RMP-PKI-003

**ESC3 : modèle d'agent d'inscription ouvert à tous**

*ESC3: enrollment agent template open to everyone*

| | |
|---|---|
| Sévérité | critique |
| Niveau ANSSI | 1 |
| Poids | 8 |
| Statut | stable (révision 2) |
| Collection | `cert_templates` |
| Sources requises | `ldap`, `ldap_sd`, `ldap_adcs` |
| Références | ANSSI `vuln1_adcs_template_control` (related) ; MITRE ATT&CK T1649 ; <https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf> |

Un modèle publié délivre des certificats d'agent d'inscription (EKU Certificate Request Agent) sans approbation ni signature d'agent, et tout utilisateur peut s'y inscrire. Avec ce certificat, il peut ensuite demander, sur un modèle d'authentification acceptant les agents (schéma v1, ou une signature d'agent), un certificat au nom de n'importe quel utilisateur, administrateurs compris, sauf si des restrictions d'agent sont configurées sur l'autorité. Rempart lit ces restrictions dans le registre des autorités (collecte Windows avec --auth sspi) ; sans cette lecture, le modèle est signalé par prudence.

Condition :

```
obj.published
&& obj.enrollmentAgent
&& !obj.managerApproval
&& obj.raSignature == 0
&& len(obj.lowPrivEnrollers) > 0
&& !obj.agentRestricted
```

**Correction** (effort 2) : Réserver l'inscription aux agents d'inscription nommés, exiger l'approbation d'un gestionnaire, et configurer les restrictions d'agent d'inscription sur l'autorité (certsrv.msc, onglet Agents d'inscription).

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PKI-003 - Ferme l'inscription d'un modèle de certificat aux principaux ouverts à tous.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. L'ACL du modèle est
    sauvegardée en SDDL avant toute modification.
      -RemoveEnrollFrom : retire les ACE Enroll / AutoEnroll / contrôle total
                          accordées à ces principaux (ex. 'Domain Users').
      -RequireManagerApproval : impose l'approbation d'un gestionnaire de
                          certificats (msPKI-Enrollment-Flag |= 0x2).
.EXAMPLE
    .\RMP-PKI-003.ps1 -Template 'EnrollmentAgent' -RemoveEnrollFrom 'Domain Users' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $Template,
    [string[]] $RemoveEnrollFrom = @(),
    [switch] $RequireManagerApproval,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$config = (Get-ADRootDSE -Server $Server).configurationNamingContext
$dn = "CN=$Template,CN=Certificate Templates,CN=Public Key Services,CN=Services,$config"
$t = Get-ADObject -Identity $dn -Server $Server -Properties 'msPKI-Enrollment-Flag'
if (-not (Get-PSDrive -Name RMPAD -ErrorAction SilentlyContinue)) {
    New-PSDrive -Name RMPAD -PSProvider ActiveDirectory -Root '//RootDSE/' -Server $Server -WhatIf:$false | Out-Null
}
$path = "RMPAD:\$dn"
$acl = Get-Acl -Path $path
$acl.Sddl | Set-Content -Path (Join-Path $BackupDirectory "RMP-PKI-003_$Template.sddl") -Encoding UTF8 -WhatIf:$false

$enroll     = [guid]'0e10c968-78fb-11d2-90d4-00c04f79dc55'
$autoEnroll = [guid]'a05b8cc2-17bc-4802-a710-e7c15ab866a2'
$changed = $false
foreach ($name in $RemoveEnrollFrom) {
    $sid = (New-Object System.Security.Principal.NTAccount($name)).Translate([System.Security.Principal.SecurityIdentifier])
    foreach ($ace in @($acl.Access)) {
        if ($ace.AccessControlType -ne 'Allow' -or $ace.IsInherited) { continue }
        $aceSid = $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier])
        if ($aceSid -ne $sid) { continue }
        $isEnroll = ($ace.ObjectType -eq $enroll -or $ace.ObjectType -eq $autoEnroll -or $ace.ObjectType -eq [guid]::Empty) -and
                    ($ace.ActiveDirectoryRights -band ([System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight -bor [System.DirectoryServices.ActiveDirectoryRights]::GenericAll))
        if ($isEnroll) {
            Write-Host "ACE retirée : $name $($ace.ActiveDirectoryRights) $($ace.ObjectType)"
            [void]$acl.RemoveAccessRuleSpecific($ace); $changed = $true
        }
    }
}
if ($changed -and $PSCmdlet.ShouldProcess($dn, 'Retirer les droits d''inscription')) { Set-Acl -Path $path -AclObject $acl }

$flag = [int]$t.'msPKI-Enrollment-Flag'
$new = $flag
if ($RequireManagerApproval) { $new = $new -bor 0x2 }
if ($new -ne $flag -and $PSCmdlet.ShouldProcess($dn, ('msPKI-Enrollment-Flag 0x{0:X} -> 0x{1:X}' -f $flag, $new))) {
    Set-ADObject -Identity $dn -Server $Server -Replace @{ 'msPKI-Enrollment-Flag' = $new }
}
```

</details>

### RMP-PKI-004

**ESC4 : modèle de certificat modifiable par des utilisateurs non privilégiés**

*ESC4: certificate template writable by unprivileged users*

| | |
|---|---|
| Sévérité | critique |
| Niveau ANSSI | 1 |
| Poids | 9 |
| Statut | stable (révision 1) |
| Collection | `cert_templates` |
| Sources requises | `ldap`, `ldap_sd`, `ldap_adcs` |
| Références | ANSSI `vuln1_adcs_template_control` (exact) ; MITRE ATT&CK T1649, T1222.001 |

Un principal ouvert à tous (Domain Users, Authenticated Users, Everyone…) peut modifier un modèle de certificat : contrôle total, écriture de la DACL, du propriétaire ou de toutes les propriétés, ou il en est le propriétaire. Il peut alors le rendre vulnérable à ESC1 (sujet fourni, EKU d'authentification), s'y inscrire et usurper n'importe quel compte. Un modèle non publié reste exploitable dès qu'une autorité le publie.

Condition :

```
len(obj.lowPrivWriters) > 0
```

**Correction** (effort 1) : Retirer les droits d'écriture des principaux ouverts à tous et rendre le propriétaire à Enterprise Admins ; seuls les administrateurs Tier 0 de la PKI doivent pouvoir modifier un modèle.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PKI-004 - Retire les droits d'écriture d'un principal sur un modèle.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. L'ACL est sauvegardée en
    SDDL. Sont retirées les ACE explicites accordant à -Principal un droit
    d'écriture (GenericAll, GenericWrite, WriteDacl, WriteOwner, WriteProperty).
    -ResetOwner rend le propriétaire à Enterprise Admins.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $Template,
    [Parameter(Mandatory = $true)] [string[]] $Principal,
    [switch] $ResetOwner,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$config = (Get-ADRootDSE -Server $Server).configurationNamingContext
$dn = "CN=$Template,CN=Certificate Templates,CN=Public Key Services,CN=Services,$config"
if (-not (Get-PSDrive -Name RMPAD -ErrorAction SilentlyContinue)) {
    New-PSDrive -Name RMPAD -PSProvider ActiveDirectory -Root '//RootDSE/' -Server $Server -WhatIf:$false | Out-Null
}
$path = "RMPAD:\$dn"
$acl = Get-Acl -Path $path
$acl.Sddl | Set-Content -Path (Join-Path $BackupDirectory "RMP-PKI-004_$Template.sddl") -Encoding UTF8 -WhatIf:$false
$R = [System.DirectoryServices.ActiveDirectoryRights]
$write = $R::GenericAll -bor $R::GenericWrite -bor $R::WriteDacl -bor $R::WriteOwner -bor $R::WriteProperty
$sids = $Principal | ForEach-Object { (New-Object System.Security.Principal.NTAccount($_)).Translate([System.Security.Principal.SecurityIdentifier]) }
foreach ($ace in @($acl.Access)) {
    if ($ace.AccessControlType -ne 'Allow' -or $ace.IsInherited) { continue }
    if (-not ($ace.ActiveDirectoryRights -band $write)) { continue }
    $aceSid = $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier])
    if ($sids -contains $aceSid) {
        Write-Host "ACE retirée : $($ace.IdentityReference) $($ace.ActiveDirectoryRights)"
        [void]$acl.RemoveAccessRuleSpecific($ace)
    }
}
if ($ResetOwner) {
    $ea = New-Object System.Security.Principal.SecurityIdentifier("$((Get-ADDomain -Server $Server).DomainSID)-519")
    $acl.SetOwner($ea)
}
if ($PSCmdlet.ShouldProcess($dn, 'Appliquer l''ACL corrigée')) { Set-Acl -Path $path -AclObject $acl }
```

</details>

### RMP-PKI-007

**Objet d'autorité de certification modifiable par des utilisateurs non privilégiés**

*Certification authority object writable by unprivileged users*

| | |
|---|---|
| Sévérité | critique |
| Niveau ANSSI | 1 |
| Poids | 8 |
| Statut | stable (révision 1) |
| Collection | `cert_authorities` |
| Sources requises | `ldap`, `ldap_sd`, `ldap_adcs` |
| Références | ANSSI `vuln1_adcs_control` (related) ; MITRE ATT&CK T1649, T1222.001 |

Un principal ouvert à tous peut modifier l'objet pKIEnrollmentService d'une autorité d'entreprise dans l'annuaire (contrôle total, écriture de la DACL, du propriétaire ou des propriétés). Il peut notamment y publier n'importe quel modèle de certificat, y compris un modèle vulnérable, ou détourner le nom DNS de l'autorité. La PKI d'entreprise fait partie du Tier 0.

Condition :

```
len(obj.lowPrivWriters) > 0
```

**Correction** (effort 1) : Rétablir l'ACL par défaut de l'objet (Enterprise Admins et Domain Admins en contrôle, l'ordinateur de l'autorité en lecture/écriture), en retirant tout droit d'écriture des principaux ouverts à tous.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PKI-007 - Affiche les ACE d'écriture d'une autorité d'entreprise.
.DESCRIPTION
    Lecture seule : l'ACL d'un objet d'autorité est corrigée à la main
    (ADSI Edit, partition Configuration) après revue, l'ordinateur de
    l'autorité devant conserver ses propres droits.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $CAName,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0]
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$config = (Get-ADRootDSE -Server $Server).configurationNamingContext
$dn = "CN=$CAName,CN=Enrollment Services,CN=Public Key Services,CN=Services,$config"
if (-not (Get-PSDrive -Name RMPAD -ErrorAction SilentlyContinue)) {
    New-PSDrive -Name RMPAD -PSProvider ActiveDirectory -Root '//RootDSE/' -Server $Server | Out-Null
}
$acl = Get-Acl -Path "RMPAD:\$dn"
"Propriétaire : $($acl.Owner)"
$R = [System.DirectoryServices.ActiveDirectoryRights]
$write = $R::GenericAll -bor $R::GenericWrite -bor $R::WriteDacl -bor $R::WriteOwner -bor $R::WriteProperty
$acl.Access | Where-Object { $_.AccessControlType -eq 'Allow' -and ($_.ActiveDirectoryRights -band $write) } |
    Format-Table IdentityReference, ActiveDirectoryRights, ObjectType, IsInherited -AutoSize
```

</details>

### RMP-PKI-010

**ESC7 : gestion de l'autorité de certification déléguée hors Tier 0**

*ESC7: certification authority management delegated outside Tier 0*

| | |
|---|---|
| Sévérité | critique |
| Niveau ANSSI | 1 |
| Poids | 8 |
| Statut | stable (révision 2) |
| Collection | `cert_authorities` |
| Sources requises | `ldap`, `ldap_adcs`, `rpc_registry` |
| Références | ANSSI `vuln1_adcs_control` (related) ; MITRE ATT&CK T1649 |

Un principal qui n'appartient pas au Tier 0 détient le droit ManageCA (administrer l'autorité) ou ManageCertificates (approuver et émettre les requêtes) sur une autorité d'entreprise. ManageCA permet d'activer ESC6, de publier n'importe quel modèle ou de se donner ManageCertificates ; ManageCertificates permet d'émettre une requête en attente, par exemple pour le modèle SubCA. Une autorité approuvée par NTAuth fait partie du Tier 0.

Condition :

```
obj.registryRead && (len(obj.lowPrivManagers) > 0 || len(obj.lowPrivOfficers) > 0)
```

**Correction** (effort 2) : Réserver ManageCA et ManageCertificates aux administrateurs Tier 0 de la PKI (console certsrv.msc, Propriétés de l'autorité, onglet Sécurité), ou traiter les titulaires comme Tier 0 (comptes dédiés, postes d'administration).

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
<#
.SYNOPSIS
    RMP-PKI-010 - Affiche les droits ManageCA et ManageCertificates d'une autorité.
.DESCRIPTION
    Lecture seule : les permissions d'une autorité se corrigent dans la
    console certsrv.msc (Propriétés, onglet Sécurité), après revue, sans
    retirer les droits des administrateurs de la PKI.
.EXAMPLE
    .\RMP-PKI-010.ps1 -CAHost 'ca01.corp.local' -CAName 'CORP-CA'
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $CAHost,
    [Parameter(Mandatory = $true)] [string] $CAName
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$base = [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey('LocalMachine', $CAHost)
$key = $base.OpenSubKey("SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$CAName")
if (-not $key) { throw "Autorité $CAName introuvable sur $CAHost" }
$raw = [byte[]] $key.GetValue('Security')
$sd = New-Object System.Security.AccessControl.RawSecurityDescriptor -ArgumentList $raw, 0
$rights = @{ 1 = 'ManageCA'; 2 = 'ManageCertificates'; 4 = 'Auditor'; 8 = 'Operator'; 256 = 'Read'; 512 = 'Enroll' }
foreach ($ace in $sd.DiscretionaryAcl) {
    $name = try { $ace.SecurityIdentifier.Translate([System.Security.Principal.NTAccount]).Value } catch { $ace.SecurityIdentifier.Value }
    $granted = ($rights.Keys | Where-Object { $ace.AccessMask -band $_ } | ForEach-Object { $rights[$_] }) -join ', '
    [pscustomobject]@{ Principal = $name; Type = $ace.AceType; Droits = $granted }
}
```

</details>

### RMP-PKI-013

**ESC8 : inscription web AD CS en HTTP avec authentification NTLM**

*ESC8: AD CS web enrollment over HTTP with NTLM authentication*

| | |
|---|---|
| Sévérité | critique |
| Niveau ANSSI | 1 |
| Poids | 9 |
| Statut | stable (révision 1) |
| Collection | `web_enrollment` |
| Sources requises | `ldap`, `ldap_adcs`, `http_ca` |
| Références | MITRE ATT&CK T1649, T1557.001 ; <https://support.microsoft.com/help/5005413> |

Un point d'inscription web AD CS (page /certsrv/ d'une autorité, ou service d'inscription de certificats CES) répond en HTTP et demande une authentification Windows qui accepte NTLM (NTLM, ou Negotiate avec repli NTLM). En HTTP, aucune liaison de canal n'est possible : un attaquant qui force un contrôleur de domaine à s'authentifier auprès de lui (PetitPotam, PrinterBug, DFSCoerce) relaie cette authentification vers ce point et obtient un certificat d'authentification au nom du DC, donc un TGT du DC, puis DCSync. Tout le domaine est compromis à partir d'un simple compte (voire sans compte avec PetitPotam non corrigé). Constat fait par une requête HTTP sans authentification pendant la collecte.

Condition :

```
obj.relayableHttp
```

**Correction** (effort 2) : Exiger HTTPS sur les applications d'inscription web (sslFlags = Ssl) et la protection étendue (EPA, tokenChecking = Require), comme le prévoit KB5005413 ; à défaut, désactiver NTLM sur ces applications (fournisseur Negotiate:Kerberos seul) ou désinstaller l'inscription web si elle ne sert pas. Corriger aussi les vecteurs de coercition (Spouleur des DC, EFSRPC).

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PKI-013 - ESC8 : inscription web AD CS relayable (IIS).
.DESCRIPTION
    Sur chaque serveur d'autorité d'entreprise (et les hôtes passés par
    -ComputerName, pour les services CES), liste par PowerShell à distance
    (WinRM) les applications IIS d'inscription (CertSrv, *_CES_*) avec :
    exigence de SSL (system.webServer/security/access, sslFlags), protection
    étendue (windowsAuthentication/extendedProtection, tokenChecking) et
    fournisseurs d'authentification Windows (NTLM ou seulement Kerberos).
    Par défaut, simulation seulement. Avec -Apply, sauvegarde la
    configuration IIS (Backup-WebConfiguration) puis, pour chaque application
    non conforme, exige SSL (sslFlags = Ssl) et la protection étendue
    (tokenChecking = Require), conformément à KB5005413. Pour un CES, régler
    aussi extendedProtectionPolicy policyEnforcement="Always" dans le
    web.config de l'application (non modifié par ce script).
    Les clients qui utilisent l'inscription web en HTTP, ou sans liaison de
    canal, devront passer en HTTPS. Si l'inscription web ne sert pas, la
    désinstaller (Uninstall-AdcsWebEnrollment) supprime le risque.
.EXAMPLE
    .\RMP-PKI-013.ps1
.EXAMPLE
    .\RMP-PKI-013.ps1 -Apply
#>
[CmdletBinding()]
param(
    [string] $Domain = $env:USERDNSDOMAIN,
    [string[]] $ComputerName = @(),
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$config = (Get-ADRootDSE -Server $Domain).configurationNamingContext
$hosts = @(Get-ADObject -Server $Domain -SearchBase "CN=Enrollment Services,CN=Public Key Services,CN=Services,$config" `
    -LDAPFilter '(objectClass=pKIEnrollmentService)' -Properties dNSHostName | ForEach-Object { $_.dNSHostName }) + $ComputerName |
    Where-Object { $_ } | Sort-Object -Unique
$probe = {
    param([bool] $Apply)
    if (-not (Get-Module -ListAvailable WebAdministration)) { return }
    Import-Module WebAdministration
    $apps = Get-WebApplication | Where-Object { $_.path -match '^/(CertSrv|.*_CES_.*)$' }
    if ($Apply -and $apps) { Backup-WebConfiguration -Name ('rempart-RMP-PKI-013-' + (Get-Date -Format 'yyyyMMdd-HHmmss')) | Out-Null }
    foreach ($a in $apps) {
        $loc = $a.GetParentElement().Attributes['name'].Value + $a.path
        $ssl = (Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $loc -Filter 'system.webServer/security/access' -Name sslFlags)
        $wa = 'system.webServer/security/authentication/windowsAuthentication'
        $epa = (Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $loc -Filter "$wa/extendedProtection" -Name tokenChecking)
        $prov = @(Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $loc -Filter "$wa/providers" -Name Collection | ForEach-Object { $_.value })
        $sslOk = "$ssl" -match 'Ssl'
        $epaOk = "$epa" -eq 'Require'
        if ($Apply -and -not ($sslOk -and $epaOk)) {
            Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $loc -Filter 'system.webServer/security/access' -Name sslFlags -Value 'Ssl'
            Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $loc -Filter "$wa/extendedProtection" -Name tokenChecking -Value 'Require'
        }
        [pscustomobject]@{ Serveur = $env:COMPUTERNAME; Application = $loc; SSLExige = $sslOk; EPA = "$epa"; Fournisseurs = ($prov -join ', '); Conforme = ($sslOk -and $epaOk) }
    }
}
$bad = 0
foreach ($h in $hosts) {
    try {
        $rows = Invoke-Command -ComputerName $h -ScriptBlock $probe -ArgumentList ([bool]$Apply)
    } catch { Write-Warning "$h : WinRM ou IIS illisible ($($_.Exception.Message))"; continue }
    foreach ($r in $rows) { if (-not $r.Conforme) { $bad++ }; $r | Select-Object Serveur, Application, SSLExige, EPA, Fournisseurs, Conforme }
}
if (-not $Apply) {
    Write-Host "Simulation : $bad application(s) d'inscription web non conforme(s). Relancer avec -Apply pour exiger SSL et la protection étendue (sauvegarde IIS faite avant)."
} else {
    Write-Host "Configuration IIS modifiée ($bad application(s)) ; sauvegarde rempart-RMP-PKI-013-* (Restore-WebConfiguration pour revenir en arrière)."
}
```

</details>

### RMP-PKI-005

**ESC9 : modèle d'authentification sans extension de sécurité**

*ESC9: authentication template without security extension*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `cert_templates` |
| Sources requises | `ldap`, `ldap_sd`, `ldap_adcs` |
| Références | MITRE ATT&CK T1649 ; <https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7> ; <https://support.microsoft.com/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16> |

Un modèle publié d'authentification porte CT_FLAG_NO_SECURITY_EXTENSION : les certificats émis ne contiennent pas le SID du demandeur (extension szOID_NTDS_CA_SECURITY_EXT). Le DC retombe alors sur la correspondance faible par UPN ou dNSHostName : quiconque peut modifier l'UPN d'un compte qu'il contrôle (GenericWrite) puis s'inscrire obtient un certificat au nom d'un autre compte. Le mode de liaison forte (StrongCertificateBindingEnforcement = 2) neutralise ce scénario.

Condition :

```
obj.published
&& obj.noSecurityExtension
&& obj.allowsAuthentication
&& !obj.managerApproval
&& obj.raSignature == 0
&& len(obj.lowPrivEnrollers) > 0
```

**Correction** (effort 2) : Retirer CT_FLAG_NO_SECURITY_EXTENSION du modèle, et passer les DC en liaison forte des certificats (StrongCertificateBindingEnforcement = 2, KB5014754).

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PKI-005 - Ferme l'inscription d'un modèle de certificat aux principaux ouverts à tous.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. L'ACL du modèle est
    sauvegardée en SDDL avant toute modification.
      -RemoveEnrollFrom : retire les ACE Enroll / AutoEnroll / contrôle total
                          accordées à ces principaux (ex. 'Domain Users').
      -RequireManagerApproval : impose l'approbation d'un gestionnaire de
                          certificats (msPKI-Enrollment-Flag |= 0x2).
      -RemoveNoSecurityExtension : retire CT_FLAG_NO_SECURITY_EXTENSION (0x80000).
.EXAMPLE
    .\RMP-PKI-005.ps1 -Template 'UserNoExt' -RemoveEnrollFrom 'Domain Users' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $Template,
    [string[]] $RemoveEnrollFrom = @(),
    [switch] $RequireManagerApproval,
    [switch] $RemoveNoSecurityExtension,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$config = (Get-ADRootDSE -Server $Server).configurationNamingContext
$dn = "CN=$Template,CN=Certificate Templates,CN=Public Key Services,CN=Services,$config"
$t = Get-ADObject -Identity $dn -Server $Server -Properties 'msPKI-Enrollment-Flag'
if (-not (Get-PSDrive -Name RMPAD -ErrorAction SilentlyContinue)) {
    New-PSDrive -Name RMPAD -PSProvider ActiveDirectory -Root '//RootDSE/' -Server $Server -WhatIf:$false | Out-Null
}
$path = "RMPAD:\$dn"
$acl = Get-Acl -Path $path
$acl.Sddl | Set-Content -Path (Join-Path $BackupDirectory "RMP-PKI-005_$Template.sddl") -Encoding UTF8 -WhatIf:$false

$enroll     = [guid]'0e10c968-78fb-11d2-90d4-00c04f79dc55'
$autoEnroll = [guid]'a05b8cc2-17bc-4802-a710-e7c15ab866a2'
$changed = $false
foreach ($name in $RemoveEnrollFrom) {
    $sid = (New-Object System.Security.Principal.NTAccount($name)).Translate([System.Security.Principal.SecurityIdentifier])
    foreach ($ace in @($acl.Access)) {
        if ($ace.AccessControlType -ne 'Allow' -or $ace.IsInherited) { continue }
        $aceSid = $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier])
        if ($aceSid -ne $sid) { continue }
        $isEnroll = ($ace.ObjectType -eq $enroll -or $ace.ObjectType -eq $autoEnroll -or $ace.ObjectType -eq [guid]::Empty) -and
                    ($ace.ActiveDirectoryRights -band ([System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight -bor [System.DirectoryServices.ActiveDirectoryRights]::GenericAll))
        if ($isEnroll) {
            Write-Host "ACE retirée : $name $($ace.ActiveDirectoryRights) $($ace.ObjectType)"
            [void]$acl.RemoveAccessRuleSpecific($ace); $changed = $true
        }
    }
}
if ($changed -and $PSCmdlet.ShouldProcess($dn, 'Retirer les droits d''inscription')) { Set-Acl -Path $path -AclObject $acl }

$flag = [int]$t.'msPKI-Enrollment-Flag'
$new = $flag
if ($RequireManagerApproval) { $new = $new -bor 0x2 }
if ($RemoveNoSecurityExtension) { $new = $new -band (-bnot 0x80000) }
if ($new -ne $flag -and $PSCmdlet.ShouldProcess($dn, ('msPKI-Enrollment-Flag 0x{0:X} -> 0x{1:X}' -f $flag, $new))) {
    Set-ADObject -Identity $dn -Server $Server -Replace @{ 'msPKI-Enrollment-Flag' = $new }
}
```

</details>

### RMP-PKI-006

**ESC13 : modèle lié à un groupe par stratégie d'émission**

*ESC13: template linked to a group through an issuance policy*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `cert_templates` |
| Sources requises | `ldap`, `ldap_sd`, `ldap_adcs` |
| Références | MITRE ATT&CK T1649 ; <https://posts.specterops.io/adcs-esc13-abuse-technique-fda4272fbd53> |

Un modèle publié d'authentification inscrit une stratégie d'émission liée à un groupe (msDS-OIDToGroupLink), et tout utilisateur peut s'y inscrire. À l'ouverture de session par ce certificat, le DC ajoute le groupe lié au jeton de l'utilisateur : chacun obtient les droits de ce groupe sans en être membre.

Condition :

```
obj.published
&& len(obj.linkedGroups) > 0
&& obj.allowsAuthentication
&& !obj.managerApproval
&& obj.raSignature == 0
&& len(obj.lowPrivEnrollers) > 0
```

**Correction** (effort 2) : Réserver l'inscription aux seuls membres légitimes du groupe lié, ou retirer le lien msDS-OIDToGroupLink de la stratégie d'émission si le mécanisme (Authentication Mechanism Assurance) n'est pas utilisé.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PKI-006 - Ferme l'inscription d'un modèle de certificat aux principaux ouverts à tous.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. L'ACL du modèle est
    sauvegardée en SDDL avant toute modification.
      -RemoveEnrollFrom : retire les ACE Enroll / AutoEnroll / contrôle total
                          accordées à ces principaux (ex. 'Domain Users').
      -RequireManagerApproval : impose l'approbation d'un gestionnaire de
                          certificats (msPKI-Enrollment-Flag |= 0x2).
.EXAMPLE
    .\RMP-PKI-006.ps1 -Template 'SmartcardAdmins' -RemoveEnrollFrom 'Domain Users' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $Template,
    [string[]] $RemoveEnrollFrom = @(),
    [switch] $RequireManagerApproval,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$config = (Get-ADRootDSE -Server $Server).configurationNamingContext
$dn = "CN=$Template,CN=Certificate Templates,CN=Public Key Services,CN=Services,$config"
$t = Get-ADObject -Identity $dn -Server $Server -Properties 'msPKI-Enrollment-Flag'
if (-not (Get-PSDrive -Name RMPAD -ErrorAction SilentlyContinue)) {
    New-PSDrive -Name RMPAD -PSProvider ActiveDirectory -Root '//RootDSE/' -Server $Server -WhatIf:$false | Out-Null
}
$path = "RMPAD:\$dn"
$acl = Get-Acl -Path $path
$acl.Sddl | Set-Content -Path (Join-Path $BackupDirectory "RMP-PKI-006_$Template.sddl") -Encoding UTF8 -WhatIf:$false

$enroll     = [guid]'0e10c968-78fb-11d2-90d4-00c04f79dc55'
$autoEnroll = [guid]'a05b8cc2-17bc-4802-a710-e7c15ab866a2'
$changed = $false
foreach ($name in $RemoveEnrollFrom) {
    $sid = (New-Object System.Security.Principal.NTAccount($name)).Translate([System.Security.Principal.SecurityIdentifier])
    foreach ($ace in @($acl.Access)) {
        if ($ace.AccessControlType -ne 'Allow' -or $ace.IsInherited) { continue }
        $aceSid = $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier])
        if ($aceSid -ne $sid) { continue }
        $isEnroll = ($ace.ObjectType -eq $enroll -or $ace.ObjectType -eq $autoEnroll -or $ace.ObjectType -eq [guid]::Empty) -and
                    ($ace.ActiveDirectoryRights -band ([System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight -bor [System.DirectoryServices.ActiveDirectoryRights]::GenericAll))
        if ($isEnroll) {
            Write-Host "ACE retirée : $name $($ace.ActiveDirectoryRights) $($ace.ObjectType)"
            [void]$acl.RemoveAccessRuleSpecific($ace); $changed = $true
        }
    }
}
if ($changed -and $PSCmdlet.ShouldProcess($dn, 'Retirer les droits d''inscription')) { Set-Acl -Path $path -AclObject $acl }

$flag = [int]$t.'msPKI-Enrollment-Flag'
$new = $flag
if ($RequireManagerApproval) { $new = $new -bor 0x2 }
if ($new -ne $flag -and $PSCmdlet.ShouldProcess($dn, ('msPKI-Enrollment-Flag 0x{0:X} -> 0x{1:X}' -f $flag, $new))) {
    Set-ADObject -Identity $dn -Server $Server -Replace @{ 'msPKI-Enrollment-Flag' = $new }
}
```

</details>

### RMP-PKI-008

**Certificat d'autorité faible, expiré ou signé en SHA-1/MD5**

*Weak, expired, or SHA-1/MD5-signed CA certificate*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 5 |
| Statut | stable (révision 1) |
| Collection | `cert_authorities` |
| Sources requises | `ldap`, `ldap_adcs` |
| Références | ANSSI `vuln2_certificates_vuln` (related) ; MITRE ATT&CK T1649 |

Le certificat d'une autorité d'entreprise utilise une clé RSA de moins de 2 048 bits, est signé avec SHA-1 ou MD5, ou a expiré. Une clé faible ou une signature à collision permet de forger des certificats reconnus par tout le domaine ; un certificat expiré rend la PKI inutilisable et pousse souvent à des contournements dangereux.

Condition :

```
obj.certificateSha1 != ""
&& (
  (obj.certificateKeyAlgorithm == "RSA" && obj.certificateKeyBits > 0 && obj.certificateKeyBits < 2048)
  || obj.certificateSignature matches "(?i)(MD2|MD5|SHA1)"
  || obj.certificateExpired
)
```

**Correction** (effort 4) : Renouveler le certificat de l'autorité avec une nouvelle clé RSA 3072 bits ou plus (ou ECDSA P-256+) et une signature SHA-256, puis publier le nouveau certificat dans NTAuth et les magasins de confiance.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
<#
.SYNOPSIS
    RMP-PKI-008 - Affiche les caractéristiques du certificat de l'autorité locale.
.DESCRIPTION
    Lecture seule, à exécuter sur le serveur de l'autorité. Le renouvellement
    avec une nouvelle clé se fait ensuite par :
        certutil -renewCert ReuseKeys:false
    après avoir réglé CNGHashAlgorithm=SHA256 et la taille de clé dans
    CAPolicy.inf, puis redémarrage du service certsvc.
#>
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$cfg = 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
$ca = (Get-ItemProperty -Path $cfg).Active
$csp = Get-ItemProperty -Path "$cfg\$ca\CSP"
[pscustomobject]@{ Autorite = $ca; Hash = $csp.CNGHashAlgorithm; Fournisseur = $csp.Provider }
Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' -and $_.CertificateAuthority } } |
    Select-Object Subject, NotAfter, @{ n = 'Signature'; e = { $_.SignatureAlgorithm.FriendlyName } }, @{ n = 'Cle'; e = { $_.PublicKey.Key.KeySize } }
```

</details>

### RMP-PKI-009

**ESC6 : l'autorité accepte un nom alternatif (SAN) fourni dans la requête**

*ESC6: CA accepts a subject alternative name supplied in the request*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 6 |
| Statut | stable (révision 2) |
| Collection | `cert_authorities` |
| Sources requises | `ldap`, `ldap_adcs`, `rpc_registry` |
| Références | MITRE ATT&CK T1649 |

Le drapeau EDITF_ATTRIBUTESUBJECTALTNAME2 est actif sur une autorité qui émet sans approbation et où tous les utilisateurs peuvent s'inscrire : tout demandeur peut ajouter un SAN arbitraire (par exemple le UPN d'un administrateur) dans les attributs de sa requête, pour n'importe quel modèle d'authentification publié. Depuis les correctifs de mai 2022, l'usurpation exige en plus un mappage de certificat faible ou l'absence de l'extension de sécurité (ESC9, ESC16), mais le drapeau reste à proscrire.

Condition :

```
obj.registryRead && obj.userSpecifiedSan && obj.autoIssue && len(obj.lowPrivEnrollers) > 0
```

**Correction** (effort 1) : Retirer le drapeau EDITF_ATTRIBUTESUBJECTALTNAME2 du module de stratégie puis redémarrer le service de l'autorité. Vérifier auparavant qu'aucune application ne dépend des SAN fournis dans la requête (les modèles qui en ont besoin doivent utiliser « fourni dans la requête » et une approbation).

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
<#
.SYNOPSIS
    RMP-PKI-009 - Retire EDITF_ATTRIBUTESUBJECTALTNAME2 d'une autorité.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. Retire le drapeau EDITF_ATTRIBUTESUBJECTALTNAME2 du module de stratégie actif.
    La valeur actuelle est sauvegardée avant la modification, puis le
    service de l'autorité (certsvc) est redémarré pour l'appliquer.
.EXAMPLE
    .\RMP-PKI-009.ps1 -CAHost 'ca01.corp.local' -CAName 'CORP-CA' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $CAHost,
    [Parameter(Mandatory = $true)] [string] $CAName,
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$config = "$CAHost\$CAName"
$current = & certutil.exe -config $config -getreg policy\EditFlags
if ($LASTEXITCODE -ne 0) { throw "Lecture impossible (policy\EditFlags) : $current" }
$current
if (-not $Apply) {
    Write-Host "Simulation : relancer avec -Apply pour exécuter : certutil -config `"$config`" -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2"
    return
}
$backup = Join-Path $BackupDirectory ("RMP-PKI-009-$CAName-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.txt')
$current | Set-Content -Path $backup -Encoding UTF8
Write-Host "Sauvegarde : $backup"
if ($PSCmdlet.ShouldProcess($config, "policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2")) {
    & certutil.exe -config $config -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2
    if ($LASTEXITCODE -ne 0) { throw "certutil -setreg a échoué" }
    Get-Service -ComputerName $CAHost -Name certsvc | Restart-Service -Force
    Write-Host "Valeur modifiée et service certsvc redémarré sur $CAHost."
}
```

</details>

### RMP-PKI-012

**ESC16 : extension de sécurité désactivée sur l'autorité**

*ESC16: security extension disabled on the CA*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 6 |
| Statut | stable (révision 2) |
| Collection | `cert_authorities` |
| Sources requises | `ldap`, `ldap_adcs`, `rpc_registry` |
| Références | MITRE ATT&CK T1649 |

L'autorité n'ajoute plus l'extension de sécurité 1.3.6.1.4.1.311.25.2 (SID du demandeur) à aucun certificat : le mappage fort des certificats est inopérant pour toute l'autorité, comme si tous ses modèles relevaient d'ESC9. Un attaquant qui peut modifier le UPN d'un compte peut obtenir un certificat valable pour un autre compte.

Condition :

```
obj.registryRead && obj.securityExtensionDisabled && obj.autoIssue && len(obj.lowPrivEnrollers) > 0
```

**Correction** (effort 1) : Retirer l'OID 1.3.6.1.4.1.311.25.2 de DisableExtensionList du module de stratégie puis redémarrer le service de l'autorité.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
<#
.SYNOPSIS
    RMP-PKI-012 - Réactive l'extension de sécurité sur une autorité.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. Retire l'OID 1.3.6.1.4.1.311.25.2 de DisableExtensionList.
    La valeur actuelle est sauvegardée avant la modification, puis le
    service de l'autorité (certsvc) est redémarré pour l'appliquer.
.EXAMPLE
    .\RMP-PKI-012.ps1 -CAHost 'ca01.corp.local' -CAName 'CORP-CA' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $CAHost,
    [Parameter(Mandatory = $true)] [string] $CAName,
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$config = "$CAHost\$CAName"
$current = & certutil.exe -config $config -getreg policy\DisableExtensionList
if ($LASTEXITCODE -ne 0) { throw "Lecture impossible (policy\DisableExtensionList) : $current" }
$current
if (-not $Apply) {
    Write-Host "Simulation : relancer avec -Apply pour exécuter : certutil -config `"$config`" -setreg policy\DisableExtensionList -1.3.6.1.4.1.311.25.2"
    return
}
$backup = Join-Path $BackupDirectory ("RMP-PKI-012-$CAName-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.txt')
$current | Set-Content -Path $backup -Encoding UTF8
Write-Host "Sauvegarde : $backup"
if ($PSCmdlet.ShouldProcess($config, "policy\DisableExtensionList -1.3.6.1.4.1.311.25.2")) {
    & certutil.exe -config $config -setreg policy\DisableExtensionList -1.3.6.1.4.1.311.25.2
    if ($LASTEXITCODE -ne 0) { throw "certutil -setreg a échoué" }
    Get-Service -ComputerName $CAHost -Name certsvc | Restart-Service -Force
    Write-Host "Valeur modifiée et service certsvc redémarré sur $CAHost."
}
```

</details>

### RMP-PKI-014

**ESC8 : inscription web AD CS en HTTPS sans protection étendue (EPA)**

*ESC8: AD CS web enrollment over HTTPS without Extended Protection (EPA)*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 6 |
| Statut | stable (révision 2) |
| Collection | `web_enrollment` |
| Sources requises | `ldap`, `ldap_adcs`, `http_ca` |
| Références | MITRE ATT&CK T1649, T1557.001 ; <https://support.microsoft.com/help/5005413> |

Un point d'inscription web AD CS en HTTPS demande une authentification Windows qui accepte NTLM, mais n'exige pas la protection étendue (EPA, liaison de canal) : pendant la collecte, une requête authentifiée sans liaison de canal a été acceptée comme celle qui en portait une. Une authentification NTLM d'un contrôleur de domaine, obtenue par coercition, peut alors être relayée vers ce point dans une nouvelle session TLS et donner un certificat au nom du DC. Le test n'est fait que sous Windows avec --auth sspi, avec un jeton Kerberos de la session courante, et seulement si le certificat du serveur est valide ; sinon le point est classé « EPA inconnue » et n'apparaît pas ici (voir rempart inspect).

Portée (objets examinés) :

```
obj.https
```

Condition :

```
obj.relayableHttps
```

**Correction** (effort 1) : Exiger la protection étendue (tokenChecking = Require) sur les applications d'inscription web en HTTPS, et pour un CES régler aussi extendedProtectionPolicy sur Always dans son web.config (KB5005413).

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PKI-014 - ESC8 : inscription web AD CS relayable (IIS).
.DESCRIPTION
    Sur chaque serveur d'autorité d'entreprise (et les hôtes passés par
    -ComputerName, pour les services CES), liste par PowerShell à distance
    (WinRM) les applications IIS d'inscription (CertSrv, *_CES_*) avec :
    exigence de SSL (system.webServer/security/access, sslFlags), protection
    étendue (windowsAuthentication/extendedProtection, tokenChecking) et
    fournisseurs d'authentification Windows (NTLM ou seulement Kerberos).
    Par défaut, simulation seulement. Avec -Apply, sauvegarde la
    configuration IIS (Backup-WebConfiguration) puis, pour chaque application
    non conforme, exige SSL (sslFlags = Ssl) et la protection étendue
    (tokenChecking = Require), conformément à KB5005413. Pour un CES, régler
    aussi extendedProtectionPolicy policyEnforcement="Always" dans le
    web.config de l'application (non modifié par ce script).
    Les clients qui utilisent l'inscription web en HTTP, ou sans liaison de
    canal, devront passer en HTTPS. Si l'inscription web ne sert pas, la
    désinstaller (Uninstall-AdcsWebEnrollment) supprime le risque.
.EXAMPLE
    .\RMP-PKI-014.ps1
.EXAMPLE
    .\RMP-PKI-014.ps1 -Apply
#>
[CmdletBinding()]
param(
    [string] $Domain = $env:USERDNSDOMAIN,
    [string[]] $ComputerName = @(),
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$config = (Get-ADRootDSE -Server $Domain).configurationNamingContext
$hosts = @(Get-ADObject -Server $Domain -SearchBase "CN=Enrollment Services,CN=Public Key Services,CN=Services,$config" `
    -LDAPFilter '(objectClass=pKIEnrollmentService)' -Properties dNSHostName | ForEach-Object { $_.dNSHostName }) + $ComputerName |
    Where-Object { $_ } | Sort-Object -Unique
$probe = {
    param([bool] $Apply)
    if (-not (Get-Module -ListAvailable WebAdministration)) { return }
    Import-Module WebAdministration
    $apps = Get-WebApplication | Where-Object { $_.path -match '^/(CertSrv|.*_CES_.*)$' }
    if ($Apply -and $apps) { Backup-WebConfiguration -Name ('rempart-RMP-PKI-014-' + (Get-Date -Format 'yyyyMMdd-HHmmss')) | Out-Null }
    foreach ($a in $apps) {
        $loc = $a.GetParentElement().Attributes['name'].Value + $a.path
        $ssl = (Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $loc -Filter 'system.webServer/security/access' -Name sslFlags)
        $wa = 'system.webServer/security/authentication/windowsAuthentication'
        $epa = (Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $loc -Filter "$wa/extendedProtection" -Name tokenChecking)
        $prov = @(Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $loc -Filter "$wa/providers" -Name Collection | ForEach-Object { $_.value })
        $sslOk = "$ssl" -match 'Ssl'
        $epaOk = "$epa" -eq 'Require'
        if ($Apply -and -not ($sslOk -and $epaOk)) {
            Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $loc -Filter 'system.webServer/security/access' -Name sslFlags -Value 'Ssl'
            Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $loc -Filter "$wa/extendedProtection" -Name tokenChecking -Value 'Require'
        }
        [pscustomobject]@{ Serveur = $env:COMPUTERNAME; Application = $loc; SSLExige = $sslOk; EPA = "$epa"; Fournisseurs = ($prov -join ', '); Conforme = ($sslOk -and $epaOk) }
    }
}
$bad = 0
foreach ($h in $hosts) {
    try {
        $rows = Invoke-Command -ComputerName $h -ScriptBlock $probe -ArgumentList ([bool]$Apply)
    } catch { Write-Warning "$h : WinRM ou IIS illisible ($($_.Exception.Message))"; continue }
    foreach ($r in $rows) { if (-not $r.Conforme) { $bad++ }; $r | Select-Object Serveur, Application, SSLExige, EPA, Fournisseurs, Conforme }
}
if (-not $Apply) {
    Write-Host "Simulation : $bad application(s) d'inscription web non conforme(s). Relancer avec -Apply pour exiger SSL et la protection étendue (sauvegarde IIS faite avant)."
} else {
    Write-Host "Configuration IIS modifiée ($bad application(s)) ; sauvegarde rempart-RMP-PKI-014-* (Restore-WebConfiguration pour revenir en arrière)."
}
```

</details>

### RMP-PKI-015

**Liste de révocation de base expirée, non republiée à temps ou expirant dans moins de 48 heures**

*Base CRL expired, overdue for publication or expiring within 48 hours*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 3 |
| Poids | 5 |
| Statut | stable (révision 1) |
| Collection | `crls` |
| Sources requises | `ldap`, `ldap_adcs`, `ldap_cdp` |
| Références | MITRE ATT&CK T1649 ; <https://learn.microsoft.com/windows-server/networking/core-network-guide/cncg/server-certs/configure-the-cdp-and-aia-extensions-on-ca1> |

Chaque autorité active publie sa CRL de base dans l'annuaire (CN=CDP,CN=Public Key Services) et, souvent, sur un point HTTP interne. Quand cette CRL expire, toute vérification de révocation d'un certificat de la chaîne échoue : ouverture de session par carte à puce et PKINIT, LDAPS avec authentification client, 802.1X, VPN et signature de code sont refusés (échec fermé), ou acceptent des certificats révoqués (échec ouvert). En environnement isolé, l'AC racine hors ligne n'a aucun mécanisme automatique : sa CRL doit être re-signée et republiée à la main. La règle signale une CRL de base expirée, une CRL dont la date « Next CRL Publish » (1.3.6.1.4.1.311.21.4) est dépassée alors qu'elle est encore valide (l'AC aurait dû publier), ou, sans cette extension, une CRL qui expire dans moins de 48 heures. Les dates sont comparées à l'heure de la collecte, pour qu'une analyse différée hors ligne donne le même résultat.

Condition :

```
obj.kind == "base" && obj.parsed && obj.issuerActive
&& (obj.expired || obj.publishOverdue || (!obj.hasNextPublish && obj.hoursRemaining < 48))
```

**Correction** (effort 2) : Autorité en ligne : vérifier le service certsvc et l'accès en écriture aux emplacements de publication, puis publier une nouvelle CRL (certutil -CRL). Racine hors ligne : re-signer la CRL sur la racine (certutil -CRL), la transporter par le circuit d'échange validé, la publier dans l'annuaire (certutil -dspublish) et sur chaque CDP HTTP. Planifier la re-signature avant la date « Next CRL Publish » et allonger le chevauchement (CRLOverlapPeriod) si le circuit d'échange est lent.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PKI-015 - Diagnostic des CRL publiées dans l'annuaire et republication.
.DESCRIPTION
    Sans paramètre : lecture seule. Lit chaque objet cRLDistributionPoint de
    CN=CDP,CN=Public Key Services et affiche ThisUpdate / NextUpdate de la CRL
    de base (décodage DER, indépendant de la langue de certutil).
    -CAHost/-CAName : demande à l'autorité en ligne de publier une nouvelle CRL.
    -CrlFile        : publie dans l'annuaire une CRL re-signée sur la racine hors
                      ligne (certutil -dspublish). L'objet existant est sauvegardé.
    Simulation par défaut (équivalent de -WhatIf) ; -Apply pour exécuter.
.EXAMPLE
    .\RMP-PKI-015.ps1
    .\RMP-PKI-015.ps1 -CAHost 'ca01.corp.local' -CAName 'CORP-SUBCA' -Apply
    .\RMP-PKI-015.ps1 -CrlFile 'E:\transfert\CORP-ROOT.crl' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string] $CAHost,
    [string] $CAName,
    [string] $CrlFile,
    [int] $WarningHours = 48,
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true }

# Lit l'en-tête DER à $pos : renvoie l'étiquette, la longueur et la position du contenu.
function Read-Der([byte[]] $b, [int] $pos) {
    $tag = $b[$pos]; $len = [int]$b[$pos + 1]; $off = $pos + 2
    if ($len -band 0x80) {
        $n = $len -band 0x7F; $len = 0
        for ($i = 0; $i -lt $n; $i++) { $len = ($len -shl 8) -bor $b[$off + $i] }
        $off += $n
    }
    [pscustomobject]@{ Tag = $tag; Length = $len; Content = $off; Next = $off + $len }
}
function Read-DerTime([byte[]] $b, $h) {
    $s = [Text.Encoding]::ASCII.GetString($b, $h.Content, $h.Length)
    $fmt = if ($h.Tag -eq 0x17) { 'yyMMddHHmmssZ' } else { 'yyyyMMddHHmmssZ' }
    [datetime]::ParseExact($s, $fmt, [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal)
}
# CertificateList ::= SEQUENCE { tbsCertList SEQUENCE { version?, signature, issuer, thisUpdate, nextUpdate?, ... } }
function Get-CrlDates([byte[]] $b) {
    $outer = Read-Der $b 0
    $tbs = Read-Der $b $outer.Content
    $h = Read-Der $b $tbs.Content
    if ($h.Tag -eq 0x02) { $h = Read-Der $b $h.Next }   # version
    $h = Read-Der $b $h.Next                             # signature -> issuer
    $this = Read-Der $b $h.Next
    $next = Read-Der $b $this.Next
    [pscustomobject]@{
        ThisUpdate = Read-DerTime $b $this
        NextUpdate = if ($next.Tag -in 0x17, 0x18) { Read-DerTime $b $next } else { $null }
    }
}

$config = (Get-ADRootDSE).configurationNamingContext
$cdp = "CN=CDP,CN=Public Key Services,CN=Services,$config"
$now = (Get-Date).ToUniversalTime()
Get-ADObject -SearchBase $cdp -LDAPFilter '(objectClass=cRLDistributionPoint)' -Properties certificateRevocationList |
    Where-Object { $_.certificateRevocationList } | ForEach-Object {
        $d = Get-CrlDates ([byte[]]$_.certificateRevocationList)
        $left = if ($d.NextUpdate) { [int][math]::Floor(($d.NextUpdate - $now).TotalHours) } else { $null }
        [pscustomobject]@{
            Object     = $_.DistinguishedName
            ThisUpdate = $d.ThisUpdate
            NextUpdate = $d.NextUpdate
            HoursLeft  = $left
            Status     = if ($null -eq $left) { 'sans NextUpdate' } elseif ($left -lt 0) { 'EXPIRÉE' } elseif ($left -lt $WarningHours) { 'À REPUBLIER' } else { 'OK' }
        }
    } | Sort-Object HoursLeft | Format-Table -AutoSize

if ($CAHost -and $CAName) {
    $cfg = "$CAHost\$CAName"
    if ($PSCmdlet.ShouldProcess($cfg, 'certutil -CRL (publication d''une nouvelle CRL de base)')) {
        & certutil.exe -config $cfg -CRL
        if ($LASTEXITCODE -ne 0) { throw "certutil -CRL a échoué sur $cfg" }
        Write-Host "Nouvelle CRL publiée par $cfg. Vérifier aussi la copie vers les CDP HTTP."
    }
}
if ($CrlFile) {
    if (-not (Test-Path -LiteralPath $CrlFile)) { throw "Fichier introuvable : $CrlFile" }
    $backup = Join-Path $BackupDirectory ("RMP-PKI-015-CDP-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.xml')
    Get-ADObject -SearchBase $cdp -LDAPFilter '(objectClass=cRLDistributionPoint)' -Properties certificateRevocationList, deltaRevocationList |
        Export-Clixml -Path $backup -WhatIf:$false
    Write-Host "Sauvegarde des objets CDP : $backup"
    if ($PSCmdlet.ShouldProcess($CrlFile, 'certutil -dspublish -f (publication dans l''annuaire)')) {
        & certutil.exe -dspublish -f $CrlFile
        if ($LASTEXITCODE -ne 0) { throw "certutil -dspublish a échoué pour $CrlFile" }
        Write-Host "CRL publiée dans l'annuaire. La copier aussi sur chaque CDP HTTP interne."
    }
}
```

</details>

### RMP-PKI-023

**Mappage fort des certificats (KB5014754) non appliqué par un contrôleur de domaine**

*Strong certificate mapping (KB5014754) not enforced by a domain controller*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 6 |
| Statut | stable (révision 2) |
| Collection | `dc_hardening` |
| Sources requises | `ldap`, `rpc_dc_registry` |
| Références | MITRE ATT&CK T1649, T1558 ; <https://support.microsoft.com/kb/5014754> |

En mode compatibilité (StrongCertificateBindingEnforcement à 1) ou désactivé (0), le KDC accepte encore pour l'authentification par certificat (PKINIT) un certificat sans l'extension de sécurité portant le SID du compte ni mappage explicite fort : il le rattache au compte par son UPN ou son nom DNS. Un attaquant qui peut modifier l'UPN ou le dNSHostName d'un compte, puis obtenir un certificat à ce nom, s'authentifie alors comme un autre compte, jusqu'au Tier 0 (Certifried CVE-2022-26923, ESC9, ESC10 cas 1, ESC16). Les mises à jour de février 2025 passent en application complète les DC sans la valeur ; celles de septembre 2025 suppriment la valeur et imposent l'application complète. Le mode effectif est calculé à partir de la valeur et du niveau de mise à jour (build et UBR) lus dans le registre de chaque DC ; un DC dont le registre n'a pas pu être lu et dont le mode ne peut pas être déduit n'est pas retenu.

Condition :

```
obj.strongMapping == "compatibility" || obj.strongMapping == "disabled"
```

**Correction** (effort 3) : Installer sur chaque contrôleur de domaine la mise à jour cumulative de septembre 2025 ou une plus récente : l'application complète est alors imposée. À défaut, relever d'abord les événements Kdcsvc 39, 40 et 41 du journal Système (certificats sans mappage fort), faire réémettre les certificats concernés par des modèles qui portent l'extension de sécurité (ou ajouter un mappage explicite fort dans altSecurityIdentities), puis régler StrongCertificateBindingEnforcement à 2 dans la GPO des contrôleurs de domaine.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory, GroupPolicy
<#
.SYNOPSIS
    RMP-PKI-023 - Mappage fort des certificats sur les contrôleurs de domaine (KB5014754).
.DESCRIPTION
    Lit sur chaque contrôleur de domaine (registre à distance) la valeur
    HKLM\SYSTEM\CurrentControlSet\Services\Kdc\StrongCertificateBindingEnforcement,
    le build et l'UBR de Windows, puis compte les événements Kdcsvc 39, 40
    et 41 des 30 derniers jours (journal Système) : chacun est une
    authentification par certificat qui échouera en application complète.
    Par défaut, diagnostic seulement. Avec -Apply, sauvegarde la GPO
    indiquée (Backup-GPO) puis y écrit la valeur 2 (Set-GPRegistryValue).
    Ne pas appliquer tant que des événements 39, 40 ou 41 subsistent.
.EXAMPLE
    .\RMP-PKI-023.ps1
.EXAMPLE
    .\RMP-PKI-023.ps1 -GpoName 'Default Domain Controllers Policy' -Apply
#>
[CmdletBinding()]
param(
    [string] $Domain = $env:USERDNSDOMAIN,
    [string] $GpoName = 'Default Domain Controllers Policy',
    [int] $Days = 30,
    [switch] $Apply,
    [string] $BackupDirectory = (Join-Path $env:TEMP 'RMP-PKI-023')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$key = 'SYSTEM\CurrentControlSet\Services\Kdc'
$name = 'StrongCertificateBindingEnforcement'
$events = 0
foreach ($dc in Get-ADDomainController -Filter * -Server $Domain) {
    try {
        $hklm = [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey('LocalMachine', $dc.HostName)
        $k = $hklm.OpenSubKey($key)
        $v = if ($k) { $k.GetValue($name) } else { $null }
        $cv = $hklm.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion')
        $build = '{0}.{1}' -f $cv.GetValue('CurrentBuildNumber'), $cv.GetValue('UBR')
        $hklm.Close()
    } catch { Write-Warning "$($dc.HostName) : registre illisible ($($_.Exception.Message))"; continue }
    $n = 0
    try {
        $n = @(Get-WinEvent -ComputerName $dc.HostName -FilterHashtable @{ LogName = 'System'; ProviderName = 'Kdcsvc'; Id = 39, 40, 41; StartTime = (Get-Date).AddDays(-$Days) } -ErrorAction Stop).Count
    } catch [System.Exception] {
        if ($_.Exception.Message -notmatch 'No events|Aucun événement') { Write-Warning "$($dc.HostName) : journal illisible ($($_.Exception.Message))" }
    }
    $events += $n
    [pscustomobject]@{
        DC = $dc.HostName
        Version = $build
        StrongCertificateBindingEnforcement = if ($null -eq $v) { 'absente' } else { $v }
        'Événements 39/40/41' = $n
    }
}
if (-not $Apply) {
    Write-Host "Diagnostic seulement. $events événement(s) Kdcsvc 39/40/41 sur $Days jour(s). Relancer avec -Apply pour écrire $name = 2 dans la GPO « $GpoName »."
    return
}
if ($events -gt 0) {
    Write-Warning "$events événement(s) 39/40/41 : des certificats sans mappage fort sont encore utilisés. Corriger d'abord ces certificats."
    return
}
$gpo = Get-GPO -Name $GpoName -Domain $Domain
New-Item -ItemType Directory -Path $BackupDirectory -Force | Out-Null
Backup-GPO -Guid $gpo.Id -Domain $Domain -Path $BackupDirectory -Comment 'Avant RMP-PKI-023' | Out-Null
Write-Host "GPO sauvegardée dans $BackupDirectory"
Set-GPRegistryValue -Guid $gpo.Id -Domain $Domain -Key "HKLM\$key" -ValueName $name -Type DWord -Value 2 | Out-Null
Write-Host "$name = 2 écrit dans la GPO « $GpoName » ; appliqué au prochain rafraîchissement (gpupdate /force sur les DC)."
```

</details>

### RMP-PKI-024

**ESC10 : mappage des certificats par UPN accepté par Schannel sur un contrôleur de domaine**

*ESC10: UPN certificate mapping accepted by Schannel on a domain controller*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 3 |
| Poids | 4 |
| Statut | stable (révision 1) |
| Collection | `dc_hardening` |
| Sources requises | `ldap` |
| Références | MITRE ATT&CK T1649 ; <https://support.microsoft.com/kb/5014754> |

La valeur CertificateMappingMethods de Schannel contient le bit 0x4 (UPN) : le contrôleur de domaine rattache un certificat client TLS (LDAPS, StartTLS) au compte dont l'UPN figure dans le certificat, sans mappage fort. Un attaquant qui peut modifier l'UPN d'un compte qu'il contrôle, demander un certificat d'authentification puis rétablir l'UPN, s'authentifie en LDAPS comme le compte visé, par exemple un compte d'ordinateur de DC (ESC10 cas 2), puis s'octroie des droits dans l'annuaire. Valeur par défaut depuis les mises à jour de mai 2022 : 0x18 (S4U2Self seul). Valeur lue dans le registre de chaque DC sous Windows avec --auth sspi, sinon déduite des GPO qui s'appliquent au DC, à défaut la valeur par défaut.

Condition :

```
obj.schannelUpnMapping
```

**Correction** (effort 2) : Retirer la valeur CertificateMappingMethods de la GPO ou du registre des contrôleurs de domaine (défaut 0x18), ou la régler sans le bit 0x4 ; vérifier au préalable qu'aucune application n'authentifie ses clients LDAPS par certificat mappé sur l'UPN (événement Schannel 36880 et journaux applicatifs), et lui fournir un mappage explicite fort sinon.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory, GroupPolicy
<#
.SYNOPSIS
    RMP-PKI-024 - Mappage UPN de Schannel sur les contrôleurs de domaine (ESC10).
.DESCRIPTION
    Lit HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\Schannel\CertificateMappingMethods
    sur chaque contrôleur de domaine (registre à distance) et signale ceux
    dont la valeur contient le bit 0x4 (UPN). Par défaut, simulation
    seulement. Avec -Apply, sauvegarde la GPO indiquée (Backup-GPO) puis y
    écrit la valeur 0x18 (Set-GPRegistryValue) ; une valeur posée
    directement dans le registre d'un DC doit être corrigée sur ce DC.
.EXAMPLE
    .\RMP-PKI-024.ps1
.EXAMPLE
    .\RMP-PKI-024.ps1 -GpoName 'Default Domain Controllers Policy' -Apply
#>
[CmdletBinding()]
param(
    [string] $Domain = $env:USERDNSDOMAIN,
    [string] $GpoName = 'Default Domain Controllers Policy',
    [switch] $Apply,
    [string] $BackupDirectory = (Join-Path $env:TEMP 'RMP-PKI-024')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$key = 'SYSTEM\CurrentControlSet\Control\SecurityProviders\Schannel'
$name = 'CertificateMappingMethods'
$want = 0x18
$bad = 0
foreach ($dc in Get-ADDomainController -Filter * -Server $Domain) {
    try {
        $hklm = [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey('LocalMachine', $dc.HostName)
        $k = $hklm.OpenSubKey($key)
        $v = if ($k) { $k.GetValue($name) } else { $null }
        $hklm.Close()
    } catch { Write-Warning "$($dc.HostName) : registre illisible ($($_.Exception.Message))"; continue }
    $upn = $null -ne $v -and ([int]$v -band 0x4)
    if ($upn) { $bad++ }
    [pscustomobject]@{
        DC = $dc.HostName
        Valeur = if ($null -eq $v) { 'absente (0x18 par défaut)' } else { '0x{0:X}' -f [int]$v }
        'Mappage UPN' = [bool]$upn
    }
}
if ($bad -eq 0) { Write-Host 'Aucun contrôleur de domaine n''accepte le mappage UPN.'; return }
if (-not $Apply) {
    Write-Host "Simulation : $bad DC accepte(nt) le mappage UPN. Relancer avec -Apply pour écrire $name = 0x18 dans la GPO « $GpoName »."
    return
}
$gpo = Get-GPO -Name $GpoName -Domain $Domain
New-Item -ItemType Directory -Path $BackupDirectory -Force | Out-Null
Backup-GPO -Guid $gpo.Id -Domain $Domain -Path $BackupDirectory -Comment 'Avant RMP-PKI-024' | Out-Null
Write-Host "GPO sauvegardée dans $BackupDirectory"
Set-GPRegistryValue -Guid $gpo.Id -Domain $Domain -Key "HKLM\$key" -ValueName $name -Type DWord -Value $want | Out-Null
Write-Host "$name = 0x18 écrit dans la GPO « $GpoName » ; appliqué au prochain rafraîchissement (gpupdate /force sur les DC)."
```

</details>

### RMP-PKI-026

**ESC15 : modèle de schéma v1 à sujet fourni, ouvert à l'inscription**

*ESC15: schema version 1 template with enrollee-supplied subject, open to enrollment (CVE-2024-49019)*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 7 |
| Statut | stable (révision 1) |
| Collection | `cert_templates` |
| Sources requises | `ldap`, `ldap_sd`, `ldap_adcs` |
| Références | MITRE ATT&CK T1649 ; <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-49019> ; <https://docs.specterops.io/ghostpack-docs/Certify.wik-mdx/esc15-ekuwu-application-policy-injection> |

Un modèle de certificat de version de schéma 1, publié, laisse le demandeur fournir le sujet et est ouvert à un principal peu privilégié, sans approbation ni signature d'agent. Sur une autorité sans la mise à jour de novembre 2024 (CVE-2024-49019, « EKUwu »), le demandeur ajoute à sa demande des stratégies d'application (authentification client, agent d'inscription) que le modèle n'autorise pas, et usurpe un autre compte. Rempart ne lit pas le niveau de mise à jour des autorités : le constat porte sur la configuration. Sur des autorités à jour, il reste à corriger ou à accepter par une exception. Les modèles qui permettent déjà l'authentification relèvent d'ESC1 (RMP-PKI-001).

Condition :

```
let authEKUs = [
  "1.3.6.1.5.5.7.3.2",
  "1.3.6.1.5.2.3.4",
  "1.3.6.1.4.1.311.20.2.2",
  "2.5.29.37.0"
];
obj.published
&& obj.schemaVersion == 1
&& hasFlag(obj.certificateNameFlag, 0x1)
&& !hasFlag(obj.enrollmentFlag, 0x2)
&& obj.raSignature == 0
&& len(obj.effectiveEKUs) > 0
&& !intersects(obj.effectiveEKUs, authEKUs)
&& any(obj.enrollmentRights, {
     .principal.lowPrivileged && (.enroll || .autoEnroll || .fullControl)
   })
```

**Correction** (effort 2) : Vérifier que chaque autorité a la mise à jour de novembre 2024 ou une plus récente. Remplacer ensuite le modèle v1 par une copie de version 2 ou plus (dupliquer le modèle) dont le sujet vient de l'annuaire, ou exiger l'approbation d'un gestionnaire, et limiter le droit Enroll à un groupe dédié.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PKI-026 - Exige l'approbation d'un gestionnaire sur un modèle v1 (ESC15).
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier l'annuaire. La valeur
    d'origine est sauvegardée. Les demandes faites avec ce modèle restent
    ensuite en attente jusqu'à leur approbation.
.EXAMPLE
    .\RMP-PKI-026.ps1 -TemplateName WebServerV1 -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $TemplateName,   # attribut cn du modèle
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$PEND_ALL_REQUESTS = 0x00000002
$configNC = (Get-ADRootDSE).configurationNamingContext
$dn = "CN=$TemplateName,CN=Certificate Templates,CN=Public Key Services,CN=Services,$configNC"
[int32] $flag = (Get-ADObject -Identity $dn -Properties 'msPKI-Enrollment-Flag').'msPKI-Enrollment-Flag'
if ($flag -band $PEND_ALL_REQUESTS) { Write-Host 'Approbation déjà exigée.'; return }
$backup = Join-Path $BackupDirectory ("RMP-PKI-026_{0}_{1}.txt" -f $TemplateName, (Get-Date -Format 'yyyyMMdd-HHmmss'))
@("dn=$dn", "msPKI-Enrollment-Flag=$flag") | Set-Content -Path $backup -Encoding UTF8 -WhatIf:$false
Write-Host "Valeur d'origine sauvegardée dans $backup"
if ($PSCmdlet.ShouldProcess($dn, 'Exiger l''approbation d''un gestionnaire de certificats')) {
    Set-ADObject -Identity $dn -Replace @{ 'msPKI-Enrollment-Flag' = ($flag -bor $PEND_ALL_REQUESTS) }
}
```

</details>

### RMP-PKI-027

**Mappage de certificat faible dans altSecurityIdentities (ESC14)**

*Weak explicit certificate mapping in altSecurityIdentities (ESC14)*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `accounts` |
| Sources requises | `ldap_certmap` |
| Références | MITRE ATT&CK T1649 ; <https://support.microsoft.com/help/5014754> ; <https://posts.specterops.io/adcs-esc14-abuse-technique-333a004dc2b9> |

Un compte actif porte dans altSecurityIdentities un mappage explicite faible (émetteur et sujet, sujet seul, émetteur seul ou adresse RFC822). Ces champs se choisissent à la demande d'un certificat : qui obtient un certificat qui les porte peut s'authentifier comme ce compte. L'application complète de KB5014754 refuse ces mappages en Kerberos, mais pas toute authentification par certificat. Limite : Rempart ne vérifie pas qui peut écrire cet attribut.

Condition :

```
obj.enabled && len(obj.weakCertMappings) > 0
```

**Correction** (effort 2) : Remplacer chaque mappage faible par une forme forte (émetteur et numéro de série <SR>, <SKI> ou <SHA1-PUKEY>), ou le supprimer s'il n'est plus utilisé. Restreindre aussi l'écriture de altSecurityIdentities.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
<#
.SYNOPSIS
    RMP-PKI-027 - Retire un mappage de certificat faible.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier l'annuaire. La valeur retirée
    est affichée : la conserver pour le retour arrière
    (Set-ADObject -Add @{altSecurityIdentities='...'}). Un compte qui
    s'authentifie par ce mappage ne le pourra plus : créer d'abord le mappage
    fort.
.EXAMPLE
    .\RMP-PKI-027.ps1 -SamAccountName svc-vpn -Mapping 'X509:<S>CN=svc-vpn' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $SamAccountName,
    [Parameter(Mandatory = $true)] [string] $Mapping,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
Import-Module ActiveDirectory
$o = Get-ADObject -LDAPFilter "(sAMAccountName=$SamAccountName)" -Properties altSecurityIdentities
if (-not $o) { throw "Compte introuvable : $SamAccountName" }
if (@($o.altSecurityIdentities) -notcontains $Mapping) { Write-Host 'Mappage absent : rien à faire.'; return }
if ($PSCmdlet.ShouldProcess($o.DistinguishedName, "Retirer $Mapping")) {
    Set-ADObject -Identity $o -Remove @{ altSecurityIdentities = $Mapping }
    Write-Host "Retiré (retour arrière : valeur ci-dessus) : $Mapping"
}
```

</details>

### RMP-PKI-011

**ESC11 : chiffrement des requêtes RPC non exigé par l'autorité**

*ESC11: CA does not enforce encryption of RPC certificate requests*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 3 |
| Poids | 4 |
| Statut | stable (révision 2) |
| Collection | `cert_authorities` |
| Sources requises | `ldap`, `ldap_adcs`, `rpc_registry` |
| Références | MITRE ATT&CK T1649 |

Le drapeau IF_ENFORCEENCRYPTICERTREQUEST est absent : l'autorité accepte des requêtes non chiffrées sur l'interface RPC ICertPassage. Un attaquant peut alors relayer une authentification NTLM (contrainte depuis un contrôleur de domaine, par exemple) vers l'autorité et obtenir un certificat au nom de la victime.

Condition :

```
obj.registryRead && !obj.enforceEncryptRequest && obj.autoIssue
```

**Correction** (effort 1) : Activer IF_ENFORCEENCRYPTICERTREQUEST sur l'autorité puis redémarrer son service. Les clients Windows XP et Windows Server 2003 ne pourront plus soumettre de requêtes.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
<#
.SYNOPSIS
    RMP-PKI-011 - Exige le chiffrement des requêtes RPC sur une autorité.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. Ajoute le drapeau IF_ENFORCEENCRYPTICERTREQUEST.
    La valeur actuelle est sauvegardée avant la modification, puis le
    service de l'autorité (certsvc) est redémarré pour l'appliquer.
.EXAMPLE
    .\RMP-PKI-011.ps1 -CAHost 'ca01.corp.local' -CAName 'CORP-CA' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $CAHost,
    [Parameter(Mandatory = $true)] [string] $CAName,
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$config = "$CAHost\$CAName"
$current = & certutil.exe -config $config -getreg CA\InterfaceFlags
if ($LASTEXITCODE -ne 0) { throw "Lecture impossible (CA\InterfaceFlags) : $current" }
$current
if (-not $Apply) {
    Write-Host "Simulation : relancer avec -Apply pour exécuter : certutil -config `"$config`" -setreg CA\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST"
    return
}
$backup = Join-Path $BackupDirectory ("RMP-PKI-011-$CAName-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.txt')
$current | Set-Content -Path $backup -Encoding UTF8
Write-Host "Sauvegarde : $backup"
if ($PSCmdlet.ShouldProcess($config, "CA\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST")) {
    & certutil.exe -config $config -setreg CA\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST
    if ($LASTEXITCODE -ne 0) { throw "certutil -setreg a échoué" }
    Get-Service -ComputerName $CAHost -Name certsvc | Restart-Service -Force
    Write-Host "Valeur modifiée et service certsvc redémarré sur $CAHost."
}
```

</details>

### RMP-PKI-016

**Point de distribution HTTP des CRL injoignable, invalide ou en retard sur l'annuaire**

*HTTP CRL distribution point unreachable, invalid or behind Active Directory*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 3 |
| Poids | 4 |
| Statut | stable (révision 1) |
| Collection | `pki_endpoints` |
| Sources requises | `ldap`, `ldap_adcs`, `http_pki` |
| Références | MITRE ATT&CK T1649 ; <https://learn.microsoft.com/windows-server/networking/core-network-guide/cncg/server-certs/configure-the-cdp-and-aia-extensions-on-ca1> |

Les certificats émis portent les URL de leurs points de distribution de CRL (CDP). Les postes hors domaine, les équipements réseau (802.1X, VPN) et les serveurs qui ne consultent pas l'annuaire suivent l'URL HTTP : si elle ne répond pas, sert un fichier illisible ou une CRL plus ancienne que celle publiée dans l'annuaire, la vérification de révocation échoue (refus d'accès) ou s'appuie sur une liste périmée qui ignore les dernières révocations. En environnement isolé, la copie HTTP est souvent alimentée à la main ou par une tâche planifiée qui s'arrête sans bruit. Les URL viennent des certificats d'autorité de l'annuaire et du registre des autorités d'entreprise (CRLPublicationURLs, drapeau « inclure dans le CDP des certificats émis »). La fraîcheur de la CRL servie relève de RMP-PKI-015.

Condition :

```
obj.kind == "cdp" && (!obj.contentOk || obj.olderThanLdap)
```

**Correction** (effort 2) : Rétablir le serveur web des CDP (service, pare-feu, nom DNS), puis copier la dernière CRL de base et la dernière delta depuis le dossier CertEnroll de l'autorité, ou depuis le support de transfert pour une racine hors ligne. Automatiser la copie (emplacement de publication « file:// » vers le dossier du site web, ou tâche planifiée après chaque publication) et superviser l'URL. Autoriser le double échappement sur le site IIS si les CRL delta (« + » dans le nom) répondent 404.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
<#
.SYNOPSIS
    RMP-PKI-016 - Teste les CDP HTTP et republie la CRL d'une autorité.
.DESCRIPTION
    Lecture seule par défaut : télécharge chaque URL (-Url, ou les URL CDP
    du certificat -CertificateFile) et affiche le code HTTP, le numéro et
    les dates de la CRL (lignes de certutil -dump, en français ou en anglais).
    -SourceCrl et -TargetPath : copie la CRL (et sa delta « + » si elle
    existe) vers le dossier du site web, après sauvegarde de la copie en
    place. Simulation par défaut (équivalent de -WhatIf) ; -Apply pour copier.
.EXAMPLE
    .\RMP-PKI-016.ps1 -Url 'http://pki.corp.local/CertEnroll/CORP-SUBCA.crl'
    .\RMP-PKI-016.ps1 -SourceCrl 'C:\Windows\System32\CertSrv\CertEnroll\CORP-SUBCA.crl' -TargetPath '\\web01\pki$\CertEnroll' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [string[]] $Url,
    [string] $CertificateFile,
    [string] $SourceCrl,
    [string] $TargetPath,
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true }

if ($CertificateFile) {
    $c = [Security.Cryptography.X509Certificates.X509Certificate2]::new($CertificateFile)
    $ext = $c.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.31' }
    if ($ext) {
        $Url += [regex]::Matches($ext.Format($false), 'https?://[^\s,]+') | ForEach-Object Value
    }
}
foreach ($u in ($Url | Select-Object -Unique)) {
    $tmp = Join-Path $env:TEMP ('RMP-PKI-016-' + [guid]::NewGuid() + '.crl')
    try {
        $r = Invoke-WebRequest -Uri $u -UseBasicParsing -OutFile $tmp -PassThru -TimeoutSec 10 -ErrorAction Stop
        Write-Host "$u : HTTP $($r.StatusCode), $((Get-Item $tmp).Length) octets"
        & certutil.exe -dump $tmp | Select-String -Pattern 'CRL Number|Numéro de la liste|NextUpdate|ThisUpdate|Next CRL Publish' | ForEach-Object { '    ' + $_.Line.Trim() }
    } catch {
        Write-Warning "$u : $($_.Exception.Message)"
    } finally {
        Remove-Item $tmp -ErrorAction SilentlyContinue -WhatIf:$false
    }
}

if ($SourceCrl -and $TargetPath) {
    $files = @(Get-Item -LiteralPath $SourceCrl)
    $delta = $SourceCrl -replace '\.crl$', '+.crl'
    if (Test-Path -LiteralPath $delta) { $files += Get-Item -LiteralPath $delta }
    foreach ($f in $files) {
        $dest = Join-Path $TargetPath $f.Name
        if ((Test-Path -LiteralPath $dest) -and $Apply) {
            $backup = Join-Path $BackupDirectory ("RMP-PKI-016-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + $f.Name)
            Copy-Item -LiteralPath $dest -Destination $backup -WhatIf:$false
            Write-Host "Sauvegarde : $backup"
        }
        if ($PSCmdlet.ShouldProcess($dest, "Copie de $($f.FullName)")) {
            Copy-Item -LiteralPath $f.FullName -Destination $dest -Force
            Write-Host "$($f.Name) copiée vers $TargetPath."
        }
    }
}
```

</details>

### RMP-PKI-018

**Certificat expiré ou d'une autorité hors service d'inscription dans NTAuthCertificates**

*Expired certificate or certificate of a CA without an enrollment service in NTAuthCertificates*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 3 |
| Poids | 4 |
| Statut | stable (révision 1) |
| Collection | `ntauth_certificates` |
| Sources requises | `ldap`, `ldap_adcs` |
| Références | MITRE ATT&CK T1649, T1556 ; <https://learn.microsoft.com/troubleshoot/windows-server/certificates-and-public-key-infrastructure-pki/import-third-party-ca-to-enterprise-ntauth-store> |

Les contrôleurs de domaine n'acceptent l'ouverture de session par certificat (carte à puce, PKINIT, Schannel) que pour des certificats émis par une autorité dont le certificat figure dans NTAuthCertificates. Ce magasin est donc une liste de confiance du Tier 0 : une autorité qui y figure sans être une autorité d'entreprise de la forêt (autorité tierce, ancienne PKI, racine ou autorité ajoutée par un attaquant pour une persistance de type « Golden Certificate ») peut émettre un certificat d'ouverture de session pour n'importe quel compte. Un certificat expiré n'y sert plus à rien et masque la liste réelle. Une autorité d'entreprise est reconnue par son certificat actuel ou par un ancien certificat de même sujet publié sous CN=AIA (renouvellement de clé).

Condition :

```
obj.expired || obj.enterpriseCa == ""
```

**Correction** (effort 2) : Lister NTAuthCertificates (certutil -viewstore -enterprise NTAuth), sauvegarder le magasin, puis retirer les certificats expirés et ceux des autorités qui n'ont pas à émettre de certificats d'ouverture de session (certutil -viewdelstore). Documenter chaque autorité tierce conservée. Une suppression erronée bloque l'ouverture de session par carte à puce des comptes concernés : opérer hors période critique, après accord du RSSI.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PKI-018 - Revue et nettoyage de NTAuthCertificates.
.DESCRIPTION
    Sans paramètre : lecture seule. Liste chaque certificat de
    NTAuthCertificates avec son sujet, son empreinte, sa date de fin et
    l'autorité d'entreprise correspondante.
    -Thumbprint : retire ces certificats du magasin (cACertificate de
    CN=NTAuthCertificates) après sauvegarde de toutes ses valeurs dans un
    fichier .xml et de chaque certificat retiré en .cer.
    Simulation par défaut (équivalent de -WhatIf) ; -Apply pour modifier.
.EXAMPLE
    .\RMP-PKI-018.ps1
    .\RMP-PKI-018.ps1 -Thumbprint 0A1B2C... -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string[]] $Thumbprint,
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true }

$config = (Get-ADRootDSE).configurationNamingContext
$pks = "CN=Public Key Services,CN=Services,$config"
$ntauthDn = "CN=NTAuthCertificates,$pks"
$enterprise = @{}
Get-ADObject -SearchBase "CN=Enrollment Services,$pks" -LDAPFilter '(objectClass=pKIEnrollmentService)' -Properties cACertificate, cn |
    ForEach-Object {
        foreach ($raw in $_.cACertificate) {
            $c = [Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$raw)
            $enterprise[$c.Thumbprint] = $_.cn
            $enterprise['S:' + $c.Subject] = $_.cn
        }
    }
$aia = @{}
Get-ADObject -SearchBase "CN=AIA,$pks" -LDAPFilter '(objectClass=certificationAuthority)' -Properties cACertificate |
    ForEach-Object {
        foreach ($raw in $_.cACertificate) {
            $c = [Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$raw)
            $aia[$c.Thumbprint] = $c.Subject
        }
    }

$store = Get-ADObject -Identity $ntauthDn -Properties cACertificate
$now = Get-Date
$rows = foreach ($raw in $store.cACertificate) {
    $c = [Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$raw)
    $ca = $enterprise[$c.Thumbprint]
    if (-not $ca -and $aia.ContainsKey($c.Thumbprint)) { $ca = $enterprise['S:' + $c.Subject] }
    [pscustomobject]@{
        Thumbprint   = $c.Thumbprint
        Subject      = $c.Subject
        NotAfter     = $c.NotAfter
        Expired      = $c.NotAfter -lt $now
        EnterpriseCA = $ca
        Raw          = [byte[]]$raw
    }
}
$rows | Format-Table Thumbprint, Subject, NotAfter, Expired, EnterpriseCA -AutoSize
if (-not $Thumbprint) { return }

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$backup = Join-Path $BackupDirectory "RMP-PKI-018-NTAuth-$stamp.xml"
$store | Export-Clixml -Path $backup -WhatIf:$false
Write-Host "Sauvegarde de NTAuthCertificates : $backup"
foreach ($t in $Thumbprint) {
    $row = $rows | Where-Object { $_.Thumbprint -eq $t.ToUpper().Replace(' ', '') }
    if (-not $row) { Write-Warning "Empreinte $t absente de NTAuthCertificates."; continue }
    if ($row.EnterpriseCA -and -not $row.Expired) {
        Write-Warning "$t appartient à l'autorité d'entreprise $($row.EnterpriseCA) et n'est pas expiré : ignoré."
        continue
    }
    [IO.File]::WriteAllBytes((Join-Path $BackupDirectory "RMP-PKI-018-$($row.Thumbprint)-$stamp.cer"), $row.Raw)
    if ($PSCmdlet.ShouldProcess($row.Subject, "Retrait de NTAuthCertificates ($($row.Thumbprint))")) {
        Set-ADObject -Identity $ntauthDn -Remove @{ cACertificate = $row.Raw } -Confirm:$false
        Write-Host "$($row.Thumbprint) retiré. Les DC rechargent NTAuth à la réplication suivante (certutil -pulse pour forcer)."
    }
}
```

</details>

### RMP-PKI-020

**Audit de l'autorité de certification incomplet (AuditFilter différent de 127)**

*Incomplete certification authority auditing (AuditFilter is not 127)*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 3 |
| Poids | 3 |
| Statut | stable (révision 2) |
| Collection | `cert_authorities` |
| Sources requises | `ldap`, `ldap_adcs`, `rpc_registry` |
| Références | MITRE ATT&CK T1649, T1562.002 ; <https://learn.microsoft.com/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn786422(v=ws.11)> |

AuditFilter choisit les catégories d'événements que l'autorité écrit dans le journal Sécurité (événements 4868 à 4898) : démarrage et arrêt, sauvegarde, émission et gestion des demandes, révocation et publication des CRL, paramètres de sécurité, archivage de clés et configuration. Sa valeur par défaut est 0 : aucun événement, donc aucune trace d'une demande ESC1, d'une modification d'EditFlags (ESC6) ou d'un changement de droits (ESC7). Il faut les sept catégories (127) et, en plus, la sous-catégorie « Services de certification » de la stratégie d'audit avancée sur le serveur de l'autorité (vérifiée à une étape ultérieure de la collecte).

Condition :

```
obj.registryRead && obj.registryExtended && obj.auditFilter != 127
```

**Correction** (effort 1) : Sur chaque autorité : certutil -setreg CA\AuditFilter 127, redémarrer certsvc, puis activer par GPO la sous-catégorie d'audit avancée « Auditer les services de certification » (succès et échec) sur les serveurs d'autorité, et dimensionner le journal Sécurité en conséquence (la catégorie « émission » est volumineuse sur une autorité très sollicitée).

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
<#
.SYNOPSIS
    RMP-PKI-020 - Active l'audit complet d'une autorité de certification.
.DESCRIPTION
    À exécuter sur le serveur de l'autorité, en administrateur local.
    Lecture seule par défaut : affiche AuditFilter et l'état de la
    sous-catégorie « Services de certification » (auditpol, par GUID pour
    ne pas dépendre de la langue).
    -Apply : sauvegarde la valeur actuelle, écrit AuditFilter = 127,
    redémarre certsvc et active la sous-catégorie en succès et échec
    (à reporter ensuite dans une GPO pour qu'elle ne soit pas écrasée).
    Simulation par défaut (équivalent de -WhatIf) ; -Apply pour modifier.
.EXAMPLE
    .\RMP-PKI-020.ps1
    .\RMP-PKI-020.ps1 -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true }

# Sous-catégorie « Certification Services » de la stratégie d'audit avancée.
$subcategory = '{0CCE9221-69AE-11D9-BED3-505054503030}'
$base = 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
$ca = (Get-ItemProperty -Path $base -Name Active).Active
$key = Join-Path $base $ca
$filter = (Get-ItemProperty -Path $key -Name AuditFilter -ErrorAction SilentlyContinue).AuditFilter
if ($null -eq $filter) { $filter = 0 }
Write-Host "Autorité $ca : AuditFilter = $filter (attendu : 127)"
# Sortie CSV (/r) : la dernière ligne décrit la sous-catégorie ; colonnes
# affichées telles quelles pour ne pas dépendre de leur libellé.
Write-Host 'Sous-catégorie Services de certification :'
& auditpol.exe /get /subcategory:$subcategory /r | ConvertFrom-Csv | Format-List

if ($filter -ne 127) {
    $backup = Join-Path $BackupDirectory ("RMP-PKI-020-$ca-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.txt')
    if ($Apply) { "AuditFilter=$filter" | Set-Content -Path $backup -Encoding UTF8; Write-Host "Sauvegarde : $backup" }
    if ($PSCmdlet.ShouldProcess($ca, 'AuditFilter = 127 et redémarrage de certsvc')) {
        & certutil.exe -setreg CA\AuditFilter 127
        if ($LASTEXITCODE -ne 0) { throw 'certutil -setreg a échoué' }
        Restart-Service -Name certsvc
    }
}
if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'auditpol : Services de certification en succès et échec')) {
    & auditpol.exe /set /subcategory:$subcategory /success:enable /failure:enable | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'auditpol /set a échoué' }
    Write-Host 'Audit activé localement. Le reporter dans la GPO des serveurs d''autorité.'
}
```

</details>

### RMP-PKI-022

**Répondeur OCSP injoignable, en erreur ou dont le certificat de signature expire sous 14 jours**

*OCSP responder unreachable, failing, or with a signing certificate expiring within 14 days*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 3 |
| Poids | 3 |
| Statut | stable (révision 1) |
| Collection | `pki_endpoints` |
| Sources requises | `ldap`, `ldap_adcs`, `http_pki` |
| Références | MITRE ATT&CK T1649 ; <https://www.rfc-editor.org/rfc/rfc6960> |

Quand les certificats émis portent une URL OCSP, les clients Windows interrogent le répondeur avant les CRL. Un répondeur injoignable fait retomber les clients sur les CRL (délais d'ouverture de session) ; une réponse en erreur (« unauthorized » : révocation non configurée pour cette autorité, « tryLater »…) ou signée par un certificat expiré est rejetée et bloque la vérification. Le certificat de signature OCSP (modèle « OCSP Response Signing ») a une durée de vie courte (deux semaines par défaut) et se renouvelle par inscription automatique : en environnement isolé, un répondeur qui ne joint plus son autorité laisse expirer ce certificat sans alerte. La sonde envoie une requête GET pour un numéro de série fictif et vérifie la signature de la réponse.

Condition :

```
obj.kind == "ocsp"
&& (!obj.contentOk || (obj.signerNotAfter != "" && obj.signerDaysRemaining < 14))
```

**Correction** (effort 2) : Sur le répondeur : vérifier le service OCSP (Online Responder) et la configuration de révocation de l'autorité, vérifier que le compte du répondeur peut s'inscrire au modèle « OCSP Response Signing » publié par l'autorité, puis forcer le renouvellement du certificat de signature (certutil -pulse) et contrôler le résultat dans la console du répondeur.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
<#
.SYNOPSIS
    RMP-PKI-022 - Contrôle et renouvelle le certificat de signature OCSP.
.DESCRIPTION
    À exécuter sur le répondeur OCSP, en administrateur local.
    Lecture seule par défaut : état du service OCSPSvc et certificats de
    signature OCSP (EKU 1.3.6.1.5.5.7.3.9) du magasin de l'ordinateur,
    avec leur date d'expiration.
    -Apply : déclenche l'inscription automatique (certutil -pulse) puis
    redémarre OCSPSvc pour recharger le certificat.
    Simulation par défaut (équivalent de -WhatIf) ; -Apply pour agir.
.EXAMPLE
    .\RMP-PKI-022.ps1
    .\RMP-PKI-022.ps1 -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [int] $WarningDays = 14,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true }

$svc = Get-Service -Name OCSPSvc -ErrorAction SilentlyContinue
if (-not $svc) { throw "Service OCSPSvc absent : exécuter ce script sur le répondeur OCSP." }
Write-Host "Service OCSPSvc : $($svc.Status)"
$now = Get-Date
Get-ChildItem Cert:\LocalMachine\My |
    Where-Object { $_.EnhancedKeyUsageList.ObjectId -contains '1.3.6.1.5.5.7.3.9' } |
    Sort-Object NotAfter |
    ForEach-Object {
        [pscustomobject]@{
            Subject    = $_.Subject
            Issuer     = $_.Issuer
            Thumbprint = $_.Thumbprint
            NotAfter   = $_.NotAfter
            DaysLeft   = [int][math]::Floor(($_.NotAfter - $now).TotalDays)
            Status     = if ($_.NotAfter -lt $now) { 'EXPIRÉ' } elseif ($_.NotAfter -lt $now.AddDays($WarningDays)) { 'À RENOUVELER' } else { 'OK' }
        }
    } | Format-Table -AutoSize

if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'certutil -pulse puis redémarrage de OCSPSvc')) {
    & certutil.exe -pulse
    if ($LASTEXITCODE -ne 0) { throw 'certutil -pulse a échoué' }
    Start-Sleep -Seconds 10
    Restart-Service -Name OCSPSvc
    Write-Host 'Inscription automatique déclenchée ; vérifier le nouveau certificat dans la console du répondeur.'
}
```

</details>

### RMP-PKI-025

**Audit avancé insuffisant sur un serveur d'autorité de certification**

*Insufficient advanced audit policy on a certification authority server*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 3 |
| Poids | 3 |
| Statut | stable (révision 2) |
| Collection | `audit_policy` |
| Sources requises | `ldap`, `smb_gpo_content` |
| Références | MITRE ATT&CK T1562.002 ; <https://learn.microsoft.com/windows-server/identity/ad-cs/active-directory-certificate-services-overview> |

RMP-PKI-020 vérifie le filtre d'audit de l'autorité elle-même (AuditFilter). Il ne produit toutefois aucun événement tant que la sous-catégorie d'audit avancé « Services de certification » n'est pas activée sur le serveur, et l'émission frauduleuse d'un certificat (ESC1 à ESC8) n'est alors visible nulle part. Rempart lit l'audit.csv des GPO qui s'appliquent au serveur de chaque autorité d'entreprise et le compare au minimum attendu : Services de certification (réussite et échec), ouverture de session, gestion des comptes et des groupes, modification de la stratégie d'audit et création de processus. Une sous-catégorie qu'aucune stratégie avancée ne définit prend la valeur de la stratégie d'audit de base ([Event Audit] de GptTmpl.inf) quand Windows l'applique, sinon la valeur par défaut de Windows Server (ouverture de session, ouverture de session spéciale, gestion des groupes et modification de la stratégie d'audit sont auditées d'origine ; services de certification et création de processus ne le sont pas). L'audit local (auditpol /set, ou activé à la configuration de l'autorité) n'est pas lisible à distance : la preuve indique « défaut de Windows », et la correction recommandée reste une GPO, seule configuration contrôlable et durable.

Condition :

```
obj.role == "ca" && len(obj.missing) > 0
```

**Correction** (effort 2) : Dans une GPO liée aux serveurs d'autorité de certification, activer en configuration avancée de la stratégie d'audit les sous-catégories listées (« Services de certification » en réussite et échec en priorité), puis régler AuditFilter à 127 sur l'autorité (RMP-PKI-020) et dimensionner le journal Sécurité : la catégorie d'émission est volumineuse sur une autorité très sollicitée.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
<#
.SYNOPSIS
    RMP-PKI-025 - Audit avancé d'un serveur d'autorité de certification.
.DESCRIPTION
    À exécuter sur le serveur concerné, en administrateur local. Affiche,
    pour chaque sous-catégorie exigée (par GUID, indépendant de la langue),
    l'état local de l'audit avancé. Avec -Apply, active localement ce qui
    manque. Un réglage local n'est durable que s'il est reporté dans la
    GPO du rôle (Configuration avancée de la stratégie d'audit) : sinon la
    GPO le réécrit. Masque : 1 réussite, 2 échec.
.EXAMPLE
    .\RMP-PKI-025.ps1
    .\RMP-PKI-025.ps1 -Apply
#>
[CmdletBinding(SupportsShouldProcess)]
param([switch] $Apply)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$exigences = @(
    @{ Guid = '{0CCE9221-69AE-11D9-BED3-505054503030}'; Nom = 'Services de certification'; Min = 3 }
    @{ Guid = '{0CCE9215-69AE-11D9-BED3-505054503030}'; Nom = 'Ouverture de session'; Min = 3 }
    @{ Guid = '{0CCE921B-69AE-11D9-BED3-505054503030}'; Nom = 'Ouverture de session spéciale'; Min = 1 }
    @{ Guid = '{0CCE9235-69AE-11D9-BED3-505054503030}'; Nom = 'Gestion des comptes d'utilisateurs'; Min = 3 }
    @{ Guid = '{0CCE9237-69AE-11D9-BED3-505054503030}'; Nom = 'Gestion des groupes de sécurité'; Min = 1 }
    @{ Guid = '{0CCE922F-69AE-11D9-BED3-505054503030}'; Nom = 'Modification de la stratégie d'audit'; Min = 1 }
    @{ Guid = '{0CCE922B-69AE-11D9-BED3-505054503030}'; Nom = 'Création du processus'; Min = 1 }
)
foreach ($e in $exigences) {
    $csv = & auditpol.exe /get /subcategory:$($e.Guid) /r | ConvertFrom-Csv
    $actuel = [string]$csv.'Inclusion Setting'
    $reussite = ($actuel -match 'Success|Réussite|Succès') ; $echec = ($actuel -match 'Failure|Échec|Echec')
    $masque = [int]$reussite + 2 * [int]$echec
    $ok = ($masque -band $e.Min) -eq $e.Min
    [pscustomobject]@{ SousCategorie = $e.Nom; Exige = $e.Min; Effectif = $masque; Conforme = $ok }
    if (-not $ok -and $Apply -and $PSCmdlet.ShouldProcess($e.Nom, 'auditpol /set')) {
        $nouveau = $masque -bor $e.Min
        $s = if ($nouveau -band 1) { 'enable' } else { 'disable' }; $f = if ($nouveau -band 2) { 'enable' } else { 'disable' }
        & auditpol.exe /set /subcategory:$($e.Guid) /success:$s /failure:$f | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "auditpol /set a échoué pour $($e.Nom)" }
    }
}
```

</details>

### RMP-PKI-017

**Point AIA HTTP injoignable ou qui ne sert pas le certificat de l'autorité**

*HTTP AIA location unreachable or not serving the CA certificate*

| | |
|---|---|
| Sévérité | faible |
| Niveau ANSSI | 3 |
| Poids | 3 |
| Statut | stable (révision 1) |
| Collection | `pki_endpoints` |
| Sources requises | `ldap`, `ldap_adcs`, `http_pki` |
| Références | MITRE ATT&CK T1649 ; <https://learn.microsoft.com/windows-server/networking/core-network-guide/cncg/server-certs/configure-the-cdp-and-aia-extensions-on-ca1> |

L'extension AIA (accès aux informations de l'autorité) des certificats émis indique où télécharger le certificat de l'autorité émettrice. Un client qui ne l'a pas déjà (poste hors domaine, équipement réseau, serveur d'une autre forêt) ne peut pas construire la chaîne de confiance si l'URL HTTP ne répond pas ou sert un autre certificat (ancienne clé, fichier remplacé), et rejette alors le certificat. En environnement isolé, ce dépôt est souvent copié à la main lors du renouvellement de l'autorité, et oublié.

Condition :

```
obj.kind == "aia" && !obj.contentOk
```

**Correction** (effort 1) : Rétablir le serveur web de l'AIA, puis y copier le certificat actuel de l'autorité sous le nom exact de l'URL (souvent « <serveur>_<autorité>.crt », suffixe « (n) » après renouvellement). Garder les anciens certificats tant que des certificats émis avec l'ancienne clé sont valides.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
<#
.SYNOPSIS
    RMP-PKI-017 - Teste un point AIA HTTP et y publie le certificat de l'autorité.
.DESCRIPTION
    Lecture seule par défaut : télécharge -Url et compare l'empreinte du
    certificat servi à celle de -CaCertificate.
    -TargetFile : copie -CaCertificate vers ce fichier (dossier du site web)
    après sauvegarde du fichier en place.
    Simulation par défaut (équivalent de -WhatIf) ; -Apply pour copier.
.EXAMPLE
    .\RMP-PKI-017.ps1 -Url 'http://pki.corp.local/CertEnroll/ca01.corp.local_CORP-SUBCA.crt' -CaCertificate .\CORP-SUBCA.crt
    .\RMP-PKI-017.ps1 -Url '...' -CaCertificate .\CORP-SUBCA.crt -TargetFile '\\web01\pki$\CertEnroll\ca01.corp.local_CORP-SUBCA.crt' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory = $true)] [string] $Url,
    [Parameter(Mandatory = $true)] [string] $CaCertificate,
    [string] $TargetFile,
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true }

$expected = [Security.Cryptography.X509Certificates.X509Certificate2]::new((Resolve-Path $CaCertificate).Path)
Write-Host "Attendu : $($expected.Subject) ($($expected.Thumbprint))"
$tmp = Join-Path $env:TEMP ('RMP-PKI-017-' + [guid]::NewGuid() + '.crt')
try {
    $r = Invoke-WebRequest -Uri $Url -UseBasicParsing -OutFile $tmp -PassThru -TimeoutSec 10 -ErrorAction Stop
    $served = [Security.Cryptography.X509Certificates.X509Certificate2]::new($tmp)
    $state = if ($served.Thumbprint -eq $expected.Thumbprint) { 'CONFORME' } else { 'AUTRE CERTIFICAT' }
    Write-Host "$Url : HTTP $($r.StatusCode), sert $($served.Subject) ($($served.Thumbprint)) : $state"
} catch {
    Write-Warning "$Url : $($_.Exception.Message)"
} finally {
    Remove-Item $tmp -ErrorAction SilentlyContinue -WhatIf:$false
}

if ($TargetFile) {
    if ((Test-Path -LiteralPath $TargetFile) -and $Apply) {
        $backup = Join-Path $BackupDirectory ("RMP-PKI-017-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + (Split-Path $TargetFile -Leaf))
        Copy-Item -LiteralPath $TargetFile -Destination $backup -WhatIf:$false
        Write-Host "Sauvegarde : $backup"
    }
    if ($PSCmdlet.ShouldProcess($TargetFile, "Publication de $($expected.Thumbprint)")) {
        [IO.File]::WriteAllBytes($TargetFile, $expected.RawData)
        Write-Host "Certificat publié : $TargetFile"
    }
}
```

</details>

### RMP-PKI-019

**Séparation des rôles non imposée sur l'autorité de certification**

*Role separation not enforced on the certification authority*

| | |
|---|---|
| Sévérité | faible |
| Niveau ANSSI | 4 |
| Poids | 2 |
| Statut | stable (révision 2) |
| Collection | `cert_authorities` |
| Sources requises | `ldap`, `ldap_adcs`, `rpc_registry` |
| Références | MITRE ATT&CK T1649, T1070 ; <https://learn.microsoft.com/previous-versions/windows/it-pro/windows-server-2003/cc773161(v=ws.10)> ; <https://learn.microsoft.com/openspecs/windows_protocols/ms-wcce/cf530f42-00b7-4936-841b-aa5d64b02b68> |

Sans RoleSeparationEnabled, un même compte peut cumuler les rôles d'administrateur de l'autorité (ManageCA), de gestionnaire de certificats (ManageCertificates), d'auditeur (droit de gérer le journal d'audit et de sécurité) et d'opérateur de sauvegarde : il peut alors modifier la configuration, émettre des certificats en attente, puis effacer la trace de ces actions. Une fois la valeur à 1, l'autorité refuse toute opération à un compte qui détient plus d'un rôle. Recommandation des profils de protection des autorités (Common Criteria CIMC) et de l'ANSSI pour les PKI sensibles.

Condition :

```
obj.registryRead && obj.registryExtended && !obj.roleSeparation
```

**Correction** (effort 3) : Créer un groupe par rôle (administrateurs de l'autorité, gestionnaires de certificats, auditeurs) sans membre commun, attribuer ManageCA et ManageCertificates à ces groupes et le droit « Gérer le journal d'audit et de sécurité » aux auditeurs, puis activer la séparation des rôles (certutil -setreg CA\RoleSeparationEnabled 1) et redémarrer certsvc. Attention : un compte qui détient plusieurs rôles, y compris Administrateurs locaux, perd alors tout accès à la gestion de l'autorité. Retour arrière : certutil -delreg CA\RoleSeparationEnabled, exécuté en administrateur local.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
<#
.SYNOPSIS
    RMP-PKI-019 - Vérifie les rôles et active la séparation des rôles d'une autorité.
.DESCRIPTION
    À exécuter sur le serveur de l'autorité, en administrateur local.
    Lecture seule par défaut : affiche RoleSeparationEnabled et les principaux
    qui détiennent ManageCA et ManageCertificates (certutil -getreg CA\Security).
    -Apply : sauvegarde la configuration de l'autorité (reg export), écrit
    RoleSeparationEnabled = 1 et redémarre certsvc, sauf si un même principal
    détient ManageCA et ManageCertificates (sauf -Force).
    Simulation par défaut (équivalent de -WhatIf) ; -Apply pour modifier.
.EXAMPLE
    .\RMP-PKI-019.ps1
    .\RMP-PKI-019.ps1 -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Force,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true }

$base = 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
$ca = (Get-ItemProperty -Path $base -Name Active).Active
$key = Join-Path $base $ca
$current = (Get-ItemProperty -Path $key -Name RoleSeparationEnabled -ErrorAction SilentlyContinue).RoleSeparationEnabled
Write-Host "Autorité $ca : RoleSeparationEnabled = $(if ($null -eq $current) { 'absent' } else { $current })"

# Descripteur CA\Security : ManageCA = 0x1, ManageCertificates = 0x2.
$raw = (Get-ItemProperty -Path $key -Name Security).Security
$sd = [Security.AccessControl.RawSecurityDescriptor]::new([byte[]]$raw, 0)
$roles = @{}
foreach ($ace in $sd.DiscretionaryAcl) {
    if ($ace.AceType -ne 'AccessAllowed') { continue }
    $name = try { $ace.SecurityIdentifier.Translate([Security.Principal.NTAccount]).Value } catch { $ace.SecurityIdentifier.Value }
    if ($ace.AccessMask -band 0x1) { $roles[$name] = @($roles[$name]) + 'ManageCA' }
    if ($ace.AccessMask -band 0x2) { $roles[$name] = @($roles[$name]) + 'ManageCertificates' }
}
$roles.GetEnumerator() | ForEach-Object {
    [pscustomobject]@{ Principal = $_.Key; Roles = (($_.Value | Where-Object { $_ }) -join ', ') }
} | Format-Table -AutoSize
$both = @($roles.GetEnumerator() | Where-Object { ($_.Value -contains 'ManageCA') -and ($_.Value -contains 'ManageCertificates') })
if ($both.Count -gt 0) {
    Write-Warning ("Principaux détenant les deux rôles : " + (($both | ForEach-Object Key) -join ', ') + '. Séparer les rôles avant activation.')
    if (-not $Force) { return }
}
if ($current -eq 1) { return }

$backup = Join-Path $BackupDirectory ("RMP-PKI-019-$ca-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.reg')
if ($Apply) {
    & reg.exe export ("HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\" + $ca) $backup /y | Out-Null
    Write-Host "Sauvegarde : $backup"
}
if ($PSCmdlet.ShouldProcess($ca, 'RoleSeparationEnabled = 1 et redémarrage de certsvc')) {
    & certutil.exe -setreg CA\RoleSeparationEnabled 1
    if ($LASTEXITCODE -ne 0) { throw 'certutil -setreg a échoué' }
    Restart-Service -Name certsvc
    Write-Host 'Séparation des rôles activée. Retour arrière : certutil -delreg CA\RoleSeparationEnabled puis Restart-Service certsvc.'
}
```

</details>

## ACL et délégations

### RMP-ACL-001

**Délégation basée sur les ressources (RBCD) configurée sur un compte Tier 0**

*Resource-based constrained delegation (RBCD) on a Tier 0 account*

| | |
|---|---|
| Sévérité | critique |
| Niveau ANSSI | 1 |
| Poids | 9 |
| Statut | stable (révision 1) |
| Collection | `accounts` |
| Sources requises | `ldap` |
| Références | ANSSI `vuln1_delegation_sourcedeleg` (related) ; MITRE ATT&CK T1134.001, T1098 |

L'attribut msDS-AllowedToActOnBehalfOfOtherIdentity est renseigné sur un contrôleur de domaine ou un compte privilégié. Les principaux qu'il désigne peuvent obtenir, par S4U2Self/S4U2Proxy, un ticket pour ce compte au nom de n'importe quel utilisateur non protégé, administrateurs compris. Sur un DC, cela donne directement le contrôle du domaine ; c'est aussi une technique de persistance discrète.

Condition :

```
obj.hasRbcd && (obj.domainController || obj.privileged)
```

**Correction** (effort 1) : Vider msDS-AllowedToActOnBehalfOfOtherIdentity sur le compte, rechercher comment l'attribut a été écrit (journaux 5136) et traiter les principaux désignés comme potentiellement compromis.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-ACL-001 - Efface la RBCD d'un compte Tier 0 (sauvegarde en SDDL).
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $SamAccountName,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$a = Get-ADObject -Server $Server -LDAPFilter "(sAMAccountName=$SamAccountName)" -Properties 'msDS-AllowedToActOnBehalfOfOtherIdentity'
if (-not $a) { throw "$SamAccountName introuvable." }
$sd = $a.'msDS-AllowedToActOnBehalfOfOtherIdentity'
if (-not $sd) { Write-Host 'Aucune RBCD.'; return }
$sd.Sddl | Set-Content -Path (Join-Path $BackupDirectory "RMP-ACL-001_$($SamAccountName.TrimEnd('$')).sddl") -Encoding UTF8 -WhatIf:$false
$sd.Access | Format-Table IdentityReference, ActiveDirectoryRights, AccessControlType -AutoSize
if ($PSCmdlet.ShouldProcess($a.DistinguishedName, 'Effacer msDS-AllowedToActOnBehalfOfOtherIdentity')) {
    Set-ADObject -Identity $a -Server $Server -Clear 'msDS-AllowedToActOnBehalfOfOtherIdentity'
}
```

</details>

### RMP-ACL-003

**Principaux non privilégiés contrôlant directement un objet Tier 0**

*Non-privileged principals directly controlling a Tier 0 object*

| | |
|---|---|
| Sévérité | critique |
| Niveau ANSSI | 1 |
| Poids | 10 |
| Statut | stable (révision 3) |
| Collection | `control_paths` |
| Sources requises | `ldap`, `ldap_sd` |
| Références | ANSSI `vuln1_permissions_adminsdholder` (related) ; MITRE ATT&CK T1222.001, T1098 |

Un principal qui n'appartient pas au Tier 0 détient un droit abusable sur un compte, un groupe ou un contrôleur de domaine Tier 0 : contrôle total, modification de la DACL ou du propriétaire, propriété de l'objet, écriture de toutes les propriétés, réinitialisation du mot de passe, ajout d'une clé (Shadow Credentials) ou ajout de membres. Le droit peut aussi porter sur un objet qui commande le Tier 0 : AdminSDHolder, une UO qui contient des objets Tier 0 (ACL héritées, liaison d'une GPO) ou une GPO qui s'y applique. Compromettre ce principal suffit à prendre le contrôle du domaine.

Condition :

```
obj.direct && !obj.openToAll && !obj.dcsync && !obj.sourceForeignAdmin
```

**Correction** (effort 2) : Retirer le droit indiqué sur le premier objet du chemin (firstTargetDn : objet Tier 0, UO, GPO ou AdminSDHolder). Pour une GPO, vérifier aussi les droits sur son dossier SYSVOL. Pour un compte protégé (adminCount = 1), la correction se fait sur AdminSDHolder, sinon SDProp rétablit le droit sous 60 minutes. Si la délégation est voulue, le principal doit être traité comme Tier 0 (comptes dédiés, postes d'administration).

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-ACL-003 - Affiche puis retire les ACE explicites d'un principal sur un objet.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. L'ACL de l'objet est
    sauvegardée en SDDL. Seules les ACE explicites (non héritées) accordées à
    -Trustee sont retirées : une ACE héritée se corrige sur le conteneur
    parent (ou sur AdminSDHolder pour un compte protégé, adminCount = 1).
    Si -Trustee est propriétaire de l'objet, -ResetOwner rend la propriété
    à Domain Admins.
.EXAMPLE
    .\RMP-ACL-003.ps1 -TargetDN 'CN=Domain Admins,CN=Users,DC=corp,DC=local' -Trustee 'CORP\IT Ops' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $TargetDN,
    [Parameter(Mandatory = $true)] [string] $Trustee,
    [switch] $ResetOwner,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
if (-not (Get-PSDrive -Name RMPAD -ErrorAction SilentlyContinue)) {
    New-PSDrive -Name RMPAD -PSProvider ActiveDirectory -Root '//RootDSE/' -Server $Server -WhatIf:$false | Out-Null
}
$path = "RMPAD:\$TargetDN"
$acl = Get-Acl -Path $path
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$acl.Sddl | Set-Content -Path (Join-Path $BackupDirectory "RMP-ACL-003_$stamp.sddl") -Encoding UTF8 -WhatIf:$false
$sid = (New-Object System.Security.Principal.NTAccount($Trustee)).Translate([System.Security.Principal.SecurityIdentifier])
$mine = @($acl.Access | Where-Object { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $sid })
$mine | Format-Table AccessControlType, ActiveDirectoryRights, ObjectType, IsInherited -AutoSize
$changed = $false
foreach ($ace in $mine) {
    if ($ace.IsInherited) { Write-Warning "ACE héritée ($($ace.ActiveDirectoryRights)) : à corriger sur le parent ou AdminSDHolder."; continue }
    if ($ace.AccessControlType -eq 'Allow') { [void]$acl.RemoveAccessRuleSpecific($ace); $changed = $true }
}
$owner = (New-Object System.Security.Principal.NTAccount($acl.Owner)).Translate([System.Security.Principal.SecurityIdentifier])
if ($ResetOwner -and $owner -eq $sid) {
    $acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier("$((Get-ADDomain -Server $Server).DomainSID)-512")))
    $changed = $true
}
if ($changed -and $PSCmdlet.ShouldProcess($TargetDN, "Retirer les droits de $Trustee")) { Set-Acl -Path $path -AclObject $acl }
```

</details>

### RMP-ACL-004

**Droits de réplication (DCSync) accordés à un principal non privilégié**

*Replication rights (DCSync) granted to a non-privileged principal*

| | |
|---|---|
| Sévérité | critique |
| Niveau ANSSI | 1 |
| Poids | 10 |
| Statut | stable (révision 2) |
| Collection | `control_paths` |
| Sources requises | `ldap`, `ldap_sd` |
| Références | MITRE ATT&CK T1003.006 |

Un principal qui n'appartient pas au Tier 0 détient sur l'objet domaine les deux droits étendus DS-Replication-Get-Changes et DS-Replication-Get-Changes-All. Il peut demander à un contrôleur de domaine la réplication des secrets (DCSync) et obtenir l'empreinte de chaque compte, krbtgt compris. Certains produits (synchronisation d'annuaire) ont besoin de ces droits : leur compte de service est alors un compte Tier 0.

Condition :

```
obj.direct && obj.dcsync && !obj.openToAll && !obj.sourceForeignAdmin
```

**Correction** (effort 2) : Retirer les droits de réplication du principal sur la racine du domaine, sauf besoin documenté (Entra Connect en synchronisation de hachages, par exemple). Dans ce cas, protéger son compte comme un compte Tier 0 et surveiller les demandes de réplication (événement 4662 avec les GUID de réplication).

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-ACL-004 - Liste et retire les droits de réplication d'un principal.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. L'ACL de la racine du
    domaine est sauvegardée en SDDL. Sans -Trustee, le script liste tous
    les principaux qui détiennent un droit de réplication.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string] $Trustee,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$repl = @([guid]'1131f6aa-9c07-11d1-f79f-00c04fc2dcd2', [guid]'1131f6ad-9c07-11d1-f79f-00c04fc2dcd2', [guid]'89e95b76-444d-4c62-991a-0facbeda640c')
if (-not (Get-PSDrive -Name RMPAD -ErrorAction SilentlyContinue)) {
    New-PSDrive -Name RMPAD -PSProvider ActiveDirectory -Root '//RootDSE/' -Server $Server -WhatIf:$false | Out-Null
}
$dn = (Get-ADDomain -Server $Server).DistinguishedName
$path = "RMPAD:\$dn"
$acl = Get-Acl -Path $path
$acl.Sddl | Set-Content -Path (Join-Path $BackupDirectory "RMP-ACL-004_$(Get-Date -Format 'yyyyMMdd-HHmmss').sddl") -Encoding UTF8 -WhatIf:$false
$aces = @($acl.Access | Where-Object { $_.AccessControlType -eq 'Allow' -and $repl -contains $_.ObjectType })
$aces | Sort-Object IdentityReference | Format-Table IdentityReference, ObjectType, IsInherited -AutoSize
if (-not $Trustee) { return }
$sid = (New-Object System.Security.Principal.NTAccount($Trustee)).Translate([System.Security.Principal.SecurityIdentifier])
$removed = 0
foreach ($ace in $aces) {
    if ($ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $sid -and -not $ace.IsInherited) {
        [void]$acl.RemoveAccessRuleSpecific($ace); $removed++
    }
}
if ($removed -gt 0 -and $PSCmdlet.ShouldProcess($dn, "Retirer $removed droit(s) de réplication de $Trustee")) { Set-Acl -Path $path -AclObject $acl }
```

</details>

### RMP-ACL-006

**Chemin vers le Tier 0 ouvert à tous les utilisateurs**

*Control path to Tier 0 open to every user*

| | |
|---|---|
| Sévérité | critique |
| Niveau ANSSI | 1 |
| Poids | 10 |
| Statut | stable (révision 2) |
| Collection | `control_paths` |
| Sources requises | `ldap`, `ldap_sd` |
| Références | MITRE ATT&CK T1222.001, T1098 |

Un principal ouvert à tous (Domain Users, Authenticated Users, Everyone, Domain Computers…) dispose d'un chemin de contrôle vers un objet Tier 0. Tout compte du domaine, y compris un poste de travail compromis ou un compte créé grâce à MachineAccountQuota, peut le suivre et obtenir le contrôle du domaine.

Condition :

```
obj.openToAll && !obj.sourceForeignAdmin
```

**Correction** (effort 2) : Retirer immédiatement le premier droit du chemin (objet indiqué dans firstTargetDn) accordé au principal ouvert à tous, puis vérifier dans les journaux (événement 5136) que le droit n'a pas déjà été utilisé.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-ACL-006 - Affiche puis retire les ACE explicites d'un principal sur un objet.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. L'ACL de l'objet est
    sauvegardée en SDDL. Seules les ACE explicites (non héritées) accordées à
    -Trustee sont retirées : une ACE héritée se corrige sur le conteneur
    parent (ou sur AdminSDHolder pour un compte protégé, adminCount = 1).
    Si -Trustee est propriétaire de l'objet, -ResetOwner rend la propriété
    à Domain Admins.
.EXAMPLE
    .\RMP-ACL-006.ps1 -TargetDN 'CN=Domain Admins,CN=Users,DC=corp,DC=local' -Trustee 'CORP\IT Ops' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $TargetDN,
    [Parameter(Mandatory = $true)] [string] $Trustee,
    [switch] $ResetOwner,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
if (-not (Get-PSDrive -Name RMPAD -ErrorAction SilentlyContinue)) {
    New-PSDrive -Name RMPAD -PSProvider ActiveDirectory -Root '//RootDSE/' -Server $Server -WhatIf:$false | Out-Null
}
$path = "RMPAD:\$TargetDN"
$acl = Get-Acl -Path $path
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$acl.Sddl | Set-Content -Path (Join-Path $BackupDirectory "RMP-ACL-006_$stamp.sddl") -Encoding UTF8 -WhatIf:$false
$sid = (New-Object System.Security.Principal.NTAccount($Trustee)).Translate([System.Security.Principal.SecurityIdentifier])
$mine = @($acl.Access | Where-Object { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $sid })
$mine | Format-Table AccessControlType, ActiveDirectoryRights, ObjectType, IsInherited -AutoSize
$changed = $false
foreach ($ace in $mine) {
    if ($ace.IsInherited) { Write-Warning "ACE héritée ($($ace.ActiveDirectoryRights)) : à corriger sur le parent ou AdminSDHolder."; continue }
    if ($ace.AccessControlType -eq 'Allow') { [void]$acl.RemoveAccessRuleSpecific($ace); $changed = $true }
}
$owner = (New-Object System.Security.Principal.NTAccount($acl.Owner)).Translate([System.Security.Principal.SecurityIdentifier])
if ($ResetOwner -and $owner -eq $sid) {
    $acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier("$((Get-ADDomain -Server $Server).DomainSID)-512")))
    $changed = $true
}
if ($changed -and $PSCmdlet.ShouldProcess($TargetDN, "Retirer les droits de $Trustee")) { Set-Acl -Path $path -AclObject $acl }
```

</details>

### RMP-ACL-007

**Approbation externe sortante sans filtrage des SID**

*Outbound external trust without SID filtering*

| | |
|---|---|
| Sévérité | critique |
| Niveau ANSSI | 1 |
| Poids | 9 |
| Statut | stable (révision 1) |
| Collection | `trusts` |
| Sources requises | `ldap`, `ldap_trusts` |
| Références | ANSSI `vuln1_trusts_domain_notfiltered` (exact) ; MITRE ATT&CK T1134.005 |

Le domaine audité approuve un domaine externe (hors de sa forêt) sans filtrage des SID (attribut QUARANTINED_DOMAIN absent). Un administrateur du domaine partenaire, ou un attaquant qui le contrôle, peut alors placer dans l'historique de SID d'un de ses comptes le SID d'un groupe privilégié du domaine audité (Admins du domaine, par exemple) et en obtenir les droits. Compromettre le partenaire revient à compromettre le domaine audité.

Condition :

```
obj.outbound && obj.external && !obj.sidFiltering
```

**Correction** (effort 2) : Activer le filtrage des SID (quarantaine) sur l'approbation, depuis le domaine audité. Avant, vérifier qu'aucune migration en cours n'a besoin de l'historique de SID des comptes du partenaire : ces comptes perdront les droits accordés par leur ancien SID.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-ACL-007 - Active le filtrage des SID (quarantaine) d'une approbation externe.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. L'état de l'approbation est
    sauvegardé (Export-Clixml) avant toute modification. À lancer depuis le
    domaine audité (domaine approbateur), avec un compte Admins du domaine.
.EXAMPLE
    .\RMP-ACL-007.ps1 -Partner partenaire.example -Apply
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $Partner,
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$domain = (Get-ADDomain).DNSRoot
$trust = Get-ADTrust -Identity $Partner -Properties *
$backup = Join-Path $BackupDirectory "RMP-ACL-007_$($Partner)_$(Get-Date -Format 'yyyyMMdd-HHmmss').xml"
$trust | Export-Clixml -Path $backup
Write-Host "État de l'approbation sauvegardé dans $backup"
Write-Host ("Filtrage des SID actuel : {0}" -f $trust.SIDFilteringQuarantined)
$cmd = "netdom trust $domain /domain:$Partner /quarantine:Yes"
if (-not $Apply) { Write-Warning "Mode simulation, commande qui serait lancée : $cmd"; return }
& netdom.exe trust $domain "/domain:$Partner" /quarantine:Yes
if ($LASTEXITCODE -ne 0) { throw "netdom a échoué (code $LASTEXITCODE)" }
```

</details>

### RMP-ACL-008

**Approbation de forêt sortante acceptant l'historique des SID**

*Outbound forest trust accepting SID history*

| | |
|---|---|
| Sévérité | critique |
| Niveau ANSSI | 1 |
| Poids | 8 |
| Statut | stable (révision 1) |
| Collection | `trusts` |
| Sources requises | `ldap`, `ldap_trusts` |
| Références | ANSSI `vuln1_trusts_forest_sidhistory` (exact) ; MITRE ATT&CK T1134.005 |

Le domaine audité approuve une autre forêt en acceptant l'historique des SID (attribut TREAT_AS_EXTERNAL, « netdom /EnableSIDHistory:Yes »). Le filtrage est alors celui d'une approbation externe : les SID du domaine audité dont le RID est supérieur ou égal à 1000 traversent l'approbation. Un attaquant qui contrôle la forêt partenaire peut se faire passer pour membre de tout groupe créé dans le domaine audité, y compris des groupes d'administration délégués, et rebondir vers le Tier 0.

Condition :

```
obj.outbound && obj.forest && obj.sidHistoryEnabled
```

**Correction** (effort 2) : Désactiver l'historique des SID sur l'approbation de forêt une fois les migrations de comptes terminées.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-ACL-008 - Désactive l'historique des SID d'une approbation de forêt.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. L'état de l'approbation est
    sauvegardé (Export-Clixml) avant toute modification. À lancer depuis la
    racine de la forêt auditée, avec un compte Admins de l'entreprise.
.EXAMPLE
    .\RMP-ACL-008.ps1 -Partner foret-partenaire.example -Apply
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $Partner,
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$forest = (Get-ADForest).RootDomain
$trust = Get-ADTrust -Identity $Partner -Properties *
$backup = Join-Path $BackupDirectory "RMP-ACL-008_$($Partner)_$(Get-Date -Format 'yyyyMMdd-HHmmss').xml"
$trust | Export-Clixml -Path $backup
Write-Host "État de l'approbation sauvegardé dans $backup"
Write-Host ("Historique des SID accepté : {0}" -f $trust.SIDHistoryEnabled)
$cmd = "netdom trust $forest /domain:$Partner /EnableSIDHistory:No"
if (-not $Apply) { Write-Warning "Mode simulation, commande qui serait lancée : $cmd"; return }
& netdom.exe trust $forest "/domain:$Partner" /EnableSIDHistory:No
if ($LASTEXITCODE -ne 0) { throw "netdom a échoué (code $LASTEXITCODE)" }
```

</details>

### RMP-ACL-015

**Mot de passe LAPS d'un serveur Tier 0 lisible hors du Tier 0**

*LAPS password of a Tier 0 server readable outside Tier 0*

| | |
|---|---|
| Sévérité | critique |
| Niveau ANSSI | 1 |
| Poids | 10 |
| Statut | stable (révision 1) |
| Collection | `laps_readers` |
| Sources requises | `ldap`, `ldap_sd`, `ldap_schema` |
| Références | MITRE ATT&CK T1555, T1078.003 |

Le mot de passe LAPS de l'administrateur local d'un ordinateur du Tier 0 (serveur d'autorité de certification d'entreprise, ordinateur rangé sous l'UO Tier 0, poste d'administration Tier 0) peut être lu par un principal qui n'appartient pas au Tier 0. Ce principal devient administrateur local du serveur : il en extrait les secrets (clé privée de l'autorité, sessions des administrateurs du domaine) et prend le contrôle du domaine. Les contrôleurs de domaine et les ordinateurs membres d'un groupe privilégié relèvent de RMP-ACL-003 (droit ReadLAPSPassword) ; les lecteurs ouverts à tous de RMP-ACL-016.

Portée (objets examinés) :

```
obj.tier == "tier0" && !obj.privileged
```

Condition :

```
len(obj.outsideTier0Readers) > 0
```

**Correction** (effort 2) : Retirer la délégation de lecture LAPS sur l'UO ou l'ordinateur (Find-LapsADExtendedRights indique où elle est accordée). Seuls les administrateurs du Tier 0 doivent lire les mots de passe du Tier 0. Une fois la délégation retirée, renouveler le mot de passe (Reset-LapsPassword sur le serveur, ou expiration immédiate).

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-ACL-015 - Retire la lecture du mot de passe LAPS accordée hors du Tier 0.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. L'ACL de -TargetDN (UO où
    la lecture a été déléguée, ou ordinateur) est sauvegardée en SDDL, puis
    les ACE explicites d'autorisation de -Trustee qui portent sur un attribut
    LAPS (ms-Mcs-AdmPwd, msLAPS-Password, msLAPS-EncryptedPassword,
    msLAPS-EncryptedDSRMPassword) sont retirées. Les ACE larges (contrôle
    total, tous les droits étendus) donnent aussi la lecture, mais d'autres
    droits avec elle : elles ne sont retirées qu'avec -IncludeBroad.
    Une ACE héritée se corrige sur l'UO parente ; Find-LapsADExtendedRights
    (Windows LAPS) ou Find-AdmPwdExtendedRights (LAPS historique) montre
    où la lecture est accordée.
.EXAMPLE
    .\RMP-ACL-015.ps1 -TargetDN 'OU=SERVERS,OU=T0,OU=ADMIN,DC=corp,DC=local' -Trustee 'CORP\GG-ADM-T1' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $TargetDN,
    [Parameter(Mandatory = $true)] [string] $Trustee,
    [switch] $IncludeBroad,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$schemaNC = (Get-ADRootDSE -Server $Server).schemaNamingContext
$lapsGuids = @{}
Get-ADObject -SearchBase $schemaNC -Server $Server -Properties lDAPDisplayName, schemaIDGUID -LDAPFilter `
    '(|(lDAPDisplayName=ms-Mcs-AdmPwd)(lDAPDisplayName=msLAPS-Password)(lDAPDisplayName=msLAPS-EncryptedPassword)(lDAPDisplayName=msLAPS-EncryptedDSRMPassword))' |
    ForEach-Object { $lapsGuids[[guid]$_.schemaIDGUID] = $_.lDAPDisplayName }
if ($lapsGuids.Count -eq 0) { Write-Warning 'Aucun attribut LAPS dans le schéma.'; return }
if (-not (Get-PSDrive -Name RMPAD -ErrorAction SilentlyContinue)) {
    New-PSDrive -Name RMPAD -PSProvider ActiveDirectory -Root '//RootDSE/' -Server $Server -WhatIf:$false | Out-Null
}
$path = "RMPAD:\$TargetDN"
$acl = Get-Acl -Path $path
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$acl.Sddl | Set-Content -Path (Join-Path $BackupDirectory "RMP-ACL-015_$stamp.sddl") -Encoding UTF8 -WhatIf:$false
if ($Trustee -match '^S-1-') { $sid = New-Object System.Security.Principal.SecurityIdentifier($Trustee) }
else { $sid = (New-Object System.Security.Principal.NTAccount($Trustee)).Translate([System.Security.Principal.SecurityIdentifier]) }
$mine = @($acl.Access | Where-Object {
    try { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $sid } catch { $false } })
$mine | Format-Table AccessControlType, ActiveDirectoryRights, ObjectType, InheritanceType, IsInherited -AutoSize
$changed = $false
foreach ($ace in $mine) {
    if ($ace.AccessControlType -ne 'Allow') { continue }
    $rights = $ace.ActiveDirectoryRights
    $onLaps = $lapsGuids.ContainsKey($ace.ObjectType)
    $broad = ($ace.ObjectType -eq [guid]::Empty) -and
        (($rights -band [System.DirectoryServices.ActiveDirectoryRights]::GenericAll) -or
         ($rights -band [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight))
    if (-not $onLaps -and -not $broad) { continue }
    if ($ace.IsInherited) { Write-Warning "ACE héritée ($rights) : à corriger sur l'UO parente."; continue }
    if ($broad -and -not $IncludeBroad) { Write-Warning "ACE large ($rights) conservée : ajoutez -IncludeBroad pour la retirer."; continue }
    if ($onLaps) { Write-Host "Lecture de $($lapsGuids[$ace.ObjectType]) retirée." }
    [void]$acl.RemoveAccessRuleSpecific($ace); $changed = $true
}
if ($changed -and $PSCmdlet.ShouldProcess($TargetDN, "Retirer la lecture LAPS de $Trustee")) { Set-Acl -Path $path -AclObject $acl }
```

</details>

### RMP-ACL-025

**Clé racine KDS accessible hors administrateurs de la forêt (Golden gMSA)**

*KDS root key accessible to unexpected principals (Golden gMSA)*

| | |
|---|---|
| Sévérité | critique |
| Niveau ANSSI | 1 |
| Poids | 8 |
| Statut | stable (révision 1) |
| Collection | `kds_root_keys` |
| Sources requises | `ldap_kds` |
| Références | MITRE ATT&CK T1555 ; <https://learn.microsoft.com/troubleshoot/windows-server/windows-security/recover-from-golden-gmsa-attack> |

Un principal autre que SYSTEM, les administrateurs du domaine ou de l'entreprise et les contrôleurs de domaine peut lire ou contrôler une clé racine du service de distribution de clés. Avec cette clé, il calcule hors ligne les mots de passe de tous les gMSA et dMSA de la forêt, et ce tant que la clé n'est pas remplacée. Non évaluée si le compte de collecte ne voit aucune clé (lecture réservée aux administrateurs).

Condition :

```
len(obj.foreignPrincipals) > 0
```

**Correction** (effort 3) : Rétablir les permissions par défaut de la clé et du conteneur Master Root Keys. Si une lecture a pu avoir lieu, créer une nouvelle clé racine et recréer les gMSA selon la procédure Microsoft « Golden gMSA ».

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
<#
.SYNOPSIS
    RMP-ACL-025 - Affiche puis rétablit les permissions des clés racine KDS.
.DESCRIPTION
    Simulation par défaut ; -Apply retire les ACE explicites du principal
    donné. La DACL d'origine est enregistrée en SDDL avant modification
    (retour arrière : Set-Acl avec ce SDDL).
.EXAMPLE
    .\RMP-ACL-025.ps1 -Principal 'SECURITY\helpdesk' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $Principal,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
Import-Module ActiveDirectory
$base = "CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,$((Get-ADRootDSE).configurationNamingContext)"
foreach ($k in Get-ADObject -SearchBase $base -LDAPFilter '(objectClass=msKds-ProvRootKey)') {
    $path = "AD:\$($k.DistinguishedName)"
    $acl = Get-Acl -Path $path
    $aces = @($acl.Access | Where-Object { $_.IdentityReference.Value -eq $Principal -and -not $_.IsInherited })
    if (-not $aces) { Write-Host "[$($k.Name)] aucune ACE explicite pour $Principal (vérifier le conteneur)."; continue }
    Write-Host "[$($k.Name)] SDDL avant : $($acl.Sddl)"
    if ($PSCmdlet.ShouldProcess($k.DistinguishedName, "Retirer $($aces.Count) ACE de $Principal")) {
        foreach ($a in $aces) { [void] $acl.RemoveAccessRule($a) }
        Set-Acl -Path $path -AclObject $acl
    }
}
```

</details>

### RMP-ACL-027

**dMSA déclaré successeur d'un compte privilégié**

*dMSA declared successor of a privileged account*

| | |
|---|---|
| Sévérité | critique |
| Niveau ANSSI | 1 |
| Poids | 9 |
| Statut | stable (révision 1) |
| Collection | `users` |
| Sources requises | `ldap`, `ldap_dmsa` |
| Références | MITRE ATT&CK T1098, T1078.002 ; <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-53779> |

Un compte de service géré délégué (dMSA) désigne un compte privilégié comme celui qu'il remplace (msDS-ManagedAccountPrecededByLink). Selon l'état de la migration, il peut en hériter les droits : c'est la trace laissée par BadSuccessor. Une migration volontaire d'un compte de service privilégié produit la même situation et doit être vérifiée puis documentée.

Condition :

```
obj.msaKind == "dmsa" && obj.supersedesPrivileged
```

**Correction** (effort 2) : Confirmer que la migration est voulue. Sinon, traiter comme une compromission : désactiver le dMSA, identifier son créateur et changer les secrets du compte visé.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-ACL-027 - Désactive un dMSA successeur d'un compte privilégié.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. Les attributs de succession
    sont sauvegardés et laissés en place comme preuve.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $DmsaDN,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$o = Get-ADObject -Identity $DmsaDN -Server $Server -Properties 'msDS-ManagedAccountPrecededByLink', 'msDS-DelegatedMSAState', msDS-GroupMSAMembership, userAccountControl, whenCreated
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$o | Format-List * | Out-String | Set-Content -Path (Join-Path $BackupDirectory "RMP-ACL-027_$stamp.txt") -Encoding UTF8 -WhatIf:$false
if ($PSCmdlet.ShouldProcess($DmsaDN, 'Désactiver le dMSA')) {
    Set-ADObject -Identity $o -Server $Server -Replace @{ userAccountControl = ($o.userAccountControl -bor 2) }
}
```

</details>

### RMP-ACL-005

**Chemins de contrôle indirects vers le Tier 0**

*Indirect control paths to Tier 0*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 7 |
| Statut | stable (révision 2) |
| Collection | `control_paths` |
| Sources requises | `ldap`, `ldap_sd` |
| Références | MITRE ATT&CK T1222.001, T1098 |

Un principal non privilégié atteint un objet Tier 0 en enchaînant plusieurs droits abusables et appartenances : par exemple, ajouter un membre à un groupe qui peut réinitialiser le mot de passe d'un administrateur. Chaque maillon paraît anodin isolément ; la chaîne donne le contrôle du domaine. Le chemin rapporté est le plus court ; d'autres peuvent exister.

Condition :

```
!obj.direct && !obj.openToAll && !obj.sourceForeignAdmin
```

**Correction** (effort 3) : Couper le chemin au maillon le plus simple à corriger, en général le premier droit (objet indiqué dans firstTargetDn) : retirer l'ACE, ou sortir le principal du groupe. Relancer l'analyse : un autre chemin plus long peut apparaître.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-ACL-005 - Affiche puis retire les ACE explicites d'un principal sur un objet.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. L'ACL de l'objet est
    sauvegardée en SDDL. Seules les ACE explicites (non héritées) accordées à
    -Trustee sont retirées : une ACE héritée se corrige sur le conteneur
    parent (ou sur AdminSDHolder pour un compte protégé, adminCount = 1).
    Si -Trustee est propriétaire de l'objet, -ResetOwner rend la propriété
    à Domain Admins.
.EXAMPLE
    .\RMP-ACL-005.ps1 -TargetDN 'CN=Domain Admins,CN=Users,DC=corp,DC=local' -Trustee 'CORP\IT Ops' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $TargetDN,
    [Parameter(Mandatory = $true)] [string] $Trustee,
    [switch] $ResetOwner,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
if (-not (Get-PSDrive -Name RMPAD -ErrorAction SilentlyContinue)) {
    New-PSDrive -Name RMPAD -PSProvider ActiveDirectory -Root '//RootDSE/' -Server $Server -WhatIf:$false | Out-Null
}
$path = "RMPAD:\$TargetDN"
$acl = Get-Acl -Path $path
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$acl.Sddl | Set-Content -Path (Join-Path $BackupDirectory "RMP-ACL-005_$stamp.sddl") -Encoding UTF8 -WhatIf:$false
$sid = (New-Object System.Security.Principal.NTAccount($Trustee)).Translate([System.Security.Principal.SecurityIdentifier])
$mine = @($acl.Access | Where-Object { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $sid })
$mine | Format-Table AccessControlType, ActiveDirectoryRights, ObjectType, IsInherited -AutoSize
$changed = $false
foreach ($ace in $mine) {
    if ($ace.IsInherited) { Write-Warning "ACE héritée ($($ace.ActiveDirectoryRights)) : à corriger sur le parent ou AdminSDHolder."; continue }
    if ($ace.AccessControlType -eq 'Allow') { [void]$acl.RemoveAccessRuleSpecific($ace); $changed = $true }
}
$owner = (New-Object System.Security.Principal.NTAccount($acl.Owner)).Translate([System.Security.Principal.SecurityIdentifier])
if ($ResetOwner -and $owner -eq $sid) {
    $acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier("$((Get-ADDomain -Server $Server).DomainSID)-512")))
    $changed = $true
}
if ($changed -and $PSCmdlet.ShouldProcess($TargetDN, "Retirer les droits de $Trustee")) { Set-Acl -Path $path -AclObject $acl }
```

</details>

### RMP-ACL-009

**Principaux hors tiering contrôlant directement un objet Tier 1**

*Principals outside the tiering model directly controlling a Tier 1 object*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 7 |
| Statut | stable (révision 1) |
| Collection | `tier1_paths` |
| Sources requises | `ldap`, `ldap_sd` |
| Références | MITRE ATT&CK T1222.001, T1098, T1484.001 |

Un principal qui n'appartient ni au Tier 0 ni au Tier 1 (compte ou groupe rangé hors des UO de tiering, ou principal ouvert à tous) détient un droit abusable sur un objet Tier 1, ou est membre direct d'un groupe Tier 1. Les objets Tier 1 sont ceux rangés sous l'UO Tier 1 (détectée par son nom T1, Tier 1… ou donnée par --tier1-ou) : comptes et groupes d'administration des serveurs, serveurs, sous-UO, ainsi que les GPO liées à ces UO. Une délégation sur l'UO (ACL héritées, liaison d'une GPO) ou le droit de modifier une GPO liée suffit à exécuter du code sur les serveurs avec les droits SYSTEM, puis à récupérer les secrets des administrateurs Tier 1 qui s'y connectent. Les chemins qui atteignent déjà le Tier 0 relèvent de RMP-ACL-003 à 006 et ne sont pas répétés.

Condition :

```
obj.direct || obj.length == 1
```

**Correction** (effort 2) : Retirer le droit indiqué sur le premier objet du chemin (firstTargetDn : UO Tier 1, GPO liée, compte, groupe ou serveur Tier 1). Pour une GPO, vérifier aussi les droits sur son dossier SYSVOL. Pour un membre d'un groupe Tier 1, le retirer du groupe. Si la délégation est voulue, le principal doit lui-même relever du Tier 1 : compte dédié, rangé sous l'UO Tier 1, utilisé depuis un poste d'administration Tier 1.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-ACL-009 - Retire les ACE explicites d'un principal sur un objet Tier 1,
    ou retire un membre d'un groupe Tier 1.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier.
    Jeu « ACE » (-TargetDN, -Trustee) : l'ACL de l'objet est sauvegardée en
    SDDL, puis seules les ACE explicites d'autorisation accordées à -Trustee
    sont retirées ; une ACE héritée se corrige sur l'UO parente indiquée.
    Jeu « Membre » (-GroupDN, -Member) : la liste des membres directs est
    sauvegardée, puis -Member est retiré du groupe.
.EXAMPLE
    .\RMP-ACL-009.ps1 -TargetDN 'OU=SERVERS,OU=T1,OU=ADMIN,DC=corp,DC=local' -Trustee 'CORP\Helpdesk' -Apply
.EXAMPLE
    .\RMP-ACL-009.ps1 -GroupDN 'CN=GG-ADM-T1,OU=GROUPS,OU=T1,OU=ADMIN,DC=corp,DC=local' -Member 'jdupont' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High', DefaultParameterSetName = 'Ace')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Ace')] [string] $TargetDN,
    [Parameter(Mandatory = $true, ParameterSetName = 'Ace')] [string] $Trustee,
    [Parameter(Mandatory = $true, ParameterSetName = 'Member')] [string] $GroupDN,
    [Parameter(Mandatory = $true, ParameterSetName = 'Member')] [string] $Member,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
if ($PSCmdlet.ParameterSetName -eq 'Member') {
    $members = Get-ADGroupMember -Identity $GroupDN -Server $Server
    $members | Select-Object Name, SamAccountName, ObjectClass, DistinguishedName |
        Export-Csv -Path (Join-Path $BackupDirectory "RMP-ACL-009_members_$stamp.csv") -NoTypeInformation -Encoding UTF8 -WhatIf:$false
    if ($PSCmdlet.ShouldProcess($GroupDN, "Retirer $Member")) {
        Remove-ADGroupMember -Identity $GroupDN -Members $Member -Server $Server -Confirm:$false
    }
    return
}
if (-not (Get-PSDrive -Name RMPAD -ErrorAction SilentlyContinue)) {
    New-PSDrive -Name RMPAD -PSProvider ActiveDirectory -Root '//RootDSE/' -Server $Server -WhatIf:$false | Out-Null
}
$path = "RMPAD:\$TargetDN"
$acl = Get-Acl -Path $path
$acl.Sddl | Set-Content -Path (Join-Path $BackupDirectory "RMP-ACL-009_$stamp.sddl") -Encoding UTF8 -WhatIf:$false
$sid = (New-Object System.Security.Principal.NTAccount($Trustee)).Translate([System.Security.Principal.SecurityIdentifier])
$mine = @($acl.Access | Where-Object {
    try { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $sid } catch { $false } })
$mine | Format-Table AccessControlType, ActiveDirectoryRights, ObjectType, InheritanceType, IsInherited -AutoSize
$changed = $false
foreach ($ace in $mine) {
    if ($ace.IsInherited) { Write-Warning "ACE héritée ($($ace.ActiveDirectoryRights)) : à corriger sur l'UO parente."; continue }
    if ($ace.AccessControlType -eq 'Allow') { [void]$acl.RemoveAccessRuleSpecific($ace); $changed = $true }
}
if ($changed -and $PSCmdlet.ShouldProcess($TargetDN, "Retirer les droits de $Trustee")) { Set-Acl -Path $path -AclObject $acl }
```

</details>

### RMP-ACL-012

**Mot de passe d'un compte de service géré lisible par tous**

*Managed service account password retrievable by everyone*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 7 |
| Statut | stable (révision 1) |
| Collection | `managed_service_accounts` |
| Sources requises | `ldap`, `ldap_msa` |
| Références | MITRE ATT&CK T1555, T1078.002 |

Le mot de passe d'un gMSA ou d'un dMSA peut être récupéré (msDS-ManagedPassword) par un principal ouvert à tous : Domain Users, Domain Computers, Authenticated Users, Everyone… Tout compte du domaine, y compris un compte ordinateur créé par un simple utilisateur grâce à MachineAccountQuota, obtient alors le mot de passe du compte de service et tous ses droits : appartenances, accès aux serveurs où tourne le service, délégations. Le cas d'un compte privilégié relève de RMP-ACL-006 (chemin ouvert à tous vers le Tier 0) et n'est pas répété ici.

Condition :

```
!obj.privileged && len(obj.openReaders) > 0
```

**Correction** (effort 1) : Retirer le principal ouvert à tous de PrincipalsAllowedToRetrieveManagedPassword et n'y laisser que les ordinateurs qui exécutent le service (ou un groupe dédié qui ne contient qu'eux). Si le mot de passe a pu être lu, le renouveler (Reset-ADServiceAccountPassword) une fois la liste corrigée.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-ACL-012 - Retire un principal ouvert à tous des lecteurs du mot de passe d'un gMSA ou dMSA.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. Le descripteur
    msDS-GroupMSAMembership du compte (PrincipalsAllowedToRetrieveManagedPassword)
    est affiché puis sauvegardé en SDDL. -Remove retire toutes les ACE des
    principaux indiqués ; -Add autorise des principaux (ordinateurs qui
    exécutent le service, ou groupe qui ne contient qu'eux). Un nom
    (DOMAINE\nom, nom$ pour un ordinateur) ou un SID est accepté.
    Les serveurs retirés ne pourront plus démarrer le service : vérifier
    d'abord où le compte est utilisé (Test-ADServiceAccount sur chaque serveur).
.EXAMPLE
    .\RMP-ACL-012.ps1 -Identity 'gmsa-sql$' -Remove 'CORP\Domain Computers' -Add 'CORP\GG-SRV-SQL' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $Identity,
    [string[]] $Remove = @(),
    [string[]] $Add = @(),
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
function ConvertTo-Sid([string] $Name) {
    if ($Name -match '^S-1-') { return New-Object System.Security.Principal.SecurityIdentifier($Name) }
    (New-Object System.Security.Principal.NTAccount($Name)).Translate([System.Security.Principal.SecurityIdentifier])
}
$msa = Get-ADServiceAccount -Identity $Identity -Properties 'msDS-GroupMSAMembership' -Server $Server
$raw = $msa.'msDS-GroupMSAMembership'
$sd = New-Object System.DirectoryServices.ActiveDirectorySecurity
if ($raw -is [System.DirectoryServices.ActiveDirectorySecurity]) {
    $sd.SetSecurityDescriptorBinaryForm($raw.GetSecurityDescriptorBinaryForm())
} elseif ($raw) {
    $sd.SetSecurityDescriptorBinaryForm([byte[]]$raw)
}
Write-Host "Lecteurs actuels du mot de passe de $($msa.SamAccountName) :"
$sd.GetAccessRules($true, $false, [System.Security.Principal.NTAccount]) |
    Format-Table IdentityReference, AccessControlType, ActiveDirectoryRights -AutoSize
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$sd.Sddl | Set-Content -Path (Join-Path $BackupDirectory "RMP-ACL-012_$($msa.SamAccountName.TrimEnd('$'))_$stamp.sddl") -Encoding UTF8 -WhatIf:$false
if ($Remove.Count -eq 0 -and $Add.Count -eq 0) { Write-Warning 'Rien à modifier : indiquez -Remove et/ou -Add.'; return }
foreach ($name in $Remove) { $sd.PurgeAccessRules((ConvertTo-Sid $name)) }
foreach ($name in $Add) {
    $rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule((ConvertTo-Sid $name), 'GenericAll', 'Allow')
    $sd.AddAccessRule($rule)
}
Write-Host 'Lecteurs après modification :'
$sd.GetAccessRules($true, $false, [System.Security.Principal.NTAccount]) |
    Format-Table IdentityReference, AccessControlType, ActiveDirectoryRights -AutoSize
if ($PSCmdlet.ShouldProcess($msa.DistinguishedName, 'Remplacer msDS-GroupMSAMembership')) {
    Set-ADServiceAccount -Identity $msa.DistinguishedName -Server $Server `
        -Replace @{ 'msDS-GroupMSAMembership' = [byte[]]$sd.GetSecurityDescriptorBinaryForm() }
}
```

</details>

### RMP-ACL-013

**Compte de service géré du Tier 0 lisible hors du Tier 0**

*Tier 0 managed service account password retrievable outside Tier 0*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 7 |
| Statut | stable (révision 1) |
| Collection | `managed_service_accounts` |
| Sources requises | `ldap`, `ldap_msa` |
| Références | MITRE ATT&CK T1555, T1078.002 |

Un gMSA ou un dMSA rangé sous l'UO Tier 0 (sans être membre d'un groupe privilégié) autorise un principal qui n'appartient pas au Tier 0 à récupérer son mot de passe : serveur ou groupe du Tier 1, poste ou compte du Tier 2, principal hors tiering. Les comptes de service du Tier 0 tournent sur des serveurs du Tier 0 et ne doivent être lisibles que par eux ; sinon la compromission d'un serveur d'un tier inférieur donne un compte du Tier 0. Les lecteurs ouverts à tous relèvent de RMP-ACL-012, les comptes privilégiés de RMP-ACL-003 et 005 (chemins de contrôle vers le Tier 0, droit ReadGMSAPassword).

Condition :

```
obj.tier == "tier0" && !obj.privileged && len(obj.outsideTier0Readers) > 0
```

**Correction** (effort 1) : Ne laisser dans PrincipalsAllowedToRetrieveManagedPassword que des serveurs du Tier 0 (ou un groupe du Tier 0 qui ne contient qu'eux). Si le service doit tourner sur un serveur d'un autre tier, créer un compte de service propre à ce tier, rangé sous son UO. Renouveler ensuite le mot de passe (Reset-ADServiceAccountPassword).

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-ACL-013 - Retire un lecteur hors Tier 0 du mot de passe d'un gMSA ou dMSA du Tier 0.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. Le descripteur
    msDS-GroupMSAMembership du compte (PrincipalsAllowedToRetrieveManagedPassword)
    est affiché puis sauvegardé en SDDL. -Remove retire toutes les ACE des
    principaux indiqués ; -Add autorise des principaux (ordinateurs qui
    exécutent le service, ou groupe qui ne contient qu'eux). Un nom
    (DOMAINE\nom, nom$ pour un ordinateur) ou un SID est accepté.
    Les serveurs retirés ne pourront plus démarrer le service : vérifier
    d'abord où le compte est utilisé (Test-ADServiceAccount sur chaque serveur).
.EXAMPLE
    .\RMP-ACL-013.ps1 -Identity 'gmsa-adfs$' -Remove 'CORP\SRV-T1-APP01$' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $Identity,
    [string[]] $Remove = @(),
    [string[]] $Add = @(),
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
function ConvertTo-Sid([string] $Name) {
    if ($Name -match '^S-1-') { return New-Object System.Security.Principal.SecurityIdentifier($Name) }
    (New-Object System.Security.Principal.NTAccount($Name)).Translate([System.Security.Principal.SecurityIdentifier])
}
$msa = Get-ADServiceAccount -Identity $Identity -Properties 'msDS-GroupMSAMembership' -Server $Server
$raw = $msa.'msDS-GroupMSAMembership'
$sd = New-Object System.DirectoryServices.ActiveDirectorySecurity
if ($raw -is [System.DirectoryServices.ActiveDirectorySecurity]) {
    $sd.SetSecurityDescriptorBinaryForm($raw.GetSecurityDescriptorBinaryForm())
} elseif ($raw) {
    $sd.SetSecurityDescriptorBinaryForm([byte[]]$raw)
}
Write-Host "Lecteurs actuels du mot de passe de $($msa.SamAccountName) :"
$sd.GetAccessRules($true, $false, [System.Security.Principal.NTAccount]) |
    Format-Table IdentityReference, AccessControlType, ActiveDirectoryRights -AutoSize
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$sd.Sddl | Set-Content -Path (Join-Path $BackupDirectory "RMP-ACL-013_$($msa.SamAccountName.TrimEnd('$'))_$stamp.sddl") -Encoding UTF8 -WhatIf:$false
if ($Remove.Count -eq 0 -and $Add.Count -eq 0) { Write-Warning 'Rien à modifier : indiquez -Remove et/ou -Add.'; return }
foreach ($name in $Remove) { $sd.PurgeAccessRules((ConvertTo-Sid $name)) }
foreach ($name in $Add) {
    $rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule((ConvertTo-Sid $name), 'GenericAll', 'Allow')
    $sd.AddAccessRule($rule)
}
Write-Host 'Lecteurs après modification :'
$sd.GetAccessRules($true, $false, [System.Security.Principal.NTAccount]) |
    Format-Table IdentityReference, AccessControlType, ActiveDirectoryRights -AutoSize
if ($PSCmdlet.ShouldProcess($msa.DistinguishedName, 'Remplacer msDS-GroupMSAMembership')) {
    Set-ADServiceAccount -Identity $msa.DistinguishedName -Server $Server `
        -Replace @{ 'msDS-GroupMSAMembership' = [byte[]]$sd.GetSecurityDescriptorBinaryForm() }
}
```

</details>

### RMP-ACL-016

**Mot de passe LAPS lisible par tous**

*LAPS password readable by everyone*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 7 |
| Statut | stable (révision 1) |
| Collection | `laps_readers` |
| Sources requises | `ldap`, `ldap_sd`, `ldap_schema` |
| Références | MITRE ATT&CK T1555, T1078.003 |

Le mot de passe LAPS d'un ordinateur peut être lu par un principal ouvert à tous : Domain Users, Domain Computers, Authenticated Users, Everyone… N'importe quel compte du domaine devient administrateur local de l'ordinateur, ce qui annule l'intérêt de LAPS. Le cas d'un ordinateur privilégié (contrôleur de domaine…) relève de RMP-ACL-006.

Portée (objets examinés) :

```
!obj.privileged
```

Condition :

```
len(obj.openReaders) > 0
```

**Correction** (effort 2) : Retirer la délégation de lecture accordée au principal ouvert à tous et la réserver aux administrateurs du tier de l'ordinateur (Set-LapsADReadPasswordPermission sur l'UO). Renouveler ensuite les mots de passe des ordinateurs concernés.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-ACL-016 - Retire la lecture du mot de passe LAPS accordée à un principal ouvert à tous.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. L'ACL de -TargetDN (UO où
    la lecture a été déléguée, ou ordinateur) est sauvegardée en SDDL, puis
    les ACE explicites d'autorisation de -Trustee qui portent sur un attribut
    LAPS (ms-Mcs-AdmPwd, msLAPS-Password, msLAPS-EncryptedPassword,
    msLAPS-EncryptedDSRMPassword) sont retirées. Les ACE larges (contrôle
    total, tous les droits étendus) donnent aussi la lecture, mais d'autres
    droits avec elle : elles ne sont retirées qu'avec -IncludeBroad.
    Une ACE héritée se corrige sur l'UO parente ; Find-LapsADExtendedRights
    (Windows LAPS) ou Find-AdmPwdExtendedRights (LAPS historique) montre
    où la lecture est accordée.
.EXAMPLE
    .\RMP-ACL-016.ps1 -TargetDN 'OU=WORKSTATIONS,DC=corp,DC=local' -Trustee 'CORP\Domain Users' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $TargetDN,
    [Parameter(Mandatory = $true)] [string] $Trustee,
    [switch] $IncludeBroad,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$schemaNC = (Get-ADRootDSE -Server $Server).schemaNamingContext
$lapsGuids = @{}
Get-ADObject -SearchBase $schemaNC -Server $Server -Properties lDAPDisplayName, schemaIDGUID -LDAPFilter `
    '(|(lDAPDisplayName=ms-Mcs-AdmPwd)(lDAPDisplayName=msLAPS-Password)(lDAPDisplayName=msLAPS-EncryptedPassword)(lDAPDisplayName=msLAPS-EncryptedDSRMPassword))' |
    ForEach-Object { $lapsGuids[[guid]$_.schemaIDGUID] = $_.lDAPDisplayName }
if ($lapsGuids.Count -eq 0) { Write-Warning 'Aucun attribut LAPS dans le schéma.'; return }
if (-not (Get-PSDrive -Name RMPAD -ErrorAction SilentlyContinue)) {
    New-PSDrive -Name RMPAD -PSProvider ActiveDirectory -Root '//RootDSE/' -Server $Server -WhatIf:$false | Out-Null
}
$path = "RMPAD:\$TargetDN"
$acl = Get-Acl -Path $path
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$acl.Sddl | Set-Content -Path (Join-Path $BackupDirectory "RMP-ACL-016_$stamp.sddl") -Encoding UTF8 -WhatIf:$false
if ($Trustee -match '^S-1-') { $sid = New-Object System.Security.Principal.SecurityIdentifier($Trustee) }
else { $sid = (New-Object System.Security.Principal.NTAccount($Trustee)).Translate([System.Security.Principal.SecurityIdentifier]) }
$mine = @($acl.Access | Where-Object {
    try { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $sid } catch { $false } })
$mine | Format-Table AccessControlType, ActiveDirectoryRights, ObjectType, InheritanceType, IsInherited -AutoSize
$changed = $false
foreach ($ace in $mine) {
    if ($ace.AccessControlType -ne 'Allow') { continue }
    $rights = $ace.ActiveDirectoryRights
    $onLaps = $lapsGuids.ContainsKey($ace.ObjectType)
    $broad = ($ace.ObjectType -eq [guid]::Empty) -and
        (($rights -band [System.DirectoryServices.ActiveDirectoryRights]::GenericAll) -or
         ($rights -band [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight))
    if (-not $onLaps -and -not $broad) { continue }
    if ($ace.IsInherited) { Write-Warning "ACE héritée ($rights) : à corriger sur l'UO parente."; continue }
    if ($broad -and -not $IncludeBroad) { Write-Warning "ACE large ($rights) conservée : ajoutez -IncludeBroad pour la retirer."; continue }
    if ($onLaps) { Write-Host "Lecture de $($lapsGuids[$ace.ObjectType]) retirée." }
    [void]$acl.RemoveAccessRuleSpecific($ace); $changed = $true
}
if ($changed -and $PSCmdlet.ShouldProcess($TargetDN, "Retirer la lecture LAPS de $Trustee")) { Set-Acl -Path $path -AclObject $acl }
```

</details>

### RMP-ACL-019

**Réinitialisation des mots de passe déléguée sur tout le domaine**

*Password reset delegated over the whole domain*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 7 |
| Statut | stable (révision 1) |
| Collection | `delegations` |
| Sources requises | `ldap`, `ldap_sd` |
| Références | MITRE ATT&CK T1098, T1222.001 |

Un principal non privilégié peut réinitialiser le mot de passe des comptes utilisateur de tout le domaine : la délégation (droit « Réinitialiser le mot de passe », tous les droits étendus ou contrôle total, héritable vers les utilisateurs) est posée à la racine du domaine ou sur le conteneur par défaut CN=Users. Seuls les comptes protégés par AdminSDHolder y échappent : les administrateurs du Tier 1 et du Tier 2, les comptes de service et les comptes sensibles non membres d'un groupe privilégié sont réinitialisables. Une assistance doit recevoir ce droit sur les seules UO des utilisateurs bureautiques.

Condition :

```
obj.resetPassword && (obj.containerKind == "domain" || hasPrefix(lower(obj.containerDn), "cn=users,"))
```

**Correction** (effort 2) : Retirer la délégation de la racine du domaine (ou de CN=Users) et la reposer sur les UO des utilisateurs bureautiques seulement (assistant Délégation de contrôle, classe « Objets Utilisateur »). Déplacer les comptes encore rangés dans CN=Users vers ces UO ou vers celle de leur tier.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-ACL-019 - Retire une délégation de réinitialisation de mot de passe posée sur tout le domaine.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. L'ACL de -TargetDN (racine
    du domaine, UO ou conteneur) est sauvegardée en SDDL, puis les ACE
    explicites d'autorisation accordées à -Trustee sont affichées.
    Elles sont retirées ; avec -ResetPasswordOnly, seules les ACE de
    réinitialisation de mot de passe et de droits étendus le sont. Reposer
    ensuite la délégation sur l'UO des comptes concernés.
    Une ACE héritée se corrige sur le parent.
.EXAMPLE
    .\RMP-ACL-019.ps1 -TargetDN 'DC=corp,DC=local' -Trustee 'CORP\Helpdesk' -ResetPasswordOnly -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $TargetDN,
    [Parameter(Mandatory = $true)] [string] $Trustee,
    [switch] $ResetPasswordOnly,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
function ConvertTo-Sid([string] $Name) {
    if ($Name -match '^S-1-') { return New-Object System.Security.Principal.SecurityIdentifier($Name) }
    (New-Object System.Security.Principal.NTAccount($Name)).Translate([System.Security.Principal.SecurityIdentifier])
}
if (-not (Get-PSDrive -Name RMPAD -ErrorAction SilentlyContinue)) {
    New-PSDrive -Name RMPAD -PSProvider ActiveDirectory -Root '//RootDSE/' -Server $Server -WhatIf:$false | Out-Null
}
$path = "RMPAD:\$TargetDN"
$acl = Get-Acl -Path $path
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$acl.Sddl | Set-Content -Path (Join-Path $BackupDirectory "RMP-ACL-019_$stamp.sddl") -Encoding UTF8 -WhatIf:$false
$sid = ConvertTo-Sid $Trustee
$mine = @($acl.Access | Where-Object {
    -not $_.IsInherited -and $_.AccessControlType -eq 'Allow' -and
    $(try { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $sid } catch { $false }) })
$mine | Format-Table ActiveDirectoryRights, ObjectType, InheritanceType, InheritedObjectType -AutoSize
if ($mine.Count -eq 0) { Write-Warning "Aucune ACE explicite de $Trustee sur $TargetDN."; return }
$filtered = @($mine)
if ($ResetPasswordOnly) {
    $reset = [guid]'00299570-246d-11d0-a768-00aa006e0529'
    $filtered = @($mine | Where-Object { $_.ObjectType -eq $reset -or $_.ObjectType -eq [guid]::Empty })
}
foreach ($ace in $filtered) { [void]$acl.RemoveAccessRuleSpecific($ace) }
if ($filtered.Count -gt 0 -and $PSCmdlet.ShouldProcess($TargetDN, "Retirer $($filtered.Count) ACE de $Trustee")) {
    Set-Acl -Path $path -AclObject $acl
}
```

</details>

### RMP-ACL-021

**Administrateurs d'un autre domaine de la forêt contrôlant un objet Tier 0**

*Administrators of another domain of the forest control a Tier 0 object*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `control_paths` |
| Sources requises | `ldap`, `ldap_sd`, `ldap_forest` |
| Références | MITRE ATT&CK T1222.001, T1078.002 |

Un compte ou un groupe privilégié d'un autre domaine de la forêt (Admins du domaine de ce domaine, par exemple) détient sur un objet Tier 0 du domaine audité un droit de contrôle (GenericAll, WriteDacl, ajout de membre, DCSync…), directement ou par un chemin. Le domaine audité ne peut alors pas être plus sûr que l'autre domaine. Les droits que Windows accorde par défaut à Enterprise Admins ne sont pas signalés. La règle n'est évaluée que sur une collecte de forêt (collect --forest).

Condition :

```
obj.sourceForeignAdmin
```

**Correction** (effort 2) : Retirer le droit accordé au principal de l'autre domaine sur l'objet (ou sur l'objet intermédiaire du chemin). Si l'administration croisée est voulue, la confier à un groupe Tier 0 du domaine audité dont les membres sont des comptes de ce domaine.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-ACL-021 - Retire les ACE explicites d'un principal d'un autre domaine sur un objet.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. L'ACL de l'objet est
    sauvegardée en SDDL avant toute modification. Les ACE héritées ne sont
    pas modifiées : traiter l'objet parent indiqué par le chemin.
.EXAMPLE
    .\RMP-ACL-021.ps1 -ObjectDN 'CN=Admins du domaine,CN=Users,DC=corp,DC=local' -Trustee 'EMEA\Admins du domaine' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $ObjectDN,
    [Parameter(Mandatory = $true)] [string] $Trustee,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
if (-not (Get-PSDrive -Name RMPAD -ErrorAction SilentlyContinue)) {
    New-PSDrive -Name RMPAD -PSProvider ActiveDirectory -Root '//RootDSE/' -Server $Server -WhatIf:$false | Out-Null
}
$path = "RMPAD:\$ObjectDN"
$acl = Get-Acl -Path $path
$acl.Sddl | Set-Content -Path (Join-Path $BackupDirectory "RMP-ACL-021_$(Get-Date -Format 'yyyyMMdd-HHmmss').sddl") -Encoding UTF8 -WhatIf:$false
$sid = (New-Object System.Security.Principal.NTAccount($Trustee)).Translate([System.Security.Principal.SecurityIdentifier])
$aces = @($acl.Access | Where-Object { -not $_.IsInherited -and $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $sid })
$aces | Format-Table IdentityReference, ActiveDirectoryRights, ObjectType, AccessControlType -AutoSize
if ($aces.Count -eq 0) { Write-Host 'Aucune ACE explicite pour ce principal.'; return }
foreach ($ace in $aces) { [void]$acl.RemoveAccessRuleSpecific($ace) }
if ($PSCmdlet.ShouldProcess($ObjectDN, "Retirer $($aces.Count) ACE de $Trustee")) { Set-Acl -Path $path -AclObject $acl }
```

</details>

### RMP-ACL-022

**Chemin vers le Tier 0 passant par une délégation Kerberos**

*Path to Tier 0 through Kerberos delegation*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 8 |
| Statut | stable (révision 1) |
| Collection | `attack_paths` |
| Sources requises | `ldap`, `ldap_sd` |
| Références | MITRE ATT&CK T1558, T1134.001 |

Un principal non privilégié atteint le Tier 0 en enchaînant, entre autres, une délégation Kerberos : RBCD (msDS-AllowedToActOnBehalfOfOtherIdentity), délégation contrainte vers l'hôte d'un service, ou délégation non contrainte combinée à la coercition d'un contrôleur de domaine. Chaque maillon paraît anodin isolément ; la chaîne donne le contrôle du domaine. Le chemin rapporté est le plus court ; les chemins qui ne tiennent que par une condition non vérifiée sont affichés dans le rapport sans compter dans le score.

Condition :

```
obj.viaKerberos && !obj.conditional && !obj.sourceForeignAdmin
```

**Correction** (effort 3) : Couper le chemin au maillon le plus simple : retirer le principal de msDS-AllowedToActOnBehalfOfOtherIdentity de la cible, retirer le SPN de msDS-AllowedToDelegateTo, supprimer la délégation non contrainte (utiliser la contrainte basée sur les ressources) ou protéger les comptes sensibles (Protected Users, « compte sensible, ne peut pas être délégué »).

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-ACL-022 - Liste les comptes avec délégation Kerberos.
.DESCRIPTION
    Lecture seule : aucun changement n'est effectué. Le correctif dépend du
    maillon choisi pour couper le chemin (voir les pas du constat).
#>
[CmdletBinding()]
param(
    [string] $Server = (Get-ADDomainController -Discover).HostName[0]
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Get-ADObject -Server $Server -LDAPFilter '(|(msDS-AllowedToDelegateTo=*)(msDS-AllowedToActOnBehalfOfOtherIdentity=*)(userAccountControl:1.2.840.113556.1.4.803:=524288))' `
    -Properties sAMAccountName, userAccountControl, 'msDS-AllowedToDelegateTo' |
    Select-Object sAMAccountName, userAccountControl, @{n='AllowedToDelegateTo';e={$_.'msDS-AllowedToDelegateTo' -join ', '}} |
    Format-Table -AutoSize
```

</details>

### RMP-ACL-023

**Chemin vers le Tier 0 passant par AD CS**

*Path to Tier 0 through AD CS*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 8 |
| Statut | stable (révision 1) |
| Collection | `attack_paths` |
| Sources requises | `ldap`, `ldap_sd` |
| Références | MITRE ATT&CK T1558, T1134.001 |

Un principal non privilégié atteint le Tier 0 grâce à AD CS : inscription à un modèle qui permet d'obtenir un certificat d'authentification au nom d'un autre compte (ESC1, ESC6), écriture sur un modèle (ESC4) ou sur l'autorité (ESC5), ou gestion de l'autorité (ESC7), éventuellement après d'autres pas (groupes, droits). Le certificat obtenu permet de s'authentifier comme un administrateur du domaine. Le chemin rapporté est le plus court ; les chemins qui ne tiennent que par une condition non vérifiée sont affichés sans compter dans le score.

Condition :

```
obj.viaAdcs && !obj.viaKerberos && !obj.conditional && !obj.sourceForeignAdmin
```

**Correction** (effort 3) : Couper le chemin au maillon le plus simple : retirer l'inscription du principal sur le modèle vulnérable (ou exiger l'approbation d'un gestionnaire, retirer l'indicateur « le demandeur fournit le sujet »), retirer les droits d'écriture sur le modèle ou l'autorité, retirer les droits de gestion de l'autorité. Voir RMP-PKI-001, 004, 007 et 010.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-ACL-023 - Liste les modèles de certificat et leurs indicateurs.
.DESCRIPTION
    Lecture seule : aucun changement n'est effectué. Le correctif dépend du
    maillon choisi pour couper le chemin (voir les pas du constat).
#>
[CmdletBinding()]
param(
    [string] $Server = (Get-ADDomainController -Discover).HostName[0]
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$cfg = (Get-ADRootDSE -Server $Server).configurationNamingContext
Get-ADObject -Server $Server -SearchBase "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg" `
    -LDAPFilter '(objectClass=pKICertificateTemplate)' -Properties 'msPKI-Certificate-Name-Flag', 'msPKI-Enrollment-Flag' |
    Select-Object Name, 'msPKI-Certificate-Name-Flag', 'msPKI-Enrollment-Flag' | Format-Table -AutoSize
```

</details>

### RMP-ACL-024

**Chemin vers le Tier 0 passant par un administrateur local imposé par GPO**

*Path to Tier 0 through a GPO-enforced local administrator*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 8 |
| Statut | stable (révision 1) |
| Collection | `attack_paths` |
| Sources requises | `ldap`, `ldap_sd`, `smb_gpo_content` |
| Références | MITRE ATT&CK T1078.002, T1484.001 |

Un principal non privilégié atteint le Tier 0 en étant ajouté par GPO au groupe Administrateurs local d'un ordinateur : il prend le contrôle de la machine et de son compte, puis suit les droits de ce compte (ou la machine est elle-même du Tier 0). Les administrateurs ajoutés à la main et les sessions ouvertes ne sont pas collectés. Le chemin rapporté est le plus court ; les chemins qui ne tiennent que par une condition non vérifiée sont affichés sans compter dans le score.

Condition :

```
obj.viaLocalAdmin && !obj.conditional && !obj.sourceForeignAdmin
```

**Correction** (effort 2) : Retirer le principal du groupe Administrateurs local dans la GPO citée (groupes restreints ou préférences), ou réserver l'administration de la machine à un groupe du même tier. Couper sinon le maillon suivant du chemin.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules GroupPolicy
<#
.SYNOPSIS
    RMP-ACL-024 - Liste les GPO et leurs liens.
.DESCRIPTION
    Lecture seule : aucun changement n'est effectué. La GPO à corriger est
    nommée dans les pas du constat.
#>
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Get-GPO -All | Select-Object DisplayName, GpoStatus, ModificationTime | Format-Table -AutoSize
```

</details>

### RMP-ACL-026

**Compte hors Tier 0 pouvant créer un dMSA dans une UO ou un conteneur**

*Non-Tier 0 principal able to create a dMSA in an OU or container*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `dmsa_creators` |
| Sources requises | `ldap`, `ldap_sd`, `ldap_schema` |
| Références | MITRE ATT&CK T1098, T1078.002 ; <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-53779> |

Avec au moins un contrôleur de domaine Windows Server 2025, qui peut créer un compte de service géré délégué (dMSA) et écrire sur un compte peut s'en faire le successeur et hériter de ses droits (BadSuccessor, CVE-2025-53779). Le correctif exige désormais les deux droits, il ne supprime pas l'abus. Seules les ACE explicites sont lues. Sans DC 2025 la règle est conforme.

Condition :

```
!obj.unread
```

**Correction** (effort 2) : Retirer le droit de création d'objets (ou le contrôle total) sur cette UO, ou le limiter aux classes réellement nécessaires.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-ACL-026 - Retire les ACE explicites d'un principal sur une UO.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. L'ACL est sauvegardée en
    SDDL avant modification. Vérifier la liste affichée : la délégation
    retirée peut servir à l'administration courante.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $TargetDN,
    [Parameter(Mandatory = $true)] [string] $Trustee,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
if (-not (Get-PSDrive -Name RMPAD -ErrorAction SilentlyContinue)) {
    New-PSDrive -Name RMPAD -PSProvider ActiveDirectory -Root '//RootDSE/' -Server $Server -WhatIf:$false | Out-Null
}
$path = "RMPAD:\$TargetDN"
$acl = Get-Acl -Path $path
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$acl.Sddl | Set-Content -Path (Join-Path $BackupDirectory "RMP-ACL-026_$stamp.sddl") -Encoding UTF8 -WhatIf:$false
$sid = (New-Object System.Security.Principal.NTAccount($Trustee)).Translate([System.Security.Principal.SecurityIdentifier])
$mine = @($acl.Access | Where-Object {
    try { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $sid } catch { $false } })
$mine = @($mine | Where-Object { -not $_.IsInherited -and $_.AccessControlType -eq 'Allow' -and
    ($_.ActiveDirectoryRights -band [System.DirectoryServices.ActiveDirectoryRights]::CreateChild) })
$mine | Format-Table ActiveDirectoryRights, ObjectType, InheritanceType -AutoSize
foreach ($ace in $mine) { [void]$acl.RemoveAccessRuleSpecific($ace) }
if ($mine.Count -and $PSCmdlet.ShouldProcess($TargetDN, "Retirer les droits de création de $Trustee")) {
    Set-Acl -Path $path -AclObject $acl
}
```

</details>

### RMP-ACL-002

**Identifiants de clé (msDS-KeyCredentialLink) sur des comptes privilégiés**

*Key credentials (msDS-KeyCredentialLink) on privileged accounts*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 2 |
| Poids | 5 |
| Statut | experimental (révision 1) |
| Collection | `users` |
| Sources requises | `ldap` |
| Références | MITRE ATT&CK T1556, T1098 ; <https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab> |

Un compte utilisateur privilégié porte des valeurs dans msDS-KeyCredentialLink. Cet attribut sert à Windows Hello Entreprise, mais quiconque peut l'écrire y ajoute sa propre clé et s'authentifie ensuite comme le compte par PKINIT, sans connaître son mot de passe (« Shadow Credentials »). Sur un compte d'administration, qui ne devrait pas utiliser Windows Hello, une valeur est suspecte et doit être expliquée.

Condition :

```
obj.enabled && obj.privileged && obj.keyCredentials > 0
```

**Correction** (effort 2) : Vérifier l'origine de chaque clé (identifiant d'appareil, date de création), supprimer celles qui ne correspondent pas à un appareil Windows Hello légitime, et restreindre l'écriture de l'attribut aux seuls comptes Tier 0.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-ACL-002 - Affiche ou efface msDS-KeyCredentialLink d'un compte.
.DESCRIPTION
    Simulation par défaut. Chaque valeur est sauvegardée avant effacement.
    Un utilisateur Windows Hello légitime devra réinscrire son appareil.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $SamAccountName,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$u = Get-ADUser -Identity $SamAccountName -Server $Server -Properties 'msDS-KeyCredentialLink'
$values = @($u.'msDS-KeyCredentialLink')
Write-Host "$($values.Count) valeur(s)."
if ($values.Count -eq 0) { return }
$values | ForEach-Object { $_.ToString() } | Set-Content -Path (Join-Path $BackupDirectory "RMP-ACL-002_$SamAccountName.txt") -Encoding UTF8 -WhatIf:$false
if ($PSCmdlet.ShouldProcess($u.DistinguishedName, 'Effacer msDS-KeyCredentialLink')) {
    Set-ADUser -Identity $u -Server $Server -Clear 'msDS-KeyCredentialLink'
}
```

</details>

### RMP-ACL-010

**Chemins de contrôle indirects vers le Tier 1**

*Indirect control paths to Tier 1*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 3 |
| Poids | 5 |
| Statut | stable (révision 1) |
| Collection | `tier1_paths` |
| Sources requises | `ldap`, `ldap_sd` |
| Références | MITRE ATT&CK T1222.001, T1098, T1484.001 |

Un principal qui n'appartient ni au Tier 0 ni au Tier 1 atteint un objet Tier 1 en enchaînant plusieurs droits abusables et appartenances : par exemple, ajouter un membre à un groupe qui a reçu une délégation sur l'UO des serveurs Tier 1, ou modifier un compte qui peut éditer une GPO liée à cette UO. Chaque maillon paraît anodin ; la chaîne donne le contrôle des serveurs. Le chemin rapporté est le plus court ; d'autres peuvent exister. Les chemins qui atteignent déjà le Tier 0 relèvent de RMP-ACL-003 à 006.

Condition :

```
!(obj.direct || obj.length == 1)
```

**Correction** (effort 3) : Couper le chemin au maillon le plus simple à corriger, en général le premier droit (objet indiqué dans firstTargetDn) : retirer l'ACE, ou sortir le principal du groupe. Relancer l'analyse : un autre chemin plus long peut apparaître.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-ACL-010 - Retire les ACE explicites d'un principal sur un objet Tier 1,
    ou retire un membre d'un groupe Tier 1.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier.
    Jeu « ACE » (-TargetDN, -Trustee) : l'ACL de l'objet est sauvegardée en
    SDDL, puis seules les ACE explicites d'autorisation accordées à -Trustee
    sont retirées ; une ACE héritée se corrige sur l'UO parente indiquée.
    Jeu « Membre » (-GroupDN, -Member) : la liste des membres directs est
    sauvegardée, puis -Member est retiré du groupe.
.EXAMPLE
    .\RMP-ACL-010.ps1 -TargetDN 'OU=SERVERS,OU=T1,OU=ADMIN,DC=corp,DC=local' -Trustee 'CORP\Helpdesk' -Apply
.EXAMPLE
    .\RMP-ACL-010.ps1 -GroupDN 'CN=GG-ADM-T1,OU=GROUPS,OU=T1,OU=ADMIN,DC=corp,DC=local' -Member 'jdupont' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High', DefaultParameterSetName = 'Ace')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Ace')] [string] $TargetDN,
    [Parameter(Mandatory = $true, ParameterSetName = 'Ace')] [string] $Trustee,
    [Parameter(Mandatory = $true, ParameterSetName = 'Member')] [string] $GroupDN,
    [Parameter(Mandatory = $true, ParameterSetName = 'Member')] [string] $Member,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
if ($PSCmdlet.ParameterSetName -eq 'Member') {
    $members = Get-ADGroupMember -Identity $GroupDN -Server $Server
    $members | Select-Object Name, SamAccountName, ObjectClass, DistinguishedName |
        Export-Csv -Path (Join-Path $BackupDirectory "RMP-ACL-010_members_$stamp.csv") -NoTypeInformation -Encoding UTF8 -WhatIf:$false
    if ($PSCmdlet.ShouldProcess($GroupDN, "Retirer $Member")) {
        Remove-ADGroupMember -Identity $GroupDN -Members $Member -Server $Server -Confirm:$false
    }
    return
}
if (-not (Get-PSDrive -Name RMPAD -ErrorAction SilentlyContinue)) {
    New-PSDrive -Name RMPAD -PSProvider ActiveDirectory -Root '//RootDSE/' -Server $Server -WhatIf:$false | Out-Null
}
$path = "RMPAD:\$TargetDN"
$acl = Get-Acl -Path $path
$acl.Sddl | Set-Content -Path (Join-Path $BackupDirectory "RMP-ACL-010_$stamp.sddl") -Encoding UTF8 -WhatIf:$false
$sid = (New-Object System.Security.Principal.NTAccount($Trustee)).Translate([System.Security.Principal.SecurityIdentifier])
$mine = @($acl.Access | Where-Object {
    try { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $sid } catch { $false } })
$mine | Format-Table AccessControlType, ActiveDirectoryRights, ObjectType, InheritanceType, IsInherited -AutoSize
$changed = $false
foreach ($ace in $mine) {
    if ($ace.IsInherited) { Write-Warning "ACE héritée ($($ace.ActiveDirectoryRights)) : à corriger sur l'UO parente."; continue }
    if ($ace.AccessControlType -eq 'Allow') { [void]$acl.RemoveAccessRuleSpecific($ace); $changed = $true }
}
if ($changed -and $PSCmdlet.ShouldProcess($TargetDN, "Retirer les droits de $Trustee")) { Set-Acl -Path $path -AclObject $acl }
```

</details>

### RMP-ACL-017

**Mot de passe LAPS d'un poste du Tier 2 lisible hors tiering**

*LAPS password of a Tier 2 workstation readable outside the tiering model*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 3 |
| Poids | 4 |
| Statut | stable (révision 1) |
| Collection | `laps_readers` |
| Sources requises | `ldap`, `ldap_sd`, `ldap_schema` |
| Références | MITRE ATT&CK T1555, T1078.003 |

Le mot de passe LAPS d'un ordinateur rangé sous l'UO Tier 2 (postes de travail) peut être lu par un principal rangé hors des UO de tiering, sans être privilégié : groupe d'assistance (helpdesk) ou compte d'un service informatique non classé, compte personnel. L'administration des postes doit être confiée à des comptes et groupes dédiés du Tier 2, utilisés depuis des postes maîtrisés ; sinon le compte bureautique d'un technicien, plus exposé, ouvre l'accès à tous les postes. Les serveurs du Tier 1 lisibles hors tiering relèvent de RMP-ACL-009 (droit ReadLAPSPassword).

Portée (objets examinés) :

```
obj.tier == "tier2"
```

Condition :

```
len(obj.untieredReaders) > 0
```

**Correction** (effort 2) : Déléguer la lecture LAPS des postes à un groupe d'administration du Tier 2 rangé sous l'UO Tier 2 (par exemple GG-ADM-T2), y placer les comptes d'administration dédiés des techniciens, puis retirer la délégation accordée au groupe hors tiering.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-ACL-017 - Retire la lecture du mot de passe LAPS des postes accordée hors tiering.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. L'ACL de -TargetDN (UO où
    la lecture a été déléguée, ou ordinateur) est sauvegardée en SDDL, puis
    les ACE explicites d'autorisation de -Trustee qui portent sur un attribut
    LAPS (ms-Mcs-AdmPwd, msLAPS-Password, msLAPS-EncryptedPassword,
    msLAPS-EncryptedDSRMPassword) sont retirées. Les ACE larges (contrôle
    total, tous les droits étendus) donnent aussi la lecture, mais d'autres
    droits avec elle : elles ne sont retirées qu'avec -IncludeBroad.
    Une ACE héritée se corrige sur l'UO parente ; Find-LapsADExtendedRights
    (Windows LAPS) ou Find-AdmPwdExtendedRights (LAPS historique) montre
    où la lecture est accordée.
.EXAMPLE
    .\RMP-ACL-017.ps1 -TargetDN 'OU=COMPUTERS,OU=T2,OU=ADMIN,DC=corp,DC=local' -Trustee 'CORP\Helpdesk' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $TargetDN,
    [Parameter(Mandatory = $true)] [string] $Trustee,
    [switch] $IncludeBroad,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$schemaNC = (Get-ADRootDSE -Server $Server).schemaNamingContext
$lapsGuids = @{}
Get-ADObject -SearchBase $schemaNC -Server $Server -Properties lDAPDisplayName, schemaIDGUID -LDAPFilter `
    '(|(lDAPDisplayName=ms-Mcs-AdmPwd)(lDAPDisplayName=msLAPS-Password)(lDAPDisplayName=msLAPS-EncryptedPassword)(lDAPDisplayName=msLAPS-EncryptedDSRMPassword))' |
    ForEach-Object { $lapsGuids[[guid]$_.schemaIDGUID] = $_.lDAPDisplayName }
if ($lapsGuids.Count -eq 0) { Write-Warning 'Aucun attribut LAPS dans le schéma.'; return }
if (-not (Get-PSDrive -Name RMPAD -ErrorAction SilentlyContinue)) {
    New-PSDrive -Name RMPAD -PSProvider ActiveDirectory -Root '//RootDSE/' -Server $Server -WhatIf:$false | Out-Null
}
$path = "RMPAD:\$TargetDN"
$acl = Get-Acl -Path $path
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$acl.Sddl | Set-Content -Path (Join-Path $BackupDirectory "RMP-ACL-017_$stamp.sddl") -Encoding UTF8 -WhatIf:$false
if ($Trustee -match '^S-1-') { $sid = New-Object System.Security.Principal.SecurityIdentifier($Trustee) }
else { $sid = (New-Object System.Security.Principal.NTAccount($Trustee)).Translate([System.Security.Principal.SecurityIdentifier]) }
$mine = @($acl.Access | Where-Object {
    try { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $sid } catch { $false } })
$mine | Format-Table AccessControlType, ActiveDirectoryRights, ObjectType, InheritanceType, IsInherited -AutoSize
$changed = $false
foreach ($ace in $mine) {
    if ($ace.AccessControlType -ne 'Allow') { continue }
    $rights = $ace.ActiveDirectoryRights
    $onLaps = $lapsGuids.ContainsKey($ace.ObjectType)
    $broad = ($ace.ObjectType -eq [guid]::Empty) -and
        (($rights -band [System.DirectoryServices.ActiveDirectoryRights]::GenericAll) -or
         ($rights -band [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight))
    if (-not $onLaps -and -not $broad) { continue }
    if ($ace.IsInherited) { Write-Warning "ACE héritée ($rights) : à corriger sur l'UO parente."; continue }
    if ($broad -and -not $IncludeBroad) { Write-Warning "ACE large ($rights) conservée : ajoutez -IncludeBroad pour la retirer."; continue }
    if ($onLaps) { Write-Host "Lecture de $($lapsGuids[$ace.ObjectType]) retirée." }
    [void]$acl.RemoveAccessRuleSpecific($ace); $changed = $true
}
if ($changed -and $PSCmdlet.ShouldProcess($TargetDN, "Retirer la lecture LAPS de $Trustee")) { Set-Acl -Path $path -AclObject $acl }
```

</details>

### RMP-ACL-018

**Principaux hors tiering contrôlant des objets du Tier 2**

*Principals outside the tiering model controlling Tier 2 objects*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 3 |
| Poids | 4 |
| Statut | stable (révision 1) |
| Collection | `tier2_paths` |
| Sources requises | `ldap`, `ldap_sd` |
| Références | MITRE ATT&CK T1222.001, T1098, T1078.002 |

Un principal qui n'appartient à aucun tier (ni privilégié, ni rangé sous une UO de tiering) contrôle un objet du Tier 2 : poste de travail, compte ou groupe rangé sous l'UO Tier 2, sous-UO, ou GPO liée à ces UO. Le contrôle peut être direct (contrôle total, réinitialisation de mot de passe, lecture du mot de passe LAPS, délégation sur l'UO, modification d'une GPO) ou passer par d'autres objets ; l'appartenance directe à un groupe du Tier 2 compte aussi. C'est le cas typique d'un groupe d'assistance (helpdesk) ou du compte bureautique d'un technicien : exposé à la messagerie et à la navigation, il donne accès à tous les postes. Les chemins qui atteignent déjà le Tier 0 ou le Tier 1 relèvent de RMP-ACL-003 à 006 et 009/010.

Condition :

```
true
```

**Correction** (effort 2) : Ranger le groupe ou le compte d'administration des postes sous l'UO Tier 2 (comptes dédiés, distincts des comptes bureautiques), ou retirer le droit indiqué sur le premier objet du chemin (firstTargetDn). Pour un membre d'un groupe du Tier 2, le remplacer par son compte d'administration du Tier 2.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-ACL-018 - Retire les ACE explicites d'un principal sur un objet Tier 2,
    ou retire un membre d'un groupe Tier 2.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier.
    Jeu « ACE » (-TargetDN, -Trustee) : l'ACL de l'objet est sauvegardée en
    SDDL, puis seules les ACE explicites d'autorisation accordées à -Trustee
    sont retirées ; une ACE héritée se corrige sur l'UO parente indiquée.
    Jeu « Membre » (-GroupDN, -Member) : la liste des membres directs est
    sauvegardée, puis -Member est retiré du groupe.
.EXAMPLE
    .\RMP-ACL-018.ps1 -TargetDN 'OU=COMPUTERS,OU=T2,OU=ADMIN,DC=corp,DC=local' -Trustee 'CORP\Helpdesk' -Apply
.EXAMPLE
    .\RMP-ACL-018.ps1 -GroupDN 'CN=GG-ADM-T2,OU=GROUPS,OU=T2,OU=ADMIN,DC=corp,DC=local' -Member 'jdupont' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High', DefaultParameterSetName = 'Ace')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Ace')] [string] $TargetDN,
    [Parameter(Mandatory = $true, ParameterSetName = 'Ace')] [string] $Trustee,
    [Parameter(Mandatory = $true, ParameterSetName = 'Member')] [string] $GroupDN,
    [Parameter(Mandatory = $true, ParameterSetName = 'Member')] [string] $Member,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
if ($PSCmdlet.ParameterSetName -eq 'Member') {
    $members = Get-ADGroupMember -Identity $GroupDN -Server $Server
    $members | Select-Object Name, SamAccountName, ObjectClass, DistinguishedName |
        Export-Csv -Path (Join-Path $BackupDirectory "RMP-ACL-018_members_$stamp.csv") -NoTypeInformation -Encoding UTF8 -WhatIf:$false
    if ($PSCmdlet.ShouldProcess($GroupDN, "Retirer $Member")) {
        Remove-ADGroupMember -Identity $GroupDN -Members $Member -Server $Server -Confirm:$false
    }
    return
}
if (-not (Get-PSDrive -Name RMPAD -ErrorAction SilentlyContinue)) {
    New-PSDrive -Name RMPAD -PSProvider ActiveDirectory -Root '//RootDSE/' -Server $Server -WhatIf:$false | Out-Null
}
$path = "RMPAD:\$TargetDN"
$acl = Get-Acl -Path $path
$acl.Sddl | Set-Content -Path (Join-Path $BackupDirectory "RMP-ACL-018_$stamp.sddl") -Encoding UTF8 -WhatIf:$false
$sid = (New-Object System.Security.Principal.NTAccount($Trustee)).Translate([System.Security.Principal.SecurityIdentifier])
$mine = @($acl.Access | Where-Object {
    try { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $sid } catch { $false } })
$mine | Format-Table AccessControlType, ActiveDirectoryRights, ObjectType, InheritanceType, IsInherited -AutoSize
$changed = $false
foreach ($ace in $mine) {
    if ($ace.IsInherited) { Write-Warning "ACE héritée ($($ace.ActiveDirectoryRights)) : à corriger sur l'UO parente."; continue }
    if ($ace.AccessControlType -eq 'Allow') { [void]$acl.RemoveAccessRuleSpecific($ace); $changed = $true }
}
if ($changed -and $PSCmdlet.ShouldProcess($TargetDN, "Retirer les droits de $Trustee")) { Set-Acl -Path $path -AclObject $acl }
```

</details>

### RMP-ACL-011

**Serveurs membres rangés hors des UO de tiering**

*Member servers outside the tiering OUs*

| | |
|---|---|
| Sévérité | faible |
| Niveau ANSSI | 3 |
| Poids | 3 |
| Statut | stable (révision 2) |
| Collection | `member_servers` |
| Sources requises | `ldap` |
| Références | MITRE ATT&CK T1078.002 |

Un serveur membre actif (Windows Server, connecté depuis moins de 90 jours, hors contrôleurs de domaine) n'est rangé sous aucune UO de tiering (T0, T1 ou T2) et ne relève pas du Tier 0 par ailleurs (groupe Tier 0, autorité de certification) : personne ne l'a classé. Un serveur rangé sous l'UO Tier 2 n'est pas signalé : c'est un classement délibéré (serveur utilisé comme un poste de travail, par exemple), visible dans le bloc « Tiering détecté ». Un serveur non classé échappe au modèle de tiering : les GPO de restriction de connexion et les délégations prévues pour le Tier 1 ne s'y appliquent pas, et les délégations sur son UO ne sont pas analysées comme des chemins vers le Tier 1. Les administrateurs qui s'y connectent exposent leurs secrets à quiconque contrôle cette UO.

Condition :

```
obj.enabled && obj.tier == "" &&
obj.lastLogonDays >= 0 && obj.lastLogonDays <= 90
```

**Correction** (effort 2) : Déplacer le serveur sous l'UO du tier qui l'administre (en général l'UO des serveurs Tier 1), sous l'UO Tier 0 s'il héberge un service Tier 0 (ADFS, Entra Connect, PKI, sauvegarde des DC…), ou sous l'UO Tier 2 s'il est utilisé comme un poste de travail (aucune session T0 ou T1 dessus). Le déplacement change les GPO qui s'appliquent au serveur : comparer les GPO liées aux deux UO avant de déplacer, puis lancer gpupdate /force sur le serveur.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-ACL-011 - Déplace des serveurs membres sous une UO de tiering.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. Pour chaque serveur, la
    position d'origine est sauvegardée en CSV (pour revenir en arrière
    avec Move-ADObject), puis les GPO liées à l'UO d'origine et à l'UO
    cible sont affichées, enfin le serveur est déplacé.
.EXAMPLE
    .\RMP-ACL-011.ps1 -Computer 'MS-APP01','MS-FILE01' -TargetOU 'OU=SERVERS,OU=T1,OU=ADMIN,DC=corp,DC=local' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string[]] $Computer,
    [Parameter(Mandatory = $true)] [string] $TargetOU,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$target = Get-ADOrganizationalUnit -Identity $TargetOU -Server $Server -Properties gPLink
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$backup = Join-Path $BackupDirectory "RMP-ACL-011_$stamp.csv"
foreach ($name in $Computer) {
    $c = Get-ADComputer -Identity $name -Server $Server
    $from = $c.DistinguishedName -replace '^CN=(?:[^,\\]|\\.)+,', ''
    [pscustomobject]@{ Name = $c.Name; ObjectGUID = $c.ObjectGUID; OriginalOU = $from } |
        Export-Csv -Path $backup -Append -NoTypeInformation -Encoding UTF8 -WhatIf:$false
    $src = Get-ADObject -Identity $from -Server $Server -Properties gPLink
    Write-Host "$($c.Name) : $from -> $($target.DistinguishedName)"
    Write-Host "  GPO liées à l'origine : $($src.gPLink)"
    Write-Host "  GPO liées à la cible  : $($target.gPLink)"
    if ($PSCmdlet.ShouldProcess($c.DistinguishedName, "Déplacer vers $($target.DistinguishedName)")) {
        Move-ADObject -Identity $c.ObjectGUID -TargetPath $target.DistinguishedName -Server $Server
    }
}
Write-Host "Positions d'origine : $backup"
```

</details>

### RMP-ACL-014

**Compte utilisateur autorisé à récupérer le mot de passe d'un compte de service géré**

*User account allowed to retrieve a managed service account password*

| | |
|---|---|
| Sévérité | faible |
| Niveau ANSSI | 4 |
| Poids | 2 |
| Statut | stable (révision 1) |
| Collection | `managed_service_accounts` |
| Sources requises | `ldap`, `ldap_msa` |
| Références | MITRE ATT&CK T1555, T1078.002 |

Un compte utilisateur actif est désigné directement dans PrincipalsAllowedToRetrieveManagedPassword d'un gMSA ou d'un dMSA. Le mot de passe n'est utile qu'aux ordinateurs qui exécutent le service : autoriser une personne lui permet d'utiliser le compte de service n'importe où (ouverture de session, Kerberos, accès aux données du service), hors de toute traçabilité nominative. Les comptes de service gérés eux-mêmes ne sont pas concernés.

Condition :

```
len(obj.userReaders) > 0
```

**Correction** (effort 1) : Remplacer les comptes utilisateur par les ordinateurs qui exécutent le service (ou un groupe d'ordinateurs dédié). Pour installer ou tester le compte, un administrateur agit depuis le serveur, dont le compte ordinateur est autorisé.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-ACL-014 - Remplace un compte utilisateur par des ordinateurs parmi les lecteurs du mot de passe d'un gMSA ou dMSA.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. Le descripteur
    msDS-GroupMSAMembership du compte (PrincipalsAllowedToRetrieveManagedPassword)
    est affiché puis sauvegardé en SDDL. -Remove retire toutes les ACE des
    principaux indiqués ; -Add autorise des principaux (ordinateurs qui
    exécutent le service, ou groupe qui ne contient qu'eux). Un nom
    (DOMAINE\nom, nom$ pour un ordinateur) ou un SID est accepté.
    Les serveurs retirés ne pourront plus démarrer le service : vérifier
    d'abord où le compte est utilisé (Test-ADServiceAccount sur chaque serveur).
.EXAMPLE
    .\RMP-ACL-014.ps1 -Identity 'gmsa-web$' -Remove 'CORP\jdupont' -Add 'CORP\SRV-WEB01$' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $Identity,
    [string[]] $Remove = @(),
    [string[]] $Add = @(),
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
function ConvertTo-Sid([string] $Name) {
    if ($Name -match '^S-1-') { return New-Object System.Security.Principal.SecurityIdentifier($Name) }
    (New-Object System.Security.Principal.NTAccount($Name)).Translate([System.Security.Principal.SecurityIdentifier])
}
$msa = Get-ADServiceAccount -Identity $Identity -Properties 'msDS-GroupMSAMembership' -Server $Server
$raw = $msa.'msDS-GroupMSAMembership'
$sd = New-Object System.DirectoryServices.ActiveDirectorySecurity
if ($raw -is [System.DirectoryServices.ActiveDirectorySecurity]) {
    $sd.SetSecurityDescriptorBinaryForm($raw.GetSecurityDescriptorBinaryForm())
} elseif ($raw) {
    $sd.SetSecurityDescriptorBinaryForm([byte[]]$raw)
}
Write-Host "Lecteurs actuels du mot de passe de $($msa.SamAccountName) :"
$sd.GetAccessRules($true, $false, [System.Security.Principal.NTAccount]) |
    Format-Table IdentityReference, AccessControlType, ActiveDirectoryRights -AutoSize
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$sd.Sddl | Set-Content -Path (Join-Path $BackupDirectory "RMP-ACL-014_$($msa.SamAccountName.TrimEnd('$'))_$stamp.sddl") -Encoding UTF8 -WhatIf:$false
if ($Remove.Count -eq 0 -and $Add.Count -eq 0) { Write-Warning 'Rien à modifier : indiquez -Remove et/ou -Add.'; return }
foreach ($name in $Remove) { $sd.PurgeAccessRules((ConvertTo-Sid $name)) }
foreach ($name in $Add) {
    $rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule((ConvertTo-Sid $name), 'GenericAll', 'Allow')
    $sd.AddAccessRule($rule)
}
Write-Host 'Lecteurs après modification :'
$sd.GetAccessRules($true, $false, [System.Security.Principal.NTAccount]) |
    Format-Table IdentityReference, AccessControlType, ActiveDirectoryRights -AutoSize
if ($PSCmdlet.ShouldProcess($msa.DistinguishedName, 'Remplacer msDS-GroupMSAMembership')) {
    Set-ADServiceAccount -Identity $msa.DistinguishedName -Server $Server `
        -Replace @{ 'msDS-GroupMSAMembership' = [byte[]]$sd.GetSecurityDescriptorBinaryForm() }
}
```

</details>

### RMP-ACL-020

**Délégation accordée directement à un compte utilisateur**

*Delegation granted directly to a user account*

| | |
|---|---|
| Sévérité | faible |
| Niveau ANSSI | 4 |
| Poids | 2 |
| Statut | stable (révision 1) |
| Collection | `delegations` |
| Sources requises | `ldap`, `ldap_sd` |
| Références | MITRE ATT&CK T1098 |

Une délégation d'administration (droit d'écriture, de réinitialisation, de création ou de contrôle) sur la racine du domaine, une UO ou un conteneur est accordée directement à un compte utilisateur plutôt qu'à un groupe. Ces droits nominatifs se perdent de vue : ils survivent au départ de la personne ou à son changement de poste, n'apparaissent dans aucune revue des groupes et restent attachés au compte bureautique. Les délégations doivent être accordées à des groupes de rôle, rangés dans le tier qu'ils administrent.

Condition :

```
obj.trusteeKind == "user"
```

**Correction** (effort 2) : Créer (ou réutiliser) un groupe de rôle, lui accorder la même délégation, y placer le compte d'administration dédié de la personne, puis retirer les ACE du compte utilisateur.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-ACL-020 - Remplace une délégation accordée à un compte utilisateur par une délégation à un groupe.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. L'ACL de -TargetDN (racine
    du domaine, UO ou conteneur) est sauvegardée en SDDL, puis les ACE
    explicites d'autorisation accordées à -Trustee sont affichées.
    Avec -ReplaceWithGroup, les mêmes droits sont d'abord accordés au groupe
    indiqué ; les ACE du compte sont ensuite retirées.
    Une ACE héritée se corrige sur le parent.
.EXAMPLE
    .\RMP-ACL-020.ps1 -TargetDN 'OU=COMPUTERS,OU=T2,OU=ADMIN,DC=corp,DC=local' -Trustee 'CORP\jdupont' -ReplaceWithGroup 'CORP\GG-ADM-T2' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $TargetDN,
    [Parameter(Mandatory = $true)] [string] $Trustee,
    [string] $ReplaceWithGroup,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
function ConvertTo-Sid([string] $Name) {
    if ($Name -match '^S-1-') { return New-Object System.Security.Principal.SecurityIdentifier($Name) }
    (New-Object System.Security.Principal.NTAccount($Name)).Translate([System.Security.Principal.SecurityIdentifier])
}
if (-not (Get-PSDrive -Name RMPAD -ErrorAction SilentlyContinue)) {
    New-PSDrive -Name RMPAD -PSProvider ActiveDirectory -Root '//RootDSE/' -Server $Server -WhatIf:$false | Out-Null
}
$path = "RMPAD:\$TargetDN"
$acl = Get-Acl -Path $path
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$acl.Sddl | Set-Content -Path (Join-Path $BackupDirectory "RMP-ACL-020_$stamp.sddl") -Encoding UTF8 -WhatIf:$false
$sid = ConvertTo-Sid $Trustee
$mine = @($acl.Access | Where-Object {
    -not $_.IsInherited -and $_.AccessControlType -eq 'Allow' -and
    $(try { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $sid } catch { $false }) })
$mine | Format-Table ActiveDirectoryRights, ObjectType, InheritanceType, InheritedObjectType -AutoSize
if ($mine.Count -eq 0) { Write-Warning "Aucune ACE explicite de $Trustee sur $TargetDN."; return }
if ($ReplaceWithGroup) {
    $gsid = ConvertTo-Sid $ReplaceWithGroup
    foreach ($ace in $mine) {
        $rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($gsid, $ace.ActiveDirectoryRights,
            $ace.AccessControlType, $ace.ObjectType, $ace.InheritanceType, $ace.InheritedObjectType)
        $acl.AddAccessRule($rule)
    }
    Write-Host "Les mêmes droits sont accordés à $ReplaceWithGroup ; placer $Trustee (ou son compte d'administration dédié) dans ce groupe."
}
foreach ($ace in $mine) { [void]$acl.RemoveAccessRuleSpecific($ace) }
if ($PSCmdlet.ShouldProcess($TargetDN, "Retirer les ACE de $Trustee")) { Set-Acl -Path $path -AclObject $acl }
```

</details>

## Protocoles et GPO

### RMP-PROTO-012

**Mots de passe dans les préférences de GPO (cpassword)**

*Passwords in Group Policy Preferences (cpassword)*

| | |
|---|---|
| Sévérité | critique |
| Niveau ANSSI | 1 |
| Poids | 8 |
| Statut | stable (révision 1) |
| Collection | `gpp_passwords` |
| Sources requises | `ldap`, `smb_gpo_content` |
| Références | MITRE ATT&CK T1552.006 ; <https://learn.microsoft.com/en-us/security-updates/securitybulletins/2014/ms14-025> |

Un fichier de préférences de stratégie de groupe (Groups.xml, Services.xml, ScheduledTasks.xml, DataSources.xml, Drives.xml, Printers.xml) contient un attribut cpassword. Ce mot de passe est chiffré avec une clé AES publiée par Microsoft : tout utilisateur authentifié du domaine lit SYSVOL et le déchiffre en une commande. Le correctif MS14-025 a seulement retiré la saisie du mot de passe dans la console ; les fichiers créés avant restent en place. Une GPO non liée ou un élément désactivé reste lisible dans SYSVOL : ils sont signalés aussi. Le mot de passe en clair n'est jamais conservé dans le snapshot ni affiché.

Condition :

```
obj.decryptable
```

**Correction** (effort 2) : Considérer le mot de passe comme compromis et le changer d'abord (compte du domaine ou compte local de chaque machine visée), puis supprimer l'élément de préférence dans la console de gestion des stratégies de groupe (GPMC) : ne pas modifier le fichier XML à la main, la version de la GPO ne suivrait pas. Remplacer l'usage : Windows LAPS pour les comptes administrateurs locaux, comptes de service gérés (gMSA) pour les services et tâches planifiées. Le script ci-dessous ne fait que lister les éléments concernés et, avec -Backup, sauvegarder les GPO avant la suppression manuelle ; il n'affiche jamais le mot de passe.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules GroupPolicy
<#
.SYNOPSIS
    RMP-PROTO-012 - Liste les préférences de GPO qui contiennent un cpassword.
.DESCRIPTION
    Diagnostic en lecture seule : la correction (changement du mot de passe,
    suppression de l'élément dans la GPMC) se fait à la main, car un mot de
    passe exposé ne redevient jamais secret. -Backup sauvegarde chaque GPO
    concernée (Backup-GPO) avant cette suppression. Le mot de passe n'est
    ni déchiffré ni affiché.
.EXAMPLE
    .\RMP-PROTO-012.ps1 -Backup -BackupDirectory C:\Sauvegardes\GPO
#>
[CmdletBinding()]
param(
    [string] $Domain = $env:USERDNSDOMAIN,
    [switch] $Backup,
    [string] $BackupDirectory = (Join-Path $env:TEMP 'RMP-PROTO-012')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$policies = "\\$Domain\SYSVOL\$Domain\Policies"
$found = foreach ($file in Get-ChildItem -Path $policies -Recurse -Filter *.xml -File -ErrorAction SilentlyContinue) {
    if (-not (Select-String -Path $file.FullName -Pattern 'cpassword="[^"]+' -Quiet)) { continue }
    $guid = ($file.FullName -replace '^.*\\Policies\\(\{[0-9A-Fa-f-]{36}\}).*$', '$1')
    $gpo = Get-GPO -Guid $guid.Trim('{}') -Domain $Domain -ErrorAction SilentlyContinue
    [xml] $xml = Get-Content -LiteralPath $file.FullName -Raw
    foreach ($p in $xml.SelectNodes('//*[@cpassword and string-length(@cpassword) > 0]')) {
        $item = if ($p.LocalName -eq 'Properties') { $p.ParentNode } else { $p }
        $user = @($p.userName, $p.accountName, $p.runAs, $p.username) | Where-Object { $_ } | Select-Object -First 1
        [pscustomobject]@{
            GPO      = if ($gpo) { $gpo.DisplayName } else { $guid }
            Guid     = $guid
            Fichier  = $file.FullName.Substring($policies.Length + 1)
            Element  = "$($item.LocalName) « $($item.name) »"
            Compte   = $user
            Modifie  = $item.changed
            Desactive = ($item.disabled -eq '1')
        }
    }
}
if (-not $found) { Write-Host 'Aucun cpassword trouvé dans SYSVOL.'; return }
$found | Format-Table -AutoSize
Write-Warning 'Changer d''abord chaque mot de passe listé, puis supprimer les éléments dans la GPMC.'
if ($Backup) {
    New-Item -ItemType Directory -Path $BackupDirectory -Force | Out-Null
    foreach ($g in $found | Select-Object -ExpandProperty Guid -Unique) {
        Backup-GPO -Guid $g.Trim('{}') -Domain $Domain -Path $BackupDirectory -Comment 'Avant suppression des cpassword (RMP-PROTO-012)' | Out-Null
        Write-Host "GPO $g sauvegardée dans $BackupDirectory"
    }
}
```

</details>

### RMP-PROTO-014

**Privilège sensible accordé hors Tier 0 sur des contrôleurs de domaine ou des serveurs Tier 0**

*Sensitive privilege granted outside Tier 0 on domain controllers or Tier 0 servers*

| | |
|---|---|
| Sévérité | critique |
| Niveau ANSSI | 1 |
| Poids | 8 |
| Statut | stable (révision 1) |
| Collection | `gpo_user_rights` |
| Sources requises | `ldap`, `smb_gpo_content` |
| Références | MITRE ATT&CK T1484.001, T1134 |

Une GPO qui s'applique à des contrôleurs de domaine ou à d'autres ordinateurs Tier 0 (autorités de certification, serveurs et postes rangés sous l'UO Tier 0) accorde un privilège qui donne le contrôle de la machine à un principal qui n'appartient pas au Tier 0 : déboguer des programmes (SeDebug, lecture de la mémoire de LSASS), agir en tant que partie du système (SeTcb), sauvegarder et restaurer (SeBackup, SeRestore : copie de NTDS.dit et de la base SAM), prendre possession, charger des pilotes, emprunter une identité (SeImpersonate, SeAssignPrimaryToken), créer un jeton, gérer le journal de sécurité, permettre la délégation (SeEnableDelegation) ou synchroniser l'annuaire (SeSyncAgent). Sur un DC, ce principal devient de fait administrateur du domaine. Les SID de service (SYSTEM, LOCAL SERVICE, NETWORK SERVICE, SERVICE, NT SERVICE\*, IIS_IUSRS) ne sont pas signalés. La portée est calculée d'après les liens de la GPO ; le filtrage de sécurité et WMI n'est pas évalué.

Condition :

```
obj.dangerous && len(obj.tier0Hosts) > 0 && len(obj.outsideTier0) > 0
```

**Correction** (effort 2) : Retirer le principal du droit dans la GPO (Configuration ordinateur > Stratégies > Paramètres Windows > Paramètres de sécurité > Stratégies locales > Attribution des droits utilisateur), en revenant aux valeurs par défaut de la Default Domain Controllers Policy. Si un compte de service a réellement besoin du privilège (logiciel de sauvegarde des DC, par exemple), il fait partie du Tier 0 : le traiter comme tel (UO Tier 0, compte de service géré, mot de passe long, connexion limitée aux DC).

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules GroupPolicy
<#
.SYNOPSIS
    RMP-PROTO-014 - Liste les droits d'utilisateur sensibles accordés par une GPO.
.DESCRIPTION
    Diagnostic en lecture seule : lit la section [Privilege Rights] du modèle
    de sécurité de la GPO dans SYSVOL et traduit les SID. La modification se
    fait dans la console de gestion des stratégies de groupe ; -Backup
    sauvegarde d'abord la GPO (Backup-GPO).
.EXAMPLE
    .\RMP-PROTO-014.ps1 -Name 'Default Domain Controllers Policy' -Backup
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $Name,
    [string] $Domain = $env:USERDNSDOMAIN,
    [switch] $Backup,
    [string] $BackupDirectory = (Join-Path $env:TEMP 'RMP-PROTO-014')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$sensitive = 'SeDebugPrivilege','SeTcbPrivilege','SeBackupPrivilege','SeRestorePrivilege','SeTakeOwnershipPrivilege',
    'SeLoadDriverPrivilege','SeImpersonatePrivilege','SeAssignPrimaryTokenPrivilege','SeCreateTokenPrivilege',
    'SeManageVolumePrivilege','SeSecurityPrivilege','SeSystemEnvironmentPrivilege','SeRelabelPrivilege',
    'SeTrustedCredManAccessPrivilege','SeEnableDelegationPrivilege','SeSyncAgentPrivilege',
    'SeServiceLogonRight','SeBatchLogonRight','SeInteractiveLogonRight','SeRemoteInteractiveLogonRight'
$gpo = Get-GPO -Name $Name -Domain $Domain
$inf = "\\$Domain\SYSVOL\$Domain\Policies\{$($gpo.Id)}\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
if (-not (Test-Path -LiteralPath $inf)) { Write-Host "La GPO $Name ne définit aucun droit d'utilisateur."; return }
$section = $false
foreach ($line in Get-Content -LiteralPath $inf) {
    if ($line -match '^\s*\[(.+)\]\s*$') { $section = ($Matches[1] -eq 'Privilege Rights'); continue }
    if (-not $section -or $line -notmatch '^\s*(\w+)\s*=\s*(.*)$') { continue }
    $right = $Matches[1]
    if ($right -notin $sensitive) { continue }
    $names = foreach ($t in ($Matches[2] -split ',') | Where-Object { $_.Trim() }) {
        $t = $t.Trim()
        if ($t.StartsWith('*')) {
            try { (New-Object System.Security.Principal.SecurityIdentifier($t.Substring(1))).Translate([System.Security.Principal.NTAccount]).Value }
            catch { $t }
        } else { $t }
    }
    [pscustomobject]@{ Droit = $right; Titulaires = ($names -join ', ') }
}
if ($Backup) {
    New-Item -ItemType Directory -Path $BackupDirectory -Force | Out-Null
    Backup-GPO -Guid $gpo.Id -Domain $Domain -Path $BackupDirectory -Comment 'Avant modification des droits (RMP-PROTO-014)' | Out-Null
    Write-Host "GPO sauvegardée dans $BackupDirectory"
}
```

</details>

### RMP-PROTO-017

**Groupe d'administration de contrôleurs de domaine ou de serveurs Tier 0 rempli hors Tier 0 par GPO**

*Administrative group of domain controllers or Tier 0 servers filled outside Tier 0 by GPO*

| | |
|---|---|
| Sévérité | critique |
| Niveau ANSSI | 1 |
| Poids | 8 |
| Statut | stable (révision 1) |
| Collection | `gpo_local_groups` |
| Sources requises | `ldap`, `smb_gpo_content` |
| Références | MITRE ATT&CK T1484.001, T1098 |

Une GPO qui s'applique à des contrôleurs de domaine ou à d'autres ordinateurs Tier 0 (autorités de certification, serveurs rangés sous l'UO Tier 0) ajoute un principal qui n'appartient pas au Tier 0 à un groupe d'administration : Administrateurs, Opérateurs de sauvegarde, de serveur, de compte ou d'impression, Administrateurs Hyper-V, ou un groupe Tier 0 du domaine (Admins du domaine…, que le moteur de groupes restreints d'un DC modifie dans l'annuaire). Le mécanisme est celui des groupes restreints (GptTmpl.inf, section [Group Membership]) ou des préférences « Groupes locaux » (Groups.xml). Sur un DC, ce principal devient administrateur du domaine ; sur un serveur Tier 0, il en récupère les secrets. Les comptes locaux intégrés (Administrator, Administrateur) et les SID de service ne sont pas signalés. La portée est calculée d'après les liens de la GPO ; le filtrage de sécurité, WMI et le ciblage des préférences ne sont pas évalués.

Condition :

```
obj.role == 'admin' && len(obj.tier0Hosts) > 0 && len(obj.outsideTier0) > 0
```

**Correction** (effort 2) : Retirer le principal du groupe dans la GPO (Configuration ordinateur > Stratégies > Paramètres Windows > Paramètres de sécurité > Groupes restreints, ou Préférences > Paramètres du Panneau de configuration > Utilisateurs et groupes locaux). Seuls des groupes Tier 0 administrent les DC et les serveurs Tier 0. Vérifier ensuite le contenu réel du groupe sur les machines (la GPO a pu y laisser le principal) et changer les mots de passe des comptes Tier 0 exposés.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules GroupPolicy
<#
.SYNOPSIS
    RMP-PROTO-017 - Liste les groupes locaux remplis par une GPO.
.DESCRIPTION
    Diagnostic en lecture seule : lit les groupes restreints (section
    [Group Membership] de GptTmpl.inf) et les préférences de groupes locaux
    (Machine\Preferences\Groups\Groups.xml) de la GPO dans SYSVOL et traduit
    les SID. La modification se fait dans la console de gestion des
    stratégies de groupe ; -Backup sauvegarde d'abord la GPO (Backup-GPO).
.EXAMPLE
    .\RMP-PROTO-017.ps1 -Name 'Serveurs - Administrateurs locaux' -Backup
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $Name,
    [string] $Domain = $env:USERDNSDOMAIN,
    [switch] $Backup,
    [string] $BackupDirectory = (Join-Path $env:TEMP 'RMP-PROTO-017')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
function Resolve-Name([string] $t) {
    $t = $t.Trim().Trim('"')
    if ($t.StartsWith('*')) {
        try { return (New-Object System.Security.Principal.SecurityIdentifier($t.Substring(1))).Translate([System.Security.Principal.NTAccount]).Value }
        catch { return $t }
    }
    return $t
}
$gpo = Get-GPO -Name $Name -Domain $Domain
$root = "\\$Domain\SYSVOL\$Domain\Policies\{$($gpo.Id)}\Machine"
$inf = Join-Path $root 'Microsoft\Windows NT\SecEdit\GptTmpl.inf'
if (Test-Path -LiteralPath $inf) {
    $section = $false
    foreach ($line in Get-Content -LiteralPath $inf) {
        if ($line -match '^\s*\[(.+)\]\s*$') { $section = ($Matches[1] -eq 'Group Membership'); continue }
        if (-not $section -or $line -notmatch '^\s*(.+?)__(Members|Memberof)\s*=\s*(.*)$') { continue }
        $names = foreach ($t in ($Matches[3] -split ',') | Where-Object { $_.Trim() }) { Resolve-Name $t }
        [pscustomobject]@{
            Mecanisme = 'Groupes restreints'
            Groupe    = Resolve-Name $Matches[1]
            Ligne     = $Matches[2]
            Membres   = ($names -join ', ')
        }
    }
}
$xml = Join-Path $root 'Preferences\Groups\Groups.xml'
if (Test-Path -LiteralPath $xml) {
    [xml] $doc = Get-Content -LiteralPath $xml -Raw
    foreach ($g in $doc.SelectNodes('//Group')) {
        $p = $g.Properties
        $members = foreach ($m in $p.SelectNodes('Members/Member')) {
            $n = if ($m.sid) { Resolve-Name ('*' + $m.sid) } else { $m.name }
            '{0} {1}' -f $m.action, $n
        }
        [pscustomobject]@{
            Mecanisme = 'Préférences' + $(if ($g.disabled -eq '1') { ' (désactivé)' } else { '' })
            Groupe    = $p.groupName
            Ligne     = 'action ' + $p.action + $(if ($p.deleteAllUsers -eq '1' -or $p.deleteAllGroups -eq '1') { ', membres existants retirés' } else { '' })
            Membres   = ($members -join ', ')
        }
    }
}
if ($Backup) {
    New-Item -ItemType Directory -Path $BackupDirectory -Force | Out-Null
    Backup-GPO -Guid $gpo.Id -Domain $Domain -Path $BackupDirectory -Comment 'Avant modification des groupes locaux (RMP-PROTO-017)' | Out-Null
    Write-Host "GPO sauvegardée dans $BackupDirectory"
}
```

</details>

### RMP-PROTO-041

**Contrôleur de domaine sous un système hors support**

*Domain controller running an unsupported operating system*

| | |
|---|---|
| Sévérité | critique |
| Niveau ANSSI | 1 |
| Poids | 8 |
| Statut | stable (révision 1) |
| Collection | `computers` |
| Sources requises | `ldap` |
| Références | ANSSI `vuln1_warning_dc_obsolete` (related) ; MITRE ATT&CK T1210 ; <https://learn.microsoft.com/lifecycle/faq/windows> |

Un contrôleur de domaine actif exécute une version de Windows Server dont le support Microsoft est terminé à la date de la collecte : les failles publiées depuis ne sont plus corrigées sur la machine qui détient tous les secrets du domaine. Les mises à jour étendues (ESU) ne sont pas visibles dans l'annuaire.

Condition :

```
obj.enabled && obj.domainController && obj.osUnsupported
```

**Correction** (effort 3) : Installer un contrôleur de domaine sous une version supportée, transférer les rôles, puis rétrograder l'ancien. Si la machine est couverte par des mises à jour étendues (ESU), le déclarer dans une exception datée.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PROTO-041 - Liste les DC et les rôles FSMO avant remplacement.
.DESCRIPTION
    Lecture seule : aucun changement.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
Get-ADDomainController -Filter * -Server $Server |
    Select-Object HostName, OperatingSystem, OperatingSystemVersion, OperationMasterRoles
```

</details>

### RMP-PROTO-046

**Contrôleur de domaine sans les correctifs de sécurité critiques pour l'annuaire**

*Domain controller missing critical directory security updates*

| | |
|---|---|
| Sévérité | critique |
| Niveau ANSSI | 1 |
| Poids | 8 |
| Statut | stable (révision 1) |
| Collection | `dc_hardening` |
| Sources requises | `ldap`, `rpc_dc_registry` |
| Références | MITRE ATT&CK T1210, T1068 ; <https://learn.microsoft.com/windows/release-health/windows-server-release-info> |

La version de Windows du contrôleur de domaine (build et UBR, lus dans son registre) est antérieure à la mise à jour qui corrige au moins une CVE de la table des correctifs de Rempart, publiée avant la date de la collecte : LDAP, Netlogon, Kerberos, LSA ou AD DS. La table est une sélection de CVE touchant les contrôleurs de domaine, datée, tirée des fiches publiées par Microsoft ; une conformité signifie « à jour pour ces CVE », pas « à jour ». Un registre non lu ou un build absent de la table donne « non évaluée ». Un DC mis à jour par correctifs à chaud (hotpatch) porte une révision propre : vérifier à la main et, s'il est à jour, le déclarer en exception datée.

Condition :

```
obj.patchStatus == "outdated"
```

**Correction** (effort 3) : Installer la dernière mise à jour cumulative mensuelle sur chaque contrôleur de domaine, un DC à la fois, après une sauvegarde de l'état du système, puis vérifier la réplication avant de passer au suivant.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PROTO-046 - Version de Windows et dernier correctif de chaque DC.
.DESCRIPTION
    Lecture seule (registre et WMI à distance) : aucun changement.
#>
[CmdletBinding()]
param([string] $Domain = $env:USERDNSDOMAIN)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
foreach ($dc in Get-ADDomainController -Filter * -Server $Domain) {
    try {
        $hklm = [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey('LocalMachine', $dc.HostName)
        $cv = $hklm.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion')
        $build = '{0}.{1}' -f $cv.GetValue('CurrentBuildNumber'), $cv.GetValue('UBR')
        $hklm.Close()
        $last = Get-HotFix -ComputerName $dc.HostName | Sort-Object InstalledOn -Descending | Select-Object -First 1
        [pscustomobject]@{ DC = $dc.HostName; Version = $build; Correctif = $last.HotFixID; Installe = $last.InstalledOn }
    } catch { Write-Warning "$($dc.HostName) : $($_.Exception.Message)" }
}
```

</details>

### RMP-AUDIT-005

**SACL de la racine du domaine sans audit des accès critiques**

*Domain root SACL missing critical access auditing*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `sacl_audit` |
| Sources requises | `ldap`, `ldap_sacl` |
| Références | MITRE ATT&CK T1003.006 ; <https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations> |

La SACL de la racine du domaine n'audite pas, pour Everyone (ou Authenticated Users, Domain Users), la réussite de la modification des permissions (WriteDacl), du changement de propriétaire (WriteOwner) ou de la réplication de l'annuaire (droit étendu DS-Replication-Get-Changes-All, utilisé par le DCSync). Ce sont les trois gestes qui donnent le contrôle du domaine : sans SACL, aucun événement 4662 ni 5136 ne permet de les retrouver après coup. Une ACE d'audit héritée compte ; une ACE limitée à un attribut ou aux seuls objets enfants ne compte pas. Le constat n'existe qu'avec --collect-sacl (compte détenant SeSecurityPrivilege).

Condition :

```
obj.readable && obj.role == "domain_root" && len(obj.missing) > 0
```

**Correction** (effort 2) : Ajouter à la SACL de la racine du domaine l'audit des réussites, pour Everyone, de WriteDacl, WriteOwner, WriteProperty et du droit étendu DS-Replication-Get-Changes-All, puis activer l'audit « Accès au service d'annuaire » et « Modification du service d'annuaire » sur les contrôleurs de domaine.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-AUDIT-005 - Ajoute l'audit des accès critiques à la SACL d'un objet.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. Exige SeSecurityPrivilege. Ajoute à la SACL
    de l'objet une ACE d'audit des réussites pour Everyone ; les ACE existantes sont conservées.
    La sous-catégorie d'audit « Modification du service d'annuaire » (et « Accès au service
    d'annuaire » pour le DCSync) doit aussi être activée sur les contrôleurs de domaine
    (RMP-PROTO-034), sinon la SACL ne produit aucun événement.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $TargetDN,
    [switch] $IncludeDCSync,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$acl = Get-Acl -Path "AD:\$TargetDN" -Audit
$everyone = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')
$flags = [System.Security.AccessControl.AuditFlags]::Success
$rules = @(
    New-Object System.DirectoryServices.ActiveDirectoryAuditRule($everyone, [System.DirectoryServices.ActiveDirectoryRights]'WriteDacl,WriteOwner,WriteProperty', $flags)
)
if ($IncludeDCSync) {
    # DS-Replication-Get-Changes-All : détection du DCSync (événement 4662).
    $rules += New-Object System.DirectoryServices.ActiveDirectoryAuditRule($everyone, [System.DirectoryServices.ActiveDirectoryRights]'ExtendedRight', $flags, [Guid]'1131f6ad-9c07-11d1-f79f-00c04fc2dcd2')
}
foreach ($r in $rules) { $acl.AddAuditRule($r) }
if ($PSCmdlet.ShouldProcess($TargetDN, 'Ajouter la SACL d''audit (réussites, Everyone)')) {
    Set-Acl -Path "AD:\$TargetDN" -AclObject $acl
}
```

</details>

### RMP-AUDIT-006

**SACL d'AdminSDHolder, des groupes privilégiés ou de krbtgt sans audit des modifications**

*AdminSDHolder, privileged group or krbtgt SACL missing modification auditing*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `sacl_audit` |
| Sources requises | `ldap`, `ldap_sacl` |
| Références | MITRE ATT&CK T1098 ; <https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations> |

La SACL d'AdminSDHolder, d'un groupe privilégié (Domain Admins, Enterprise Admins, Schema Admins, Administrators) ou de krbtgt n'audite pas, pour Everyone (ou Authenticated Users, Domain Users), la réussite de la modification des permissions (WriteDacl), du changement de propriétaire (WriteOwner) ou de l'écriture de propriétés (ajout d'un membre, changement de clé). Une persistance classique (ajout à Domain Admins, ACE sur AdminSDHolder, réinitialisation de krbtgt) ne laisse alors aucune trace dans l'événement 5136. Le constat n'existe qu'avec --collect-sacl (compte détenant SeSecurityPrivilege).

Condition :

```
obj.readable && obj.role in ["adminsdholder", "group_domain_admins", "group_enterprise_admins", "group_schema_admins", "group_administrators", "user_krbtgt"] && len(obj.missing) > 0
```

**Correction** (effort 2) : Ajouter à la SACL de l'objet l'audit des réussites, pour Everyone, de WriteDacl, WriteOwner et WriteProperty (toutes les propriétés). Pour un groupe, l'écriture de propriétés couvre l'ajout de membres.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-AUDIT-006 - Ajoute l'audit des modifications à la SACL d'un objet privilégié.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. Exige SeSecurityPrivilege. Ajoute à la SACL
    de l'objet une ACE d'audit des réussites pour Everyone ; les ACE existantes sont conservées.
    La sous-catégorie d'audit « Modification du service d'annuaire » doit aussi être activée sur les contrôleurs de domaine
    (RMP-PROTO-034), sinon la SACL ne produit aucun événement.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $TargetDN,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$acl = Get-Acl -Path "AD:\$TargetDN" -Audit
$everyone = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')
$flags = [System.Security.AccessControl.AuditFlags]::Success
$rules = @(
    New-Object System.DirectoryServices.ActiveDirectoryAuditRule($everyone, [System.DirectoryServices.ActiveDirectoryRights]'WriteDacl,WriteOwner,WriteProperty', $flags)
)
foreach ($r in $rules) { $acl.AddAuditRule($r) }
if ($PSCmdlet.ShouldProcess($TargetDN, 'Ajouter la SACL d''audit (réussites, Everyone)')) {
    Set-Acl -Path "AD:\$TargetDN" -AclObject $acl
}
```

</details>

### RMP-PROTO-003

**Stockage des mots de passe avec chiffrement réversible**

*Passwords stored with reversible encryption*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 1 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `domains` |
| Sources requises | `ldap` |
| Références | MITRE ATT&CK T1003.006 |

La politique de mots de passe du domaine active le stockage réversible (DOMAIN_PASSWORD_STORE_CLEARTEXT). Chaque mot de passe changé est conservé dans l'annuaire sous une forme déchiffrable : quiconque lit la base (DCSync, sauvegarde de DC) obtient les mots de passe en clair, réutilisables ailleurs.

Condition :

```
obj.reversibleEncryption
```

**Correction** (effort 2) : Désactiver le chiffrement réversible dans la Default Domain Policy, puis faire changer le mot de passe des comptes concernés : les valeurs déjà stockées ne disparaissent qu'au changement suivant.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PROTO-003 - Désactive le chiffrement réversible des mots de passe.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. Modifier aussi la GPO
    « Default Domain Policy » si elle définit ce paramètre.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$p = Get-ADDefaultDomainPasswordPolicy -Server $Server
if (-not $p.ReversibleEncryptionEnabled) { Write-Host 'Déjà désactivé.'; return }
if ($PSCmdlet.ShouldProcess($p.DistinguishedName, 'Désactiver le chiffrement réversible')) {
    Set-ADDefaultDomainPasswordPolicy -Identity $p.DistinguishedName -Server $Server -ReversibleEncryptionEnabled $false
}
# Comptes ayant le drapeau individuel ENCRYPTED_TEXT_PWD_ALLOWED (0x80) :
Get-ADUser -Server $Server -LDAPFilter '(userAccountControl:1.2.840.113556.1.4.803:=128)' | Select-Object SamAccountName
```

</details>

### RMP-PROTO-006

**Accès anonyme via le groupe « Accès compatible pré-Windows 2000 »**

*Anonymous access through the Pre-Windows 2000 Compatible Access group*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 5 |
| Statut | stable (révision 1) |
| Collection | `groups` |
| Sources requises | `ldap` |
| Références | ANSSI `vuln2_compatible_2000_anonymous` (exact) ; MITRE ATT&CK T1087.002 |

Le groupe intégré Accès compatible pré-Windows 2000 (S-1-5-32-554) contient ANONYMOUS LOGON ou Everyone. Ses membres peuvent lire la plupart des attributs des utilisateurs et des groupes : une session anonyme suffit alors pour énumérer l'annuaire (comptes, appartenances, descriptions), préalable à la pulvérisation de mots de passe et au ciblage des administrateurs.

Condition :

```
obj.sid == "S-1-5-32-554"
&& ("S-1-5-7" in obj.wellKnownMemberSids || "S-1-1-0" in obj.wellKnownMemberSids)
```

**Correction** (effort 1) : Retirer ANONYMOUS LOGON et Everyone du groupe. Vérifier au préalable qu'aucune application ancienne (serveurs NT4, RAS) n'en dépend ; Authenticated Users suffit en général.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PROTO-006 - Retire ANONYMOUS LOGON et Everyone du groupe pré-Windows 2000.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$g = Get-ADGroup -Identity 'S-1-5-32-554' -Server $Server -Properties member
foreach ($sid in 'S-1-5-7', 'S-1-1-0') {
    $dn = $g.member | Where-Object { $_ -like "CN=$sid,*" }
    if ($dn -and $PSCmdlet.ShouldProcess($g.DistinguishedName, "Retirer $sid")) {
        Set-ADGroup -Identity $g -Server $Server -Remove @{ member = $dn }
    }
}
```

</details>

### RMP-PROTO-008

**Stratégie de mot de passe affinée (PSO) avec chiffrement réversible**

*Fine-grained password policy (PSO) with reversible encryption*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 1 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `password_policies` |
| Sources requises | `ldap`, `ldap_pso` |
| Références | ANSSI `vuln3_reversible_password` (related) ; MITRE ATT&CK T1003.006 |

Une stratégie de mot de passe affinée (PSO) appliquée à des comptes actifs active le stockage des mots de passe avec chiffrement réversible. Le mot de passe de ces comptes est alors conservé sous une forme déchiffrable par quiconque lit la base de l'annuaire (sauvegarde de NTDS.dit, DCSync), même si la politique du domaine l'interdit.

Condition :

```
obj.readable && obj.reversibleEncryption && len(obj.accounts) > 0
```

**Correction** (effort 2) : Désactiver le chiffrement réversible dans la PSO, puis forcer le changement de mot de passe des comptes concernés : la forme réversible déjà stockée n'est effacée qu'au prochain changement. Si une application exige ce stockage (authentification CHAP ou Digest), la remplacer.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PROTO-008 - Désactive le chiffrement réversible d'une PSO.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. Les paramètres de la PSO
    sont sauvegardés (Export-Clixml) avant toute modification. Le script ne
    force pas le changement de mot de passe des comptes : il les liste.
.EXAMPLE
    .\RMP-PROTO-008.ps1 -Name "PSO-Legacy" -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $Name,
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$pso = Get-ADFineGrainedPasswordPolicy -Identity $Name
$backup = Join-Path $BackupDirectory "RMP-PROTO-008_$($Name)_$(Get-Date -Format 'yyyyMMdd-HHmmss').xml"
$pso | Export-Clixml -Path $backup -WhatIf:$false
Write-Host "PSO sauvegardée dans $backup"
if ($PSCmdlet.ShouldProcess($pso.DistinguishedName, 'Chiffrement réversible désactivé')) {
    Set-ADFineGrainedPasswordPolicy -Identity $pso -ReversibleEncryptionEnabled $false
}
Write-Host 'Comptes et groupes visés (forcer ensuite le changement de mot de passe des comptes) :'
Get-ADFineGrainedPasswordPolicySubject -Identity $pso | Format-Table Name, ObjectClass, DistinguishedName -AutoSize
```

</details>

### RMP-PROTO-013

**Identifiants en clair dans les scripts de GPO ou de NETLOGON**

*Cleartext credentials in GPO or NETLOGON scripts*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `script_secrets` |
| Sources requises | `ldap`, `smb_gpo_content` |
| Références | MITRE ATT&CK T1552.001 |

Un script de GPO (démarrage, arrêt, ouverture ou fermeture de session, paramètres de scripts.ini et psscripts.ini) ou un script du partage NETLOGON contient un mot de passe écrit en clair : net use ou net user avec mot de passe, psexec -p, cmdkey /pass, schtasks /rp, MapNetworkDrive, ConvertTo-SecureString -AsPlainText, paramètre -Password, chaîne de connexion ou variable nommée comme un mot de passe. Ces partages sont lisibles par tout utilisateur authentifié du domaine. La détection est heuristique : une valeur qui est une variable ($x, %x%), un joker (*) ou un gabarit (<…>) n'est pas signalée. Le secret est masqué dans le snapshot et dans le rapport.

Condition :

```
true
```

**Correction** (effort 2) : Considérer chaque mot de passe relevé comme compromis et le changer, puis retirer l'identifiant du script. Selon l'usage : accès aux partages avec l'identité de l'utilisateur ou de l'ordinateur (sans /user), tâches planifiées et services sous compte de service géré (gMSA), mappage de lecteurs par les préférences de GPO sans mot de passe, secrets dans un coffre (Microsoft.PowerShell.SecretManagement) lisible des seuls comptes qui en ont besoin. Vérifier aussi les copies des scripts (.bak, .old) et l'historique des sauvegardes de SYSVOL.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
<#
.SYNOPSIS
    RMP-PROTO-013 - Recherche les identifiants en clair dans SYSVOL et NETLOGON.
.DESCRIPTION
    Diagnostic en lecture seule : un mot de passe exposé doit être changé
    puis retiré du script à la main. Le script liste les lignes suspectes,
    secret masqué. -Backup copie les fichiers concernés (avec leurs
    horodatages) avant leur modification manuelle.
.EXAMPLE
    .\RMP-PROTO-013.ps1 -Backup -BackupDirectory C:\Sauvegardes\Scripts
#>
[CmdletBinding()]
param(
    [string] $Domain = $env:USERDNSDOMAIN,
    [switch] $Backup,
    [string] $BackupDirectory = (Join-Path $env:TEMP 'RMP-PROTO-013')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$roots = @("\\$Domain\SYSVOL\$Domain\Policies", "\\$Domain\NETLOGON")
$ext = '*.bat', '*.cmd', '*.ps1', '*.psm1', '*.psd1', '*.vbs', '*.js', '*.wsf', '*.kix', 'scripts.ini', 'psscripts.ini'
$patterns = @(
    '(?i)\bnet(\.exe)?\s+use\b.*\\\\\S+\s+(?!/)(?!\*)\S+',
    '(?i)\bnet(\.exe)?\s+user\s+\S+\s+(?![/%*])\S+',
    '(?i)\bpsexec\S*\b.*\s-p\s+(?!\*)\S+',
    '(?i)\bcmdkey\b.*/pass:\S+',
    '(?i)\bschtasks\b.*/rp\s+(?!\*)\S+',
    '(?i)MapNetworkDrive\s*\(?.*,.*,.*,.*,\s*"[^"]+"',
    '(?i)ConvertTo-SecureString\s+(-String\s+)?["''][^"'']+["''].*-AsPlainText',
    '(?i)(^|[\s=])-(password|pwd|plainpassword|pass)\s+(?![$(])\S+',
    '(?i)(password|passwd|pwd|mdp|motdepasse|secret)\d*\s*=\s*["'']?(?![$%(])[^\s"'';]{3,}'
)
$found = foreach ($root in $roots) {
    foreach ($f in Get-ChildItem -Path $root -Recurse -File -Include $ext -ErrorAction SilentlyContinue) {
        foreach ($m in Select-String -Path $f.FullName -Pattern $patterns -ErrorAction SilentlyContinue) {
            [pscustomobject]@{
                Fichier = $f.FullName
                Ligne   = $m.LineNumber
                Extrait = ($m.Line.Trim() -replace '(?i)((/pass:|/rp\s+|-p\s+|-password\s+|=\s*)["'']?)[^\s"'';]+', '$1********')
            }
        }
    }
}
if (-not $found) { Write-Host 'Aucun identifiant en clair trouvé.'; return }
$found | Format-Table -AutoSize -Wrap
Write-Warning 'Changer chaque mot de passe concerné, puis le retirer du script.'
if ($Backup) {
    New-Item -ItemType Directory -Path $BackupDirectory -Force | Out-Null
    foreach ($file in $found | Select-Object -ExpandProperty Fichier -Unique) {
        $dest = Join-Path $BackupDirectory (($file -replace '^\\\\', '') -replace '[\\:]', '_')
        Copy-Item -LiteralPath $file -Destination $dest -Force
        Write-Host "Copie : $file -> $dest"
    }
}
```

</details>

### RMP-PROTO-015

**Privilège sensible accordé par GPO à un groupe ouvert à tous**

*Sensitive privilege granted by GPO to a group open to everyone*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 1 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `gpo_user_rights` |
| Sources requises | `ldap`, `smb_gpo_content` |
| Références | MITRE ATT&CK T1484.001, T1134 |

Une GPO accorde un privilège qui donne le contrôle de la machine (SeDebug, SeTcb, SeBackup, SeRestore, SeTakeOwnership, SeLoadDriver, SeImpersonate, SeAssignPrimaryToken, SeCreateToken, SeManageVolume, SeSecurity…) à un groupe dont tout utilisateur fait partie : Everyone, Authenticated Users, Utilisateurs du domaine, Utilisateurs (BUILTIN)… sur des ordinateurs hors Tier 0. N'importe quel compte du domaine devient alors administrateur de ces machines et peut y lire les secrets des sessions ouvertes (comptes de service, administrateurs). Le cas des contrôleurs de domaine et des serveurs Tier 0 relève de RMP-PROTO-014.

Condition :

```
obj.dangerous && len(obj.openToAll) > 0 && obj.otherHostsCount > 0
```

**Correction** (effort 2) : Retirer le groupe ouvert à tous du droit dans la GPO (Attribution des droits utilisateur) et revenir aux valeurs par défaut de Windows. Si un groupe d'utilisateurs a besoin d'une capacité précise, la déléguer par un groupe dédié et restreint, ou par une solution d'élévation contrôlée.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules GroupPolicy
<#
.SYNOPSIS
    RMP-PROTO-015 - Liste les droits d'utilisateur sensibles accordés par une GPO.
.DESCRIPTION
    Diagnostic en lecture seule : lit la section [Privilege Rights] du modèle
    de sécurité de la GPO dans SYSVOL et traduit les SID. La modification se
    fait dans la console de gestion des stratégies de groupe ; -Backup
    sauvegarde d'abord la GPO (Backup-GPO).
.EXAMPLE
    .\RMP-PROTO-015.ps1 -Name 'Default Domain Controllers Policy' -Backup
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $Name,
    [string] $Domain = $env:USERDNSDOMAIN,
    [switch] $Backup,
    [string] $BackupDirectory = (Join-Path $env:TEMP 'RMP-PROTO-015')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$sensitive = 'SeDebugPrivilege','SeTcbPrivilege','SeBackupPrivilege','SeRestorePrivilege','SeTakeOwnershipPrivilege',
    'SeLoadDriverPrivilege','SeImpersonatePrivilege','SeAssignPrimaryTokenPrivilege','SeCreateTokenPrivilege',
    'SeManageVolumePrivilege','SeSecurityPrivilege','SeSystemEnvironmentPrivilege','SeRelabelPrivilege',
    'SeTrustedCredManAccessPrivilege','SeEnableDelegationPrivilege','SeSyncAgentPrivilege',
    'SeServiceLogonRight','SeBatchLogonRight','SeInteractiveLogonRight','SeRemoteInteractiveLogonRight'
$gpo = Get-GPO -Name $Name -Domain $Domain
$inf = "\\$Domain\SYSVOL\$Domain\Policies\{$($gpo.Id)}\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
if (-not (Test-Path -LiteralPath $inf)) { Write-Host "La GPO $Name ne définit aucun droit d'utilisateur."; return }
$section = $false
foreach ($line in Get-Content -LiteralPath $inf) {
    if ($line -match '^\s*\[(.+)\]\s*$') { $section = ($Matches[1] -eq 'Privilege Rights'); continue }
    if (-not $section -or $line -notmatch '^\s*(\w+)\s*=\s*(.*)$') { continue }
    $right = $Matches[1]
    if ($right -notin $sensitive) { continue }
    $names = foreach ($t in ($Matches[2] -split ',') | Where-Object { $_.Trim() }) {
        $t = $t.Trim()
        if ($t.StartsWith('*')) {
            try { (New-Object System.Security.Principal.SecurityIdentifier($t.Substring(1))).Translate([System.Security.Principal.NTAccount]).Value }
            catch { $t }
        } else { $t }
    }
    [pscustomobject]@{ Droit = $right; Titulaires = ($names -join ', ') }
}
if ($Backup) {
    New-Item -ItemType Directory -Path $BackupDirectory -Force | Out-Null
    Backup-GPO -Guid $gpo.Id -Domain $Domain -Path $BackupDirectory -Comment 'Avant modification des droits (RMP-PROTO-015)' | Out-Null
    Write-Host "GPO sauvegardée dans $BackupDirectory"
}
```

</details>

### RMP-PROTO-016

**Comptes Tier 0 autorisés à ouvrir une session sur des machines hors Tier 0**

*Tier 0 accounts allowed to log on to non-Tier 0 machines*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `gpo_user_rights` |
| Sources requises | `ldap`, `smb_gpo_content` |
| Références | MITRE ATT&CK T1078.002, T1003.004 |

Une GPO accorde à un compte ou groupe Tier 0 du domaine (Admins du domaine, Administrateurs de l'entreprise, comptes privilégiés…) un droit d'ouverture de session sur des ordinateurs hors Tier 0 : ouvrir une session en tant que service (SeServiceLogonRight) ou en tant que tâche (SeBatchLogonRight), dont le mot de passe est alors stocké en secret LSA sur la machine, ou ouvrir une session locale ou Bureau à distance (SeInteractiveLogonRight, SeRemoteInteractiveLogonRight), qui laisse les identifiants en mémoire. Un administrateur de cette machine récupère ces secrets et prend le contrôle du domaine : c'est la rupture du modèle de tiering. Les groupes BUILTIN (Administrateurs, Opérateurs de sauvegarde…) désignent les groupes locaux d'un serveur membre et ne sont pas signalés.

Condition :

```
obj.logonRight && len(obj.tier0Domain) > 0 && obj.otherHostsCount > 0
```

**Correction** (effort 2) : Retirer les principaux Tier 0 du droit dans cette GPO et faire tourner les services et tâches avec un compte du tier de la machine (de préférence un compte de service géré). Compléter par les droits de refus (Interdire l'ouverture de session locale, par le Bureau à distance, en tant que service et en tant que tâche) pour les groupes Tier 0 sur les GPO des Tier 1 et 2, ou par des silos d'authentification. Changer ensuite le mot de passe des comptes Tier 0 concernés, qui ont pu être exposés.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules GroupPolicy
<#
.SYNOPSIS
    RMP-PROTO-016 - Liste les droits d'utilisateur sensibles accordés par une GPO.
.DESCRIPTION
    Diagnostic en lecture seule : lit la section [Privilege Rights] du modèle
    de sécurité de la GPO dans SYSVOL et traduit les SID. La modification se
    fait dans la console de gestion des stratégies de groupe ; -Backup
    sauvegarde d'abord la GPO (Backup-GPO).
.EXAMPLE
    .\RMP-PROTO-016.ps1 -Name 'Default Domain Controllers Policy' -Backup
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $Name,
    [string] $Domain = $env:USERDNSDOMAIN,
    [switch] $Backup,
    [string] $BackupDirectory = (Join-Path $env:TEMP 'RMP-PROTO-016')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$sensitive = 'SeDebugPrivilege','SeTcbPrivilege','SeBackupPrivilege','SeRestorePrivilege','SeTakeOwnershipPrivilege',
    'SeLoadDriverPrivilege','SeImpersonatePrivilege','SeAssignPrimaryTokenPrivilege','SeCreateTokenPrivilege',
    'SeManageVolumePrivilege','SeSecurityPrivilege','SeSystemEnvironmentPrivilege','SeRelabelPrivilege',
    'SeTrustedCredManAccessPrivilege','SeEnableDelegationPrivilege','SeSyncAgentPrivilege',
    'SeServiceLogonRight','SeBatchLogonRight','SeInteractiveLogonRight','SeRemoteInteractiveLogonRight'
$gpo = Get-GPO -Name $Name -Domain $Domain
$inf = "\\$Domain\SYSVOL\$Domain\Policies\{$($gpo.Id)}\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
if (-not (Test-Path -LiteralPath $inf)) { Write-Host "La GPO $Name ne définit aucun droit d'utilisateur."; return }
$section = $false
foreach ($line in Get-Content -LiteralPath $inf) {
    if ($line -match '^\s*\[(.+)\]\s*$') { $section = ($Matches[1] -eq 'Privilege Rights'); continue }
    if (-not $section -or $line -notmatch '^\s*(\w+)\s*=\s*(.*)$') { continue }
    $right = $Matches[1]
    if ($right -notin $sensitive) { continue }
    $names = foreach ($t in ($Matches[2] -split ',') | Where-Object { $_.Trim() }) {
        $t = $t.Trim()
        if ($t.StartsWith('*')) {
            try { (New-Object System.Security.Principal.SecurityIdentifier($t.Substring(1))).Translate([System.Security.Principal.NTAccount]).Value }
            catch { $t }
        } else { $t }
    }
    [pscustomobject]@{ Droit = $right; Titulaires = ($names -join ', ') }
}
if ($Backup) {
    New-Item -ItemType Directory -Path $BackupDirectory -Force | Out-Null
    Backup-GPO -Guid $gpo.Id -Domain $Domain -Path $BackupDirectory -Comment 'Avant modification des droits (RMP-PROTO-016)' | Out-Null
    Write-Host "GPO sauvegardée dans $BackupDirectory"
}
```

</details>

### RMP-PROTO-018

**Groupe ouvert à tous ajouté par GPO aux administrateurs ou au Bureau à distance**

*Group open to everyone added by GPO to local administrators or remote desktop users*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 1 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `gpo_local_groups` |
| Sources requises | `ldap`, `smb_gpo_content` |
| Références | MITRE ATT&CK T1484.001, T1078.002 |

Une GPO ajoute un groupe dont tout utilisateur fait partie (Everyone, Authenticated Users, Utilisateurs du domaine, Ordinateurs du domaine, Utilisateurs BUILTIN…) à un groupe d'administration (Administrateurs, Opérateurs de sauvegarde, Administrateurs Hyper-V…) ou d'accès distant (Utilisateurs du Bureau à distance, Utilisateurs de gestion à distance) sur des ordinateurs hors Tier 0. Pour un groupe d'administration, tout compte du domaine devient administrateur de ces machines et peut y lire les secrets des sessions ouvertes ; pour un groupe d'accès distant, tout compte peut s'y connecter et tenter une élévation locale. Le cas des contrôleurs de domaine et des serveurs Tier 0 relève de RMP-PROTO-017.

Condition :

```
len(obj.openToAll) > 0 && obj.otherHostsCount > 0
```

**Correction** (effort 2) : Retirer le groupe ouvert à tous de la GPO et le remplacer par un groupe d'administration dédié au tier des machines (par exemple un groupe d'administrateurs des serveurs Tier 1, ou des postes Tier 2), ou par LAPS pour le compte administrateur local. Vérifier ensuite le contenu réel du groupe local sur les machines concernées.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules GroupPolicy
<#
.SYNOPSIS
    RMP-PROTO-018 - Liste les groupes locaux remplis par une GPO.
.DESCRIPTION
    Diagnostic en lecture seule : lit les groupes restreints (section
    [Group Membership] de GptTmpl.inf) et les préférences de groupes locaux
    (Machine\Preferences\Groups\Groups.xml) de la GPO dans SYSVOL et traduit
    les SID. La modification se fait dans la console de gestion des
    stratégies de groupe ; -Backup sauvegarde d'abord la GPO (Backup-GPO).
.EXAMPLE
    .\RMP-PROTO-018.ps1 -Name 'Serveurs - Administrateurs locaux' -Backup
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $Name,
    [string] $Domain = $env:USERDNSDOMAIN,
    [switch] $Backup,
    [string] $BackupDirectory = (Join-Path $env:TEMP 'RMP-PROTO-018')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
function Resolve-Name([string] $t) {
    $t = $t.Trim().Trim('"')
    if ($t.StartsWith('*')) {
        try { return (New-Object System.Security.Principal.SecurityIdentifier($t.Substring(1))).Translate([System.Security.Principal.NTAccount]).Value }
        catch { return $t }
    }
    return $t
}
$gpo = Get-GPO -Name $Name -Domain $Domain
$root = "\\$Domain\SYSVOL\$Domain\Policies\{$($gpo.Id)}\Machine"
$inf = Join-Path $root 'Microsoft\Windows NT\SecEdit\GptTmpl.inf'
if (Test-Path -LiteralPath $inf) {
    $section = $false
    foreach ($line in Get-Content -LiteralPath $inf) {
        if ($line -match '^\s*\[(.+)\]\s*$') { $section = ($Matches[1] -eq 'Group Membership'); continue }
        if (-not $section -or $line -notmatch '^\s*(.+?)__(Members|Memberof)\s*=\s*(.*)$') { continue }
        $names = foreach ($t in ($Matches[3] -split ',') | Where-Object { $_.Trim() }) { Resolve-Name $t }
        [pscustomobject]@{
            Mecanisme = 'Groupes restreints'
            Groupe    = Resolve-Name $Matches[1]
            Ligne     = $Matches[2]
            Membres   = ($names -join ', ')
        }
    }
}
$xml = Join-Path $root 'Preferences\Groups\Groups.xml'
if (Test-Path -LiteralPath $xml) {
    [xml] $doc = Get-Content -LiteralPath $xml -Raw
    foreach ($g in $doc.SelectNodes('//Group')) {
        $p = $g.Properties
        $members = foreach ($m in $p.SelectNodes('Members/Member')) {
            $n = if ($m.sid) { Resolve-Name ('*' + $m.sid) } else { $m.name }
            '{0} {1}' -f $m.action, $n
        }
        [pscustomobject]@{
            Mecanisme = 'Préférences' + $(if ($g.disabled -eq '1') { ' (désactivé)' } else { '' })
            Groupe    = $p.groupName
            Ligne     = 'action ' + $p.action + $(if ($p.deleteAllUsers -eq '1' -or $p.deleteAllGroups -eq '1') { ', membres existants retirés' } else { '' })
            Membres   = ($members -join ', ')
        }
    }
}
if ($Backup) {
    New-Item -ItemType Directory -Path $BackupDirectory -Force | Out-Null
    Backup-GPO -Guid $gpo.Id -Domain $Domain -Path $BackupDirectory -Comment 'Avant modification des groupes locaux (RMP-PROTO-018)' | Out-Null
    Write-Host "GPO sauvegardée dans $BackupDirectory"
}
```

</details>

### RMP-PROTO-020

**Principal hors Tier 0 et Tier 1 ajouté par GPO aux administrateurs de serveurs Tier 1**

*Principal outside Tier 0 and Tier 1 added by GPO to the administrators of Tier 1 servers*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 5 |
| Statut | stable (révision 1) |
| Collection | `gpo_local_groups` |
| Sources requises | `ldap`, `smb_gpo_content` |
| Références | MITRE ATT&CK T1484.001, T1078.002 |

Une GPO ajoute à un groupe d'administration (Administrateurs, Opérateurs de sauvegarde…) d'ordinateurs Tier 1 (rangés sous l'UO Tier 1) un compte ou un groupe du domaine qui n'est ni Tier 0 ni Tier 1 : groupe du Tier 2 (support des postes de travail), compte ou groupe rangé hors des UO de tiering. Ce principal prend le contrôle des serveurs Tier 1 et des secrets des comptes Tier 1 qui s'y connectent. Les groupes ouverts à tous relèvent de RMP-PROTO-018. La règle n'a d'effet que si une UO Tier 1 est détectée (ou donnée par --tier1-ou).

Condition :

```
obj.role == 'admin' && obj.tier1HostsCount > 0 && len(obj.belowTier1) > 0
```

**Correction** (effort 2) : Retirer le principal de la GPO, ou le ranger dans le Tier 1 s'il administre réellement ces serveurs (UO Tier 1, comptes d'administration dédiés, postes d'administration Tier 1). Vérifier ensuite le contenu réel du groupe local sur les serveurs concernés.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules GroupPolicy
<#
.SYNOPSIS
    RMP-PROTO-020 - Liste les groupes locaux remplis par une GPO.
.DESCRIPTION
    Diagnostic en lecture seule : lit les groupes restreints (section
    [Group Membership] de GptTmpl.inf) et les préférences de groupes locaux
    (Machine\Preferences\Groups\Groups.xml) de la GPO dans SYSVOL et traduit
    les SID. La modification se fait dans la console de gestion des
    stratégies de groupe ; -Backup sauvegarde d'abord la GPO (Backup-GPO).
.EXAMPLE
    .\RMP-PROTO-020.ps1 -Name 'Serveurs - Administrateurs locaux' -Backup
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $Name,
    [string] $Domain = $env:USERDNSDOMAIN,
    [switch] $Backup,
    [string] $BackupDirectory = (Join-Path $env:TEMP 'RMP-PROTO-020')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
function Resolve-Name([string] $t) {
    $t = $t.Trim().Trim('"')
    if ($t.StartsWith('*')) {
        try { return (New-Object System.Security.Principal.SecurityIdentifier($t.Substring(1))).Translate([System.Security.Principal.NTAccount]).Value }
        catch { return $t }
    }
    return $t
}
$gpo = Get-GPO -Name $Name -Domain $Domain
$root = "\\$Domain\SYSVOL\$Domain\Policies\{$($gpo.Id)}\Machine"
$inf = Join-Path $root 'Microsoft\Windows NT\SecEdit\GptTmpl.inf'
if (Test-Path -LiteralPath $inf) {
    $section = $false
    foreach ($line in Get-Content -LiteralPath $inf) {
        if ($line -match '^\s*\[(.+)\]\s*$') { $section = ($Matches[1] -eq 'Group Membership'); continue }
        if (-not $section -or $line -notmatch '^\s*(.+?)__(Members|Memberof)\s*=\s*(.*)$') { continue }
        $names = foreach ($t in ($Matches[3] -split ',') | Where-Object { $_.Trim() }) { Resolve-Name $t }
        [pscustomobject]@{
            Mecanisme = 'Groupes restreints'
            Groupe    = Resolve-Name $Matches[1]
            Ligne     = $Matches[2]
            Membres   = ($names -join ', ')
        }
    }
}
$xml = Join-Path $root 'Preferences\Groups\Groups.xml'
if (Test-Path -LiteralPath $xml) {
    [xml] $doc = Get-Content -LiteralPath $xml -Raw
    foreach ($g in $doc.SelectNodes('//Group')) {
        $p = $g.Properties
        $members = foreach ($m in $p.SelectNodes('Members/Member')) {
            $n = if ($m.sid) { Resolve-Name ('*' + $m.sid) } else { $m.name }
            '{0} {1}' -f $m.action, $n
        }
        [pscustomobject]@{
            Mecanisme = 'Préférences' + $(if ($g.disabled -eq '1') { ' (désactivé)' } else { '' })
            Groupe    = $p.groupName
            Ligne     = 'action ' + $p.action + $(if ($p.deleteAllUsers -eq '1' -or $p.deleteAllGroups -eq '1') { ', membres existants retirés' } else { '' })
            Membres   = ($members -join ', ')
        }
    }
}
if ($Backup) {
    New-Item -ItemType Directory -Path $BackupDirectory -Force | Out-Null
    Backup-GPO -Guid $gpo.Id -Domain $Domain -Path $BackupDirectory -Comment 'Avant modification des groupes locaux (RMP-PROTO-020)' | Out-Null
    Write-Host "GPO sauvegardée dans $BackupDirectory"
}
```

</details>

### RMP-PROTO-021

**Signature LDAP non exigée par un contrôleur de domaine**

*LDAP signing not required by a domain controller*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `dc_hardening` |
| Sources requises | `ldap` |
| Références | MITRE ATT&CK T1557, T1187 |

Le contrôleur de domaine n'exige pas la signature des sessions LDAP (« Contrôleur de domaine : conditions requises pour la signature de serveur LDAP », LDAPServerIntegrity différent de 2). Un attaquant en position d'intercepter ou de relayer une authentification NTLM (coercition PetitPotam ou PrinterBug, empoisonnement LLMNR, mitm6) peut la relayer vers LDAP sans signature et modifier l'annuaire avec l'identité relayée : délégation basée sur les ressources, shadow credentials, ajout à un groupe. Avant d'exiger la signature, repérer les clients qui se lient sans signature (événement 2889 du journal Directory Service, niveau de diagnostic 16 LDAP Interface Events à 2). Valeur lue dans le registre de chaque DC quand la collecte tourne sous Windows avec --auth sspi ; sinon déduite des GPO qui s'appliquent au DC (GptTmpl.inf), à défaut la valeur par défaut de Windows Server. L'origine de la valeur figure dans la preuve.

Condition :

```
!obj.ldapSigningRequired
```

**Correction** (effort 2) : Après avoir corrigé les clients qui se lient sans signature (événement 2889), régler « Contrôleur de domaine : conditions requises pour la signature de serveur LDAP » sur « Exiger la signature » dans la GPO des contrôleurs de domaine, et côté clients « Sécurité réseau : conditions requises pour la signature de client LDAP » sur « Négocier la signature » au moins.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory, GroupPolicy
<#
.SYNOPSIS
    RMP-PROTO-021 - Signature LDAP des contrôleurs de domaine.
.DESCRIPTION
    Lit HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters\LDAPServerIntegrity sur chaque contrôleur de domaine (registre à
    distance) et indique ceux qui ne sont pas à la valeur attendue (2 = exiger la signature).
    Par défaut, simulation seulement. Avec -Apply, sauvegarde la GPO
    indiquée (Backup-GPO) puis y écrit la valeur (Set-GPRegistryValue) ;
    lier cette GPO à l'UO Domain Controllers si ce n'est pas déjà le cas.
    Repérer d'abord les liaisons LDAP sans signature (événement 2889) : elles seront refusées.
.EXAMPLE
    .\RMP-PROTO-021.ps1
.EXAMPLE
    .\RMP-PROTO-021.ps1 -GpoName 'Default Domain Controllers Policy' -Apply
#>
[CmdletBinding()]
param(
    [string] $Domain = $env:USERDNSDOMAIN,
    [string] $GpoName = 'Default Domain Controllers Policy',
    [switch] $Apply,
    [string] $BackupDirectory = (Join-Path $env:TEMP 'RMP-PROTO-021')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$key = 'SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
$name = 'LDAPServerIntegrity'
$want = 2
$bad = 0
foreach ($dc in Get-ADDomainController -Filter * -Server $Domain) {
    try {
        $hklm = [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey('LocalMachine', $dc.HostName)
        $k = $hklm.OpenSubKey($key)
        $v = if ($k) { $k.GetValue($name) } else { $null }
        $hklm.Close()
    } catch { Write-Warning "$($dc.HostName) : registre illisible ($($_.Exception.Message))"; continue }
    $state = if ($null -eq $v) { 'non configuré' } else { $v }
    $ok = $null -ne $v -and [int]$v -ge 2
    if (-not $ok) { $bad++ }
    [pscustomobject]@{ DC = $dc.HostName; Valeur = $state; Conforme = $ok }
}
if ($bad -eq 0) { Write-Host 'Tous les contrôleurs de domaine sont conformes.'; return }
if (-not $Apply) {
    Write-Host "Simulation : $bad DC non conforme(s). Relancer avec -Apply pour écrire $name = $want dans la GPO « $GpoName »."
    return
}
$gpo = Get-GPO -Name $GpoName -Domain $Domain
New-Item -ItemType Directory -Path $BackupDirectory -Force | Out-Null
Backup-GPO -Guid $gpo.Id -Domain $Domain -Path $BackupDirectory -Comment 'Avant RMP-PROTO-021' | Out-Null
Write-Host "GPO sauvegardée dans $BackupDirectory"
Set-GPRegistryValue -Guid $gpo.Id -Domain $Domain -Key "HKLM\$key" -ValueName $name -Type DWord -Value $want | Out-Null
Write-Host "$name = $want écrit dans la GPO « $GpoName » ; appliqué au prochain rafraîchissement (gpupdate /force sur les DC)."
```

</details>

### RMP-PROTO-023

**NTLMv1 ou LM accepté par un contrôleur de domaine**

*NTLMv1 or LM accepted by a domain controller*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `dc_hardening` |
| Sources requises | `ldap` |
| Références | MITRE ATT&CK T1557, T1110.002 |

Le niveau d'authentification LAN Manager du contrôleur de domaine (« Sécurité réseau : niveau d'authentification LAN Manager », LmCompatibilityLevel) est inférieur à 5 : le DC accepte encore les réponses NTLMv1 (et LM sous le niveau 4). Une réponse NTLMv1 se ramène au hachage NT du compte (tables précalculées, cassage de DES), y compris pour un compte d'ordinateur de DC obtenu par coercition, ce qui mène à DCSync. Windows vaut 3 par défaut. Avant de passer à 5, repérer les authentifications NTLMv1 (événement 4624, champ « Package name (NTLM only) » = NTLM V1). Valeur lue dans le registre de chaque DC quand la collecte tourne sous Windows avec --auth sspi ; sinon déduite des GPO qui s'appliquent au DC (GptTmpl.inf), à défaut la valeur par défaut de Windows Server. L'origine de la valeur figure dans la preuve.

Condition :

```
obj.ntlmv1Accepted
```

**Correction** (effort 2) : Repérer les clients NTLMv1 (événements 4624), les reconfigurer, puis régler « Sécurité réseau : niveau d'authentification LAN Manager » sur « Envoyer uniquement les réponses NTLMv2. Refuser LM et NTLM » (5) dans la GPO des contrôleurs de domaine (et au moins 3 sur tout le domaine).

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory, GroupPolicy
<#
.SYNOPSIS
    RMP-PROTO-023 - Niveau d'authentification LAN Manager des contrôleurs de domaine.
.DESCRIPTION
    Lit HKLM\SYSTEM\CurrentControlSet\Control\Lsa\LmCompatibilityLevel sur chaque contrôleur de domaine (registre à
    distance) et indique ceux qui ne sont pas à la valeur attendue (5 = refuser LM et NTLMv1).
    Par défaut, simulation seulement. Avec -Apply, sauvegarde la GPO
    indiquée (Backup-GPO) puis y écrit la valeur (Set-GPRegistryValue) ;
    lier cette GPO à l'UO Domain Controllers si ce n'est pas déjà le cas.
    Repérer d'abord les authentifications NTLMv1 (événement 4624) : elles seront refusées.
.EXAMPLE
    .\RMP-PROTO-023.ps1
.EXAMPLE
    .\RMP-PROTO-023.ps1 -GpoName 'Default Domain Controllers Policy' -Apply
#>
[CmdletBinding()]
param(
    [string] $Domain = $env:USERDNSDOMAIN,
    [string] $GpoName = 'Default Domain Controllers Policy',
    [switch] $Apply,
    [string] $BackupDirectory = (Join-Path $env:TEMP 'RMP-PROTO-023')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$key = 'SYSTEM\CurrentControlSet\Control\Lsa'
$name = 'LmCompatibilityLevel'
$want = 5
$bad = 0
foreach ($dc in Get-ADDomainController -Filter * -Server $Domain) {
    try {
        $hklm = [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey('LocalMachine', $dc.HostName)
        $k = $hklm.OpenSubKey($key)
        $v = if ($k) { $k.GetValue($name) } else { $null }
        $hklm.Close()
    } catch { Write-Warning "$($dc.HostName) : registre illisible ($($_.Exception.Message))"; continue }
    $state = if ($null -eq $v) { 'non configuré' } else { $v }
    $ok = $null -ne $v -and [int]$v -ge 5
    if (-not $ok) { $bad++ }
    [pscustomobject]@{ DC = $dc.HostName; Valeur = $state; Conforme = $ok }
}
if ($bad -eq 0) { Write-Host 'Tous les contrôleurs de domaine sont conformes.'; return }
if (-not $Apply) {
    Write-Host "Simulation : $bad DC non conforme(s). Relancer avec -Apply pour écrire $name = $want dans la GPO « $GpoName »."
    return
}
$gpo = Get-GPO -Name $GpoName -Domain $Domain
New-Item -ItemType Directory -Path $BackupDirectory -Force | Out-Null
Backup-GPO -Guid $gpo.Id -Domain $Domain -Path $BackupDirectory -Comment 'Avant RMP-PROTO-023' | Out-Null
Write-Host "GPO sauvegardée dans $BackupDirectory"
Set-GPRegistryValue -Guid $gpo.Id -Domain $Domain -Key "HKLM\$key" -ValueName $name -Type DWord -Value $want | Out-Null
Write-Host "$name = $want écrit dans la GPO « $GpoName » ; appliqué au prochain rafraîchissement (gpupdate /force sur les DC)."
```

</details>

### RMP-PROTO-024

**Service Spouleur d'impression actif sur un contrôleur de domaine**

*Print Spooler service active on a domain controller*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `dc_hardening` |
| Sources requises | `ldap` |
| Références | MITRE ATT&CK T1187, T1210 |

Le service Spouleur d'impression tourne, ou démarre automatiquement, sur le contrôleur de domaine. Tout utilisateur authentifié peut l'obliger à s'authentifier vers une machine de son choix (PrinterBug, MS-RPRN RpcRemoteFindFirstPrinterChangeNotification) : le TGT du compte du DC est alors capturé sur un serveur à délégation non contrainte, ou son authentification relayée vers AD CS (ESC8) ou LDAP, ce qui mène à la compromission du domaine. Le Spouleur a aussi porté PrintNightmare (CVE-2021-34527). Un DC n'a pas à imprimer ni à partager d'imprimante. État lu par le gestionnaire de services du DC quand c'est possible ; sans lui, un démarrage autre que « désactivé » est signalé.

Condition :

```
obj.spoolerActive
```

**Correction** (effort 1) : Désactiver le service Spouleur d'impression sur tous les contrôleurs de domaine par la GPO des DC (Paramètres de sécurité > Services système > Spouleur d'impression : Désactivé), puis l'arrêter (Stop-Service Spooler) ou redémarrer les DC.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory, GroupPolicy
<#
.SYNOPSIS
    RMP-PROTO-024 - Spouleur d'impression des contrôleurs de domaine.
.DESCRIPTION
    Lit HKLM\SYSTEM\CurrentControlSet\Services\Spooler\Start sur chaque contrôleur de domaine (registre à
    distance) et indique ceux qui ne sont pas à la valeur attendue (4 = désactivé).
    Par défaut, simulation seulement. Avec -Apply, sauvegarde la GPO
    indiquée (Backup-GPO) puis y écrit la valeur (Set-GPRegistryValue) ;
    lier cette GPO à l'UO Domain Controllers si ce n'est pas déjà le cas.
    Le service reste en cours d'exécution jusqu'à son arrêt ou au redémarrage du DC.
.EXAMPLE
    .\RMP-PROTO-024.ps1
.EXAMPLE
    .\RMP-PROTO-024.ps1 -GpoName 'Default Domain Controllers Policy' -Apply
#>
[CmdletBinding()]
param(
    [string] $Domain = $env:USERDNSDOMAIN,
    [string] $GpoName = 'Default Domain Controllers Policy',
    [switch] $Apply,
    [string] $BackupDirectory = (Join-Path $env:TEMP 'RMP-PROTO-024')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$key = 'SYSTEM\CurrentControlSet\Services\Spooler'
$name = 'Start'
$want = 4
$bad = 0
foreach ($dc in Get-ADDomainController -Filter * -Server $Domain) {
    try {
        $hklm = [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey('LocalMachine', $dc.HostName)
        $k = $hklm.OpenSubKey($key)
        $v = if ($k) { $k.GetValue($name) } else { $null }
        $hklm.Close()
    } catch { Write-Warning "$($dc.HostName) : registre illisible ($($_.Exception.Message))"; continue }
    $state = if ($null -eq $v) { 'non configuré' } else { $v }
    $ok = $null -eq $v -or [int]$v -eq 4
    if (-not $ok) { $bad++ }
    [pscustomobject]@{ DC = $dc.HostName; Valeur = $state; Conforme = $ok }
}
if ($bad -eq 0) { Write-Host 'Tous les contrôleurs de domaine sont conformes.'; return }
if (-not $Apply) {
    Write-Host "Simulation : $bad DC non conforme(s). Relancer avec -Apply pour écrire $name = $want dans la GPO « $GpoName »."
    return
}
$gpo = Get-GPO -Name $GpoName -Domain $Domain
New-Item -ItemType Directory -Path $BackupDirectory -Force | Out-Null
Backup-GPO -Guid $gpo.Id -Domain $Domain -Path $BackupDirectory -Comment 'Avant RMP-PROTO-024' | Out-Null
Write-Host "GPO sauvegardée dans $BackupDirectory"
Set-GPRegistryValue -Guid $gpo.Id -Domain $Domain -Key "HKLM\$key" -ValueName $name -Type DWord -Value $want | Out-Null
Write-Host "$name = $want écrit dans la GPO « $GpoName » ; appliqué au prochain rafraîchissement (gpupdate /force sur les DC). Arrêter ensuite le service sur chaque DC (Stop-Service -Name Spooler) ou redémarrer les DC."
```

</details>

### RMP-PROTO-025

**Signature SMB non exigée par un contrôleur de domaine**

*SMB signing not required by a domain controller*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `dc_hardening` |
| Sources requises | `ldap` |
| Références | MITRE ATT&CK T1557 |

Le serveur SMB du contrôleur de domaine n'exige pas la signature (« Serveur réseau Microsoft : communications signées numériquement (toujours) », RequireSecuritySignature à 0). Une authentification relayée vers SMB sur le DC donne alors accès à ses partages (SYSVOL, NETLOGON) et à ses services RPC avec l'identité relayée, et les fichiers de GPO ou les scripts lus par les clients peuvent être altérés en transit. La Default Domain Controllers Policy l'exige d'origine : un écart vient d'une modification de cette GPO ou d'une GPO concurrente. Valeur lue dans le registre de chaque DC quand la collecte tourne sous Windows avec --auth sspi ; sinon déduite des GPO qui s'appliquent au DC (GptTmpl.inf), à défaut la valeur par défaut de Windows Server. L'origine de la valeur figure dans la preuve.

Condition :

```
!obj.smbSigningRequired
```

**Correction** (effort 1) : Activer « Serveur réseau Microsoft : communications signées numériquement (toujours) » dans la GPO des contrôleurs de domaine (valeur d'origine de la Default Domain Controllers Policy).

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory, GroupPolicy
<#
.SYNOPSIS
    RMP-PROTO-025 - Signature SMB des contrôleurs de domaine.
.DESCRIPTION
    Lit HKLM\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters\RequireSecuritySignature sur chaque contrôleur de domaine (registre à
    distance) et indique ceux qui ne sont pas à la valeur attendue (1 = exiger la signature).
    Par défaut, simulation seulement. Avec -Apply, sauvegarde la GPO
    indiquée (Backup-GPO) puis y écrit la valeur (Set-GPRegistryValue) ;
    lier cette GPO à l'UO Domain Controllers si ce n'est pas déjà le cas.
    Les clients SMB très anciens sans signature seront refusés.
.EXAMPLE
    .\RMP-PROTO-025.ps1
.EXAMPLE
    .\RMP-PROTO-025.ps1 -GpoName 'Default Domain Controllers Policy' -Apply
#>
[CmdletBinding()]
param(
    [string] $Domain = $env:USERDNSDOMAIN,
    [string] $GpoName = 'Default Domain Controllers Policy',
    [switch] $Apply,
    [string] $BackupDirectory = (Join-Path $env:TEMP 'RMP-PROTO-025')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$key = 'SYSTEM\CurrentControlSet\Services\LanManServer\Parameters'
$name = 'RequireSecuritySignature'
$want = 1
$bad = 0
foreach ($dc in Get-ADDomainController -Filter * -Server $Domain) {
    try {
        $hklm = [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey('LocalMachine', $dc.HostName)
        $k = $hklm.OpenSubKey($key)
        $v = if ($k) { $k.GetValue($name) } else { $null }
        $hklm.Close()
    } catch { Write-Warning "$($dc.HostName) : registre illisible ($($_.Exception.Message))"; continue }
    $state = if ($null -eq $v) { 'non configuré' } else { $v }
    $ok = $null -ne $v -and [int]$v -eq 1
    if (-not $ok) { $bad++ }
    [pscustomobject]@{ DC = $dc.HostName; Valeur = $state; Conforme = $ok }
}
if ($bad -eq 0) { Write-Host 'Tous les contrôleurs de domaine sont conformes.'; return }
if (-not $Apply) {
    Write-Host "Simulation : $bad DC non conforme(s). Relancer avec -Apply pour écrire $name = $want dans la GPO « $GpoName »."
    return
}
$gpo = Get-GPO -Name $GpoName -Domain $Domain
New-Item -ItemType Directory -Path $BackupDirectory -Force | Out-Null
Backup-GPO -Guid $gpo.Id -Domain $Domain -Path $BackupDirectory -Comment 'Avant RMP-PROTO-025' | Out-Null
Write-Host "GPO sauvegardée dans $BackupDirectory"
Set-GPRegistryValue -Guid $gpo.Id -Domain $Domain -Key "HKLM\$key" -ValueName $name -Type DWord -Value $want | Out-Null
Write-Host "$name = $want écrit dans la GPO « $GpoName » ; appliqué au prochain rafraîchissement (gpupdate /force sur les DC)."
```

</details>

### RMP-PROTO-026

**Ordinateurs qui envoient des réponses NTLMv1 ou LM**

*Computers sending NTLMv1 or LM responses*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `host_hardening` |
| Sources requises | `ldap`, `smb_gpo_content` |
| Références | MITRE ATT&CK T1557.001, T1110.002 |

Une GPO règle « Sécurité réseau : niveau d'authentification LAN Manager » (LmCompatibilityLevel) sous 3 sur un serveur membre ou un poste de travail actif : comme client, il répond aux défis NTLM en NTLMv1 (et en LM sous 2). Un attaquant qui provoque une authentification (coercition, empoisonnement LLMNR/NBT-NS, partage piégé) obtient une réponse NTLMv1 qui se ramène au hachage NT du compte, y compris celui de l'ordinateur, par tables précalculées ou cassage de DES. Windows vaut 3 par défaut (NTLMv2 seulement) : seule une GPO ou une configuration locale le dégrade. Les contrôleurs de domaine relèvent de RMP-PROTO-023. Valeur déduite des GPO qui s'appliquent à l'ordinateur (GptTmpl.inf et Registry.pol) ; une valeur posée localement n'est pas vue.

Portée (objets examinés) :

```
obj.role != "dc"
```

Condition :

```
obj.sendsNtlmv1
```

**Correction** (effort 2) : Retirer la GPO qui abaisse le niveau, ou régler « Sécurité réseau : niveau d'authentification LAN Manager » sur « Envoyer uniquement les réponses NTLMv2. Refuser LM et NTLM » (5) dans une GPO liée aux UO des serveurs et des postes, après avoir vérifié qu'aucun ancien équipement n'exige NTLMv1.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory, GroupPolicy
<#
.SYNOPSIS
    RMP-PROTO-026 - Niveau d'authentification LAN Manager des serveurs et postes.
.DESCRIPTION
    Lit HKLM\SYSTEM\CurrentControlSet\Control\Lsa\LmCompatibilityLevel sur les ordinateurs
    Windows actifs (connectés depuis 90 jours ; -SearchBase pour limiter à une UO).
    Par défaut, simulation seulement : lit le registre de chaque ordinateur
    visé (registre à distance ; un ordinateur injoignable est signalé et
    ignoré) et indique ceux qui ne sont pas conformes (non configuré ou au moins 3 ; la valeur écrite est 5).
    Avec -Apply, sauvegarde la GPO indiquée (Backup-GPO) puis y écrit les
    valeurs attendues (Set-GPRegistryValue, lu par Rempart dans Registry.pol) ;
    lier cette GPO aux UO concernées si ce n'est pas déjà le cas.
    Les équipements qui n'acceptent que NTLMv1 ne pourront plus être joints.
.EXAMPLE
    .\RMP-PROTO-026.ps1
.EXAMPLE
    .\RMP-PROTO-026.ps1 -GpoName 'SEC - Durcissement NTLM' -Apply
#>
[CmdletBinding()]
param(
    [string] $Domain = $env:USERDNSDOMAIN,
    [string] $GpoName,
    [string] $SearchBase,
    [switch] $Apply,
    [string] $BackupDirectory = (Join-Path $env:TEMP 'RMP-PROTO-026')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$values = @(
    @{ Key = 'SYSTEM\CurrentControlSet\Control\Lsa'; Name = 'LmCompatibilityLevel'; Want = 5 }
)
$limit = (Get-Date).AddDays(-90)
$search = @{ Filter = 'Enabled -eq $true -and OperatingSystem -like "Windows*"'; Properties = 'DNSHostName','LastLogonDate','OperatingSystem'; Server = $Domain }
if ($SearchBase) { $search.SearchBase = $SearchBase }
$targets = Get-ADComputer @search | Where-Object { $_.LastLogonDate -ge $limit -and $_.DNSHostName } | ForEach-Object { $_.DNSHostName }
$bad = 0
foreach ($h in $targets) {
    try {
        $hklm = [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey('LocalMachine', $h)
        $read = @{}
        foreach ($v in $values) {
            $k = $hklm.OpenSubKey($v.Key)
            $read[$v.Name] = if ($k) { $k.GetValue($v.Name); $k.Close() } else { $null }
        }
        $hklm.Close()
    } catch { Write-Warning "$h : registre illisible ($($_.Exception.Message))"; continue }
    $ok = $null -eq $read['LmCompatibilityLevel'] -or [int]$read['LmCompatibilityLevel'] -ge 3
    if (-not $ok) { $bad++ }
    $state = ($values | ForEach-Object { $x = $read[$_.Name]; '{0}={1}' -f $_.Name, $(if ($null -eq $x) { 'non configuré' } else { $x }) }) -join ', '
    [pscustomobject]@{ Ordinateur = $h; Valeurs = $state; Conforme = $ok }
}
if ($bad -eq 0) { Write-Host 'Aucun ordinateur lu n''est en défaut.' }
if (-not $Apply) {
    Write-Host "Simulation : $bad ordinateur(s) non conforme(s). Relancer avec -GpoName <GPO> -Apply pour écrire les valeurs attendues dans une GPO."
    return
}
if (-not $GpoName) { throw 'Préciser -GpoName : la GPO (liée aux UO concernées) qui recevra les valeurs.' }
$gpo = Get-GPO -Name $GpoName -Domain $Domain
New-Item -ItemType Directory -Path $BackupDirectory -Force | Out-Null
Backup-GPO -Guid $gpo.Id -Domain $Domain -Path $BackupDirectory -Comment 'Avant RMP-PROTO-026' | Out-Null
Write-Host "GPO sauvegardée dans $BackupDirectory"
foreach ($v in $values) {
    Set-GPRegistryValue -Guid $gpo.Id -Domain $Domain -Key "HKLM\$($v.Key)" -ValueName $v.Name -Type DWord -Value $v.Want | Out-Null
    Write-Host "$($v.Name) = $($v.Want) écrit dans la GPO « $GpoName »."
}
Write-Host 'Appliqué au prochain rafraîchissement (gpupdate /force sur les ordinateurs, ou au prochain redémarrage).'
```

</details>

### RMP-PROTO-027

**Hachage LM des mots de passe conservé**

*LM password hashes stored*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `host_hardening` |
| Sources requises | `ldap`, `smb_gpo_content` |
| Références | MITRE ATT&CK T1003, T1110.002 |

Une GPO règle « Sécurité réseau : ne pas stocker de valeur de hachage de niveau LAN Manager lors du prochain changement de mot de passe » (NoLMHash) sur Désactivé (0) pour un ordinateur actif : à chaque changement de mot de passe, le hachage LM (mot de passe en majuscules, coupé en deux moitiés de 7 caractères, sans sel) est de nouveau enregistré, dans l'annuaire sur un contrôleur de domaine, dans la base SAM locale ailleurs. Il se casse en quelques minutes. Windows vaut 1 par défaut depuis Vista. Valeur lue dans le registre des DC quand il est collecté, sinon déduite des GPO.

Condition :

```
obj.storesLmHash
```

**Correction** (effort 2) : Régler la stratégie sur Activé (NoLMHash = 1) dans la GPO concernée, puis faire changer les mots de passe des comptes modifiés depuis la dégradation : l'ancien hachage LM n'est effacé qu'au changement suivant.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory, GroupPolicy
<#
.SYNOPSIS
    RMP-PROTO-027 - Stockage du hachage LM.
.DESCRIPTION
    Lit HKLM\SYSTEM\CurrentControlSet\Control\Lsa\NoLMHash sur les ordinateurs Windows
    actifs (connectés depuis 90 jours ; -SearchBase pour limiter à une UO).
    Par défaut, simulation seulement : lit le registre de chaque ordinateur
    visé (registre à distance ; un ordinateur injoignable est signalé et
    ignoré) et indique ceux qui ne sont pas conformes (non configuré ou différent de 0 ; la valeur écrite est 1).
    Avec -Apply, sauvegarde la GPO indiquée (Backup-GPO) puis y écrit les
    valeurs attendues (Set-GPRegistryValue, lu par Rempart dans Registry.pol) ;
    lier cette GPO aux UO concernées si ce n'est pas déjà le cas.
    Les hachages LM déjà enregistrés ne disparaissent qu'au changement de mot de passe suivant.
.EXAMPLE
    .\RMP-PROTO-027.ps1
.EXAMPLE
    .\RMP-PROTO-027.ps1 -GpoName 'SEC - Durcissement NTLM' -Apply
#>
[CmdletBinding()]
param(
    [string] $Domain = $env:USERDNSDOMAIN,
    [string] $GpoName,
    [string] $SearchBase,
    [switch] $Apply,
    [string] $BackupDirectory = (Join-Path $env:TEMP 'RMP-PROTO-027')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$values = @(
    @{ Key = 'SYSTEM\CurrentControlSet\Control\Lsa'; Name = 'NoLMHash'; Want = 1 }
)
$limit = (Get-Date).AddDays(-90)
$search = @{ Filter = 'Enabled -eq $true -and OperatingSystem -like "Windows*"'; Properties = 'DNSHostName','LastLogonDate','OperatingSystem'; Server = $Domain }
if ($SearchBase) { $search.SearchBase = $SearchBase }
$targets = Get-ADComputer @search | Where-Object { $_.LastLogonDate -ge $limit -and $_.DNSHostName } | ForEach-Object { $_.DNSHostName }
$bad = 0
foreach ($h in $targets) {
    try {
        $hklm = [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey('LocalMachine', $h)
        $read = @{}
        foreach ($v in $values) {
            $k = $hklm.OpenSubKey($v.Key)
            $read[$v.Name] = if ($k) { $k.GetValue($v.Name); $k.Close() } else { $null }
        }
        $hklm.Close()
    } catch { Write-Warning "$h : registre illisible ($($_.Exception.Message))"; continue }
    $ok = $null -eq $read['NoLMHash'] -or [int]$read['NoLMHash'] -ne 0
    if (-not $ok) { $bad++ }
    $state = ($values | ForEach-Object { $x = $read[$_.Name]; '{0}={1}' -f $_.Name, $(if ($null -eq $x) { 'non configuré' } else { $x }) }) -join ', '
    [pscustomobject]@{ Ordinateur = $h; Valeurs = $state; Conforme = $ok }
}
if ($bad -eq 0) { Write-Host 'Aucun ordinateur lu n''est en défaut.' }
if (-not $Apply) {
    Write-Host "Simulation : $bad ordinateur(s) non conforme(s). Relancer avec -GpoName <GPO> -Apply pour écrire les valeurs attendues dans une GPO."
    return
}
if (-not $GpoName) { throw 'Préciser -GpoName : la GPO (liée aux UO concernées) qui recevra les valeurs.' }
$gpo = Get-GPO -Name $GpoName -Domain $Domain
New-Item -ItemType Directory -Path $BackupDirectory -Force | Out-Null
Backup-GPO -Guid $gpo.Id -Domain $Domain -Path $BackupDirectory -Comment 'Avant RMP-PROTO-027' | Out-Null
Write-Host "GPO sauvegardée dans $BackupDirectory"
foreach ($v in $values) {
    Set-GPRegistryValue -Guid $gpo.Id -Domain $Domain -Key "HKLM\$($v.Key)" -ValueName $v.Name -Type DWord -Value $v.Want | Out-Null
    Write-Host "$($v.Name) = $($v.Want) écrit dans la GPO « $GpoName »."
}
Write-Host 'Appliqué au prochain rafraîchissement (gpupdate /force sur les ordinateurs, ou au prochain redémarrage).'
```

</details>

### RMP-PROTO-030

**Protection de LSA absente sur les contrôleurs de domaine et le Tier 0**

*LSA protection missing on domain controllers and Tier 0*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `host_hardening` |
| Sources requises | `ldap`, `smb_gpo_content` |
| Références | MITRE ATT&CK T1003.001 |

LSASS ne tourne pas en processus protégé (RunAsPPL, « Configure LSASS to run as a protected process ») sur un contrôleur de domaine ou un ordinateur Tier 0 actif (serveur d'autorité de certification, poste d'administration…). Un attaquant administrateur local de la machine lit alors la mémoire de LSASS (Mimikatz, procdump) et y récupère les identifiants des comptes Tier 0 qui s'y sont connectés : hachages NT, tickets Kerberos, parfois mots de passe. La protection oblige à charger un pilote signé pour la contourner, ce qui est bruyant et souvent détecté. Valeur lue dans le registre des DC quand il est collecté (la stratégie l'emporte sur la valeur directe), sinon déduite des GPO (modèles d'administration, Registry.pol, préférences de registre non ciblées). Une valeur posée localement n'est pas vue.

Portée (objets examinés) :

```
obj.role == "dc" || obj.tier == "tier0"
```

Condition :

```
!obj.lsaProtected
```

**Correction** (effort 2) : Activer « Configure LSASS to run as a protected process » (ou la préférence de registre RunAsPPL) dans les GPO des contrôleurs de domaine et des UO Tier 0, après une phase d'audit qui vérifie que tous les modules d'authentification et pilotes chargés par LSASS sont signés.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory, GroupPolicy
<#
.SYNOPSIS
    RMP-PROTO-030 - Protection de LSA (LSASS en processus protégé, RunAsPPL).
.DESCRIPTION
    Lit RunAsPPL (sur chaque contrôleur de domaine et, avec -SearchBase, sur les ordinateurs
    de l'UO Tier 0 indiquée) dans
    HKLM\SOFTWARE\Policies\Microsoft\Windows\System et
    HKLM\SYSTEM\CurrentControlSet\Control\Lsa (registre à distance ; un
    ordinateur injoignable est signalé et ignoré), et l'événement WinInit 12
    (« LSASS.exe was started as a protected process ») du dernier démarrage
    quand le journal Système est lisible.
    Par défaut, simulation seulement. Avec -Apply, sauvegarde la GPO indiquée
    (Backup-GPO) puis y écrit RunAsPPL = -Mode dans
    HKLM\SYSTEM\CurrentControlSet\Control\Lsa (Set-GPRegistryValue) ; actif
    au redémarrage suivant. -Mode 2 (défaut) : sans verrou UEFI, réversible
    par GPO ; -Mode 1 : avec verrou UEFI, qui ne se retire qu'avec l'outil
    LSA Protected Process Opt-out.
    Tester d'abord en mode audit (IFEO LSASS.exe, AuditLevel = 8 ;
    événements CodeIntegrity 3065 et 3066) : un module d'authentification
    ou un pilote non signé par Microsoft ne sera plus chargé.
.EXAMPLE
    .\RMP-PROTO-030.ps1 -SearchBase 'OU=T0,OU=ADMIN,DC=corp,DC=local'
.EXAMPLE
    .\RMP-PROTO-030.ps1 -GpoName 'Default Domain Controllers Policy' -Apply
#>
[CmdletBinding()]
param(
    [string] $Domain = $env:USERDNSDOMAIN,
    [string] $GpoName = 'Default Domain Controllers Policy',
    [string] $SearchBase,
    [ValidateSet(1, 2)] [int] $Mode = 2,
    [switch] $Apply,
    [string] $BackupDirectory = (Join-Path $env:TEMP 'RMP-PROTO-030')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$targets = @(Get-ADDomainController -Filter * -Server $Domain | ForEach-Object { $_.HostName })
if ($SearchBase) {
    $targets += Get-ADComputer -Filter 'Enabled -eq $true' -SearchBase $SearchBase -Server $Domain -Properties DNSHostName |
        Where-Object DNSHostName | ForEach-Object { $_.DNSHostName }
}
$targets = $targets | Sort-Object -Unique
$bad = 0
foreach ($h in $targets) {
    try {
        $hklm = [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey('LocalMachine', $h)
        $vals = foreach ($key in 'SOFTWARE\Policies\Microsoft\Windows\System', 'SYSTEM\CurrentControlSet\Control\Lsa') {
            $k = $hklm.OpenSubKey($key)
            if ($k) { $k.GetValue('RunAsPPL'); $k.Close() } else { $null }
        }
        $hklm.Close()
    } catch { Write-Warning "$h : registre illisible ($($_.Exception.Message))"; continue }
    $v = @($vals | Where-Object { $null -ne $_ } | Select-Object -First 1)
    $ok = $v.Count -gt 0 -and @(1, 2) -contains [int]$v[0]
    $running = 'inconnu'
    try {
        $ev = Get-WinEvent -ComputerName $h -FilterHashtable @{ LogName = 'System'; ProviderName = 'Wininit'; Id = 12 } -MaxEvents 1 -ErrorAction Stop
        $running = 'oui (' + $ev.TimeCreated + ')'
    } catch { }
    if (-not $ok) { $bad++ }
    [pscustomobject]@{ Ordinateur = $h; RunAsPPL = $(if ($v.Count) { $v[0] } else { 'non configuré' }); LsassProtégé = $running; Conforme = $ok }
}
if ($bad -eq 0) { Write-Host 'Aucun ordinateur lu n''est en défaut.' }
if (-not $Apply) {
    Write-Host "Simulation : $bad ordinateur(s) non conforme(s). Relancer avec -GpoName <GPO> -Apply pour écrire RunAsPPL = $Mode dans une GPO."
    return
}
if (-not $GpoName) { throw 'Préciser -GpoName : la GPO (liée aux UO concernées) qui recevra la valeur.' }
$gpo = Get-GPO -Name $GpoName -Domain $Domain
New-Item -ItemType Directory -Path $BackupDirectory -Force | Out-Null
Backup-GPO -Guid $gpo.Id -Domain $Domain -Path $BackupDirectory -Comment 'Avant RMP-PROTO-030' | Out-Null
Write-Host "GPO sauvegardée dans $BackupDirectory"
Set-GPRegistryValue -Guid $gpo.Id -Domain $Domain -Key 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' -ValueName 'RunAsPPL' -Type DWord -Value $Mode | Out-Null
Write-Host "RunAsPPL = $Mode écrit dans la GPO « $GpoName » ; actif après gpupdate et redémarrage des ordinateurs."
```

</details>

### RMP-PROTO-038

**Protections de l'annuaire affaiblies par dSHeuristics**

*Directory protections weakened by dSHeuristics*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `directory_settings` |
| Sources requises | `ldap_dsheuristics` |
| Références | MITRE ATT&CK T1087.002 ; <https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/e5899be4-862e-496f-9a38-33950617d2c5> ; <https://support.microsoft.com/topic/536d5555-ffba-4248-a60e-d6cbc849cde1> |

dSHeuristics, réglage de toute la forêt, permet les opérations LDAP anonymes, exclut des groupes d'opérateurs de la protection AdminSDHolder ou désactive les protections de KB5008383 (CVE-2021-42291).

Condition :

```
len(obj.issues) > 0
```

**Correction** (effort 2) : Remettre à 0 les caractères signalés de dSHeuristics, sans toucher aux autres : les caractères de rang 10, 20 et 30 sont des contrôles de longueur. Vérifier d'abord les applications qui dépendent de l'accès anonyme.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
<#
.SYNOPSIS
    RMP-PROTO-038 - Corrige des caractères de dSHeuristics.
.DESCRIPTION
    Simulation par défaut ; -Apply pour écrire. Chaque position donnée passe
    à 0. La valeur d'origine est affichée (retour arrière : la réécrire).
.EXAMPLE
    .\RMP-PROTO-038.ps1 -Position 7 -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [ValidateSet(7, 16, 28, 29)] [int[]] $Position,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
Import-Module ActiveDirectory
$dn = "CN=Directory Service,CN=Windows NT,CN=Services,$((Get-ADRootDSE).configurationNamingContext)"
$old = [string] (Get-ADObject -Identity $dn -Properties dSHeuristics).dSHeuristics
$chars = $old.ToCharArray()
foreach ($p in $Position) { if ($p -le $chars.Length) { $chars[$p - 1] = '0' } }
$new = -join $chars
Write-Host "Avant : $old"; Write-Host "Après : $new"
if ($new -ne $old -and $PSCmdlet.ShouldProcess($dn, "dSHeuristics = $new")) {
    Set-ADObject -Identity $dn -Replace @{ dSHeuristics = $new }
}
```

</details>

### RMP-PROTO-039

**SMBv1 activé ou non désactivé sur un ordinateur Windows**

*SMBv1 enabled or not disabled on a Windows computer*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `host_hardening` |
| Sources requises | `smb_gpo_content`, `legacy_protocols` |
| Références | MITRE ATT&CK T1210, T1557.001 ; <https://learn.microsoft.com/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3> |

Le serveur SMBv1 est activé (valeur SMB1), ou n'est pas désactivé sur une version de Windows qui l'active par défaut (antérieure au build 16299). SMBv1 n'a ni intégrité de pré-authentification ni chiffrement et a porté EternalBlue. Limites : sur Windows Server 2019 et ultérieur, une installation conservée par mise à niveau n'est pas visible sans la valeur ; le registre des membres n'est connu que par les GPO.

Condition :

```
obj.smb1Enabled
```

**Correction** (effort 2) : Auditer les accès SMB1 (Set-SmbServerConfiguration -AuditSmb1Access $true), puis désinstaller la fonctionnalité SMB1 et fixer SMB1 = 0 par GPO.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
<#
.SYNOPSIS
    RMP-PROTO-039 - Désactive le serveur SMBv1 par GPO.
.DESCRIPTION
    Écrit SMB1 = 0 dans une GPO existante (préférence de stratégie). La
    liaison de la GPO reste à votre main. Simulation par défaut ; -Apply pour
    écrire. Retour arrière : Remove-GPRegistryValue avec la même clé.
.EXAMPLE
    .\RMP-PROTO-039.ps1 -GpoName 'SEC-Protocoles' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $GpoName,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
Import-Module GroupPolicy
$key = 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
if ($PSCmdlet.ShouldProcess($GpoName, "SMB1 = 0")) {
    Set-GPRegistryValue -Name $GpoName -Key $key -ValueName 'SMB1' -Type DWord -Value 0 | Out-Null
    Write-Host "SMB1 = 0 écrit dans la GPO $GpoName."
}
```

</details>

### RMP-PROTO-040

**WDigest conserve les mots de passe en mémoire**

*WDigest keeps reusable passwords in memory*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 1 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `host_hardening` |
| Sources requises | `smb_gpo_content`, `legacy_protocols` |
| Références | MITRE ATT&CK T1003.001, T1112 ; <https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection> |

UseLogonCredential vaut 1, ou le système est antérieur à Windows Server 2012 R2 sans la valeur : LSASS garde le mot de passe réutilisable de chaque session, lisible par qui obtient les droits d'administrateur local.

Condition :

```
obj.wdigestEnabled
```

**Correction** (effort 1) : Fixer UseLogonCredential = 0 par GPO. Une valeur 1 posée volontairement est un indicateur de compromission possible : chercher qui l'a écrite avant de la corriger.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
<#
.SYNOPSIS
    RMP-PROTO-040 - Désactive la mise en cache WDigest par GPO.
.DESCRIPTION
    Écrit UseLogonCredential = 0 dans une GPO existante (préférence de stratégie). La
    liaison de la GPO reste à votre main. Simulation par défaut ; -Apply pour
    écrire. Retour arrière : Remove-GPRegistryValue avec la même clé.
.EXAMPLE
    .\RMP-PROTO-040.ps1 -GpoName 'SEC-Protocoles' -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $GpoName,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
Import-Module GroupPolicy
$key = 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
if ($PSCmdlet.ShouldProcess($GpoName, "UseLogonCredential = 0")) {
    Set-GPRegistryValue -Name $GpoName -Key $key -ValueName 'UseLogonCredential' -Type DWord -Value 0 | Out-Null
    Write-Host "UseLogonCredential = 0 écrit dans la GPO $GpoName."
}
```

</details>

### RMP-PROTO-042

**Ordinateurs actifs sous un système hors support**

*Active computers running an unsupported operating system*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 2 |
| Poids | 5 |
| Statut | stable (révision 1) |
| Collection | `computers` |
| Sources requises | `ldap` |
| Références | MITRE ATT&CK T1210 ; <https://learn.microsoft.com/lifecycle/faq/windows> |

Un serveur membre ou un poste actif (connecté depuis moins de 180 jours, ou créé récemment) exécute une version de Windows dont le support Microsoft est terminé à la date de la collecte. Les mises à jour étendues (ESU) ne sont pas visibles dans l'annuaire ; un système non Windows ou de build inconnu n'est pas signalé.

Condition :

```
obj.enabled && !obj.domainController && obj.osUnsupported
&& obj.lastLogonDays <= 180 && !(obj.lastLogonDays < 0 && obj.createdDays > 180)
```

**Correction** (effort 3) : Migrer ou retirer ces machines. Celles qui doivent rester : les isoler, interdire l'ouverture de session des comptes privilégiés et le déclarer par une exception datée.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PROTO-042 - Inventaire des systèmes des ordinateurs actifs.
.DESCRIPTION
    Lecture seule : aucun changement.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
Get-ADComputer -Filter 'Enabled -eq $true' -Server $Server -Properties OperatingSystem, OperatingSystemVersion, LastLogonDate |
    Sort-Object OperatingSystem, OperatingSystemVersion |
    Select-Object Name, OperatingSystem, OperatingSystemVersion, LastLogonDate
```

</details>

### RMP-PROTO-045

**Zone DNS acceptant les mises à jour non sécurisées**

*DNS zone accepting nonsecure dynamic updates*

| | |
|---|---|
| Sévérité | élevée |
| Niveau ANSSI | 1 |
| Poids | 6 |
| Statut | stable (révision 1) |
| Collection | `dns_zones` |
| Sources requises | `ldap`, `ldap_dns` |
| Références | ANSSI `vuln1_dnszone_bad_prop` (related) ; MITRE ATT&CK T1557 |

Une zone DNS intégrée à l'Active Directory accepte les mises à jour dynamiques sans authentification : toute machine du réseau peut créer ou remplacer un enregistrement, et détourner le trafic vers elle.

Condition :

```
obj.nonSecureUpdates
```

**Correction** (effort 1) : Régler la zone sur « Sécurisé uniquement », après avoir vérifié les clients qui s'enregistrent sans authentification.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PROTO-045 - Passe la zone indiquée en mises à jour sécurisées.
.DESCRIPTION
    Simulation par défaut ; module DnsServer requis. Retour arrière : -DynamicUpdate NonsecureAndSecure.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string[]] $ZoneName,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
foreach ($zone in $ZoneName) {
    if ($PSCmdlet.ShouldProcess($zone, 'Mises à jour sécurisées uniquement')) {
        Set-DnsServerPrimaryZone -Name $zone -ComputerName $Server -DynamicUpdate Secure
    }
}
```

</details>

### RMP-AUDIT-001

**Journal Sécurité d'un contrôleur de domaine trop petit**

*Domain controller Security log too small*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 2 |
| Poids | 4 |
| Statut | stable (révision 2) |
| Collection | `dc_event_logs` |
| Sources requises | `rpc_dc_registry` |
| Références | MITRE ATT&CK T1070.001 ; <https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations> |

Le journal Sécurité d'un contrôleur de domaine est limité à moins de 1 Go. Un DC produit un volume d'événements élevé (authentifications Kerberos, ouvertures de session, modifications de l'annuaire) : un journal trop petit s'écrase en quelques heures, et les traces d'une intrusion disparaissent avant d'être exportées ou analysées. La taille retenue est celle de la stratégie (GPO) quand elle existe, sinon celle du service EventLog ; une taille qu'aucune des deux ne définit est inconnue et n'est pas signalée (le défaut de Windows varie selon la version).

Condition :

```
obj.registryRead && obj.secLogSizeMb >= 0 && obj.secLogSizeMb < 1024
```

**Correction** (effort 2) : Fixer la taille maximale du journal Sécurité des contrôleurs de domaine à 1 Go au moins (1 048 576 Ko) par GPO, avec le mode « écraser les événements si nécessaire » et un export régulier vers un collecteur central.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules GroupPolicy
<#
.SYNOPSIS
    RMP-AUDIT-001 - Fixe la taille du journal Sécurité (stratégie) à 1 Go.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. Écrit la valeur de stratégie
    Computer\Windows Settings\Security Settings\Event Log\Maximum security log size
    dans la GPO indiquée (liée à l'UO Domain Controllers). Le journal Sécurité d'un DC
    doit tenir au moins quelques jours d'événements : dimensionner selon le volume réel.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $GpoName,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
if ($PSCmdlet.ShouldProcess($GpoName, 'MaxSize = 1048576 Ko (journal Sécurité)')) {
    Set-GPRegistryValue -Name $GpoName -Key 'HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security' -ValueName 'MaxSize' -Type DWord -Value 1048576 -WhatIf:$false | Out-Null
}
```

</details>

### RMP-AUDIT-002

**Ligne de commande des processus non journalisée sur un contrôleur de domaine**

*Process command line not audited on a domain controller*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 2 |
| Poids | 4 |
| Statut | stable (révision 2) |
| Collection | `dc_event_logs` |
| Sources requises | `rpc_dc_registry` |
| Références | MITRE ATT&CK T1059 |

L'événement 4688 (création de processus) n'inclut pas la ligne de commande sur un contrôleur de domaine : le réglage « Inclure la ligne de commande dans les événements de création de processus » n'est pas activé. Sans elle, un événement 4688 dit qu'un outil a été lancé, pas avec quels arguments (ntdsutil, vssadmin, mimikatz, certutil…) : la reconstitution d'une intrusion sur un DC devient très difficile. Le réglage ne produit d'événements que si la sous-catégorie « Création du processus » est auditée (RMP-PROTO-034).

Condition :

```
obj.registryRead && !obj.cmdLineAudit
```

**Correction** (effort 1) : Activer, dans la GPO des contrôleurs de domaine, « Inclure la ligne de commande dans les événements de création de processus » (Modèles d'administration > Système > Audit de la création du processus), et auditer la sous-catégorie « Création du processus » en réussite.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules GroupPolicy
<#
.SYNOPSIS
    RMP-AUDIT-002 - Active la ligne de commande dans les événements 4688.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. Écrit
    ProcessCreationIncludeCmdLine_Enabled = 1 dans la GPO indiquée. La ligne de commande
    peut contenir des secrets passés en argument : restreindre l'accès au journal Sécurité.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $GpoName,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
if ($PSCmdlet.ShouldProcess($GpoName, 'ProcessCreationIncludeCmdLine_Enabled = 1')) {
    Set-GPRegistryValue -Name $GpoName -Key 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -ValueName 'ProcessCreationIncludeCmdLine_Enabled' -Type DWord -Value 1 -WhatIf:$false | Out-Null
}
```

</details>

### RMP-AUDIT-003

**Journalisation des blocs de script PowerShell absente sur un contrôleur de domaine**

*PowerShell script block logging missing on a domain controller*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 2 |
| Poids | 4 |
| Statut | stable (révision 2) |
| Collection | `dc_event_logs` |
| Sources requises | `rpc_dc_registry` |
| Références | MITRE ATT&CK T1059.001 |

La stratégie « Activer la journalisation des blocs de script PowerShell » n'est pas activée sur un contrôleur de domaine. Sans l'événement 4104, le code PowerShell exécuté (y compris obscurci ou chargé en mémoire) n'est pas enregistré : les attaques par script (dump d'identifiants, modification de l'annuaire, persistance) passent sans trace. La journalisation est faite dans le journal Microsoft-Windows-PowerShell/Operational, à exporter vers un collecteur.

Condition :

```
obj.registryRead && !obj.scriptBlockLogging
```

**Correction** (effort 1) : Activer « Activer la journalisation des blocs de script PowerShell » (Modèles d'administration > Composants Windows > Windows PowerShell) dans la GPO des contrôleurs de domaine, puis exporter le journal PowerShell/Operational.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules GroupPolicy
<#
.SYNOPSIS
    RMP-AUDIT-003 - Active la journalisation des blocs de script PowerShell.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. Écrit EnableScriptBlockLogging = 1
    dans la GPO indiquée. Le journal peut contenir des secrets présents dans les
    scripts : en restreindre l'accès et le centraliser.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $GpoName,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
if ($PSCmdlet.ShouldProcess($GpoName, 'EnableScriptBlockLogging = 1')) {
    Set-GPRegistryValue -Name $GpoName -Key 'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -ValueName 'EnableScriptBlockLogging' -Type DWord -Value 1 -WhatIf:$false | Out-Null
}
```

</details>

### RMP-AUDIT-007

**SACL d'une autorité de certification sans audit des modifications**

*Certification authority object SACL missing modification auditing*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 2 |
| Poids | 4 |
| Statut | stable (révision 1) |
| Collection | `sacl_audit` |
| Sources requises | `ldap`, `ldap_sacl` |
| Références | MITRE ATT&CK T1649 ; <https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations> |

La SACL de l'objet d'une autorité de certification d'entreprise (pKIEnrollmentService) n'audite pas, pour Everyone (ou Authenticated Users, Domain Users), la réussite de la modification des permissions (WriteDacl), du changement de propriétaire (WriteOwner) ou de l'écriture de propriétés (modèles publiés, ESC5). Un attaquant qui publie un modèle vulnérable ou change les droits de l'autorité ne laisse alors aucune trace dans l'événement 5136. Le constat n'existe qu'avec --collect-sacl (compte détenant SeSecurityPrivilege).

Condition :

```
obj.readable && obj.role == "ca" && len(obj.missing) > 0
```

**Correction** (effort 2) : Ajouter à la SACL de l'objet de l'autorité (CN=Enrollment Services) l'audit des réussites, pour Everyone, de WriteDacl, WriteOwner et WriteProperty ; activer aussi AuditFilter = 127 sur l'autorité (RMP-PKI-020).

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-AUDIT-007 - Ajoute l'audit des modifications à la SACL d'un objet d'autorité.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. Exige SeSecurityPrivilege. Ajoute à la SACL
    de l'objet une ACE d'audit des réussites pour Everyone ; les ACE existantes sont conservées.
    La sous-catégorie d'audit « Modification du service d'annuaire » doit aussi être activée sur les contrôleurs de domaine
    (RMP-PROTO-034), sinon la SACL ne produit aucun événement.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $TargetDN,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$acl = Get-Acl -Path "AD:\$TargetDN" -Audit
$everyone = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')
$flags = [System.Security.AccessControl.AuditFlags]::Success
$rules = @(
    New-Object System.DirectoryServices.ActiveDirectoryAuditRule($everyone, [System.DirectoryServices.ActiveDirectoryRights]'WriteDacl,WriteOwner,WriteProperty', $flags)
)
foreach ($r in $rules) { $acl.AddAuditRule($r) }
if ($PSCmdlet.ShouldProcess($TargetDN, 'Ajouter la SACL d''audit (réussites, Everyone)')) {
    Set-Acl -Path "AD:\$TargetDN" -AclObject $acl
}
```

</details>

### RMP-PROTO-001

**Tout utilisateur peut joindre des ordinateurs au domaine (MachineAccountQuota)**

*Any user can join computers to the domain (MachineAccountQuota)*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 3 |
| Poids | 4 |
| Statut | stable (révision 1) |
| Collection | `domains` |
| Sources requises | `ldap` |
| Références | MITRE ATT&CK T1136.002 |

ms-DS-MachineAccountQuota est supérieur à zéro (10 par défaut) : tout utilisateur authentifié peut créer des comptes ordinateurs. Ces comptes, dont l'attaquant connaît le mot de passe, sont la brique de base de nombreuses attaques (RBCD, relais NTLM vers LDAP, noPac, ESC sur le modèle Machine).

Condition :

```
obj.machineAccountQuota > 0
```

**Correction** (effort 2) : Mettre ms-DS-MachineAccountQuota à 0 et déléguer la jonction au domaine à un groupe dédié, sur les seules unités d'organisation des postes et serveurs. Vérifier aussi la stratégie « Ajouter des stations de travail au domaine ».

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PROTO-001 - Met ms-DS-MachineAccountQuota à 0.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. Prévoir d'abord la
    délégation « Créer/Supprimer des objets Ordinateur » à un groupe dédié,
    sans quoi les jonctions faites par des comptes non administrateurs échoueront.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$dom = Get-ADDomain -Server $Server
$cur = (Get-ADObject -Identity $dom.DistinguishedName -Server $Server -Properties 'ms-DS-MachineAccountQuota').'ms-DS-MachineAccountQuota'
Write-Host "Valeur actuelle : $cur"
if ($PSCmdlet.ShouldProcess($dom.DistinguishedName, 'ms-DS-MachineAccountQuota = 0')) {
    Set-ADDomain -Identity $dom -Server $Server -Replace @{ 'ms-DS-MachineAccountQuota' = 0 }
}
```

</details>

### RMP-PROTO-002

**Politique de mots de passe du domaine trop faible**

*Weak default domain password policy*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 2 |
| Poids | 5 |
| Statut | stable (révision 2) |
| Collection | `domains` |
| Sources requises | `ldap` |
| Références | MITRE ATT&CK T1110.003 |

La politique de mots de passe par défaut du domaine autorise des mots de passe de moins de 12 caractères, ou sans exigence de complexité. Ces mots de passe tombent rapidement par pulvérisation (password spraying) en ligne et par cassage hors ligne. Les politiques affinées (PSO) sont évaluées par RMP-PROTO-007.

Condition :

```
obj.minPasswordLength < 12 || !obj.complexity
```

**Correction** (effort 2) : Porter la longueur minimale à 12 caractères au moins (14 pour les comptes à privilèges via une PSO), exiger la complexité, et compléter par une liste de mots de passe interdits (Entra Password Protection ou équivalent).

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PROTO-002 - Durcit la politique de mots de passe par défaut.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. La politique par défaut est
    normalement portée par la GPO « Default Domain Policy » : modifier la GPO
    plutôt que l'objet domaine si elle définit ces paramètres, sinon elle les
    rétablira à la prochaine application.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [ValidateRange(8, 128)] [int] $MinLength = 12,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$p = Get-ADDefaultDomainPasswordPolicy -Server $Server
$p | Format-List MinPasswordLength, ComplexityEnabled, PasswordHistoryCount, MaxPasswordAge, LockoutThreshold
if ($PSCmdlet.ShouldProcess($p.DistinguishedName, "Longueur minimale $MinLength, complexité exigée")) {
    Set-ADDefaultDomainPasswordPolicy -Identity $p.DistinguishedName -Server $Server -MinPasswordLength $MinLength -ComplexityEnabled $true
}
```

</details>

### RMP-PROTO-004

**Aucun verrouillage de compte après échecs d'authentification**

*No account lockout after failed authentications*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 3 |
| Poids | 3 |
| Statut | stable (révision 1) |
| Collection | `domains` |
| Sources requises | `ldap` |
| Références | MITRE ATT&CK T1110 |

Le seuil de verrouillage de la politique par défaut vaut 0 : un attaquant peut essayer un nombre illimité de mots de passe sur chaque compte sans le bloquer. Le verrouillage limite la pulvérisation de mots de passe et rend les attaques bruyantes, donc détectables.

Condition :

```
obj.lockoutThreshold == 0
```

**Correction** (effort 1) : Fixer un seuil de verrouillage raisonnable (10 à 50 échecs) avec une durée de 15 minutes au moins, et surveiller les verrouillages en masse.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PROTO-004 - Active le verrouillage de compte.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. Modifier aussi la GPO
    « Default Domain Policy » si elle définit ces paramètres.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [ValidateRange(5, 999)] [int] $Threshold = 20,
    [ValidateRange(1, 99999)] [int] $DurationMinutes = 15,
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$p = Get-ADDefaultDomainPasswordPolicy -Server $Server
$span = New-TimeSpan -Minutes $DurationMinutes
if ($PSCmdlet.ShouldProcess($p.DistinguishedName, "Seuil $Threshold, durée $DurationMinutes min")) {
    Set-ADDefaultDomainPasswordPolicy -Identity $p.DistinguishedName -Server $Server `
        -LockoutThreshold $Threshold -LockoutDuration $span -LockoutObservationWindow $span
}
```

</details>

### RMP-PROTO-007

**Stratégie de mot de passe affinée (PSO) trop faible**

*Weak fine-grained password policy (PSO)*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 2 |
| Poids | 4 |
| Statut | stable (révision 1) |
| Collection | `password_policies` |
| Sources requises | `ldap`, `ldap_pso` |
| Références | MITRE ATT&CK T1110.003 |

Une stratégie de mot de passe affinée (PSO) s'applique à des comptes actifs et autorise des mots de passe de moins de 12 caractères, ou sans exigence de complexité. Pour ces comptes, elle remplace la politique du domaine : un domaine conforme peut donc cacher des comptes protégés par une politique plus faible, exposés à la pulvérisation de mots de passe et au cassage hors ligne.

Condition :

```
obj.readable && len(obj.accounts) > 0 && (obj.minPasswordLength < 12 || !obj.complexity)
```

**Correction** (effort 2) : Porter la longueur minimale de la PSO à 12 caractères au moins (14 ou plus pour les comptes à privilèges, 25 ou plus pour les comptes de service) et exiger la complexité. Les mots de passe actuels restent valides jusqu'à leur prochain changement : forcer ce changement pour les comptes concernés.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PROTO-007 - Durcit une stratégie de mot de passe affinée (PSO).
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. Les paramètres de la PSO
    sont sauvegardés (Export-Clixml) avant toute modification. Nécessite un
    compte Admins du domaine (lecture et écriture des PSO).
.EXAMPLE
    .\RMP-PROTO-007.ps1 -Name "PSO-Services" -MinLength 25 -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $Name,
    [ValidateRange(12, 255)] [int] $MinLength = 14,
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$pso = Get-ADFineGrainedPasswordPolicy -Identity $Name
$backup = Join-Path $BackupDirectory "RMP-PROTO-007_$($Name)_$(Get-Date -Format 'yyyyMMdd-HHmmss').xml"
$pso | Export-Clixml -Path $backup -WhatIf:$false
Write-Host "PSO sauvegardée dans $backup"
$pso | Format-List Name, Precedence, MinPasswordLength, ComplexityEnabled, AppliesTo
if ($PSCmdlet.ShouldProcess($pso.DistinguishedName, "Longueur minimale $MinLength, complexité exigée")) {
    Set-ADFineGrainedPasswordPolicy -Identity $pso -MinPasswordLength $MinLength -ComplexityEnabled $true
}
```

</details>

### RMP-PROTO-009

**Stratégie de mot de passe affinée (PSO) sans verrouillage de compte**

*Fine-grained password policy (PSO) without account lockout*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 3 |
| Poids | 3 |
| Statut | stable (révision 1) |
| Collection | `password_policies` |
| Sources requises | `ldap`, `ldap_pso` |
| Références | MITRE ATT&CK T1110 |

Une stratégie de mot de passe affinée (PSO) appliquée à des comptes actifs ne verrouille jamais le compte après des échecs d'authentification (seuil 0). Ces comptes peuvent être attaqués par force brute en ligne sans limite. Ce choix est parfois volontaire pour éviter qu'un attaquant ne bloque des comptes de service : il n'est alors acceptable qu'avec des mots de passe longs et aléatoires (25 caractères ou plus), ou des comptes de service gérés.

Condition :

```
obj.readable && obj.lockoutThreshold == 0 && len(obj.accounts) > 0 && obj.minPasswordLength < 25
```

**Correction** (effort 2) : Fixer un seuil de verrouillage (5 à 10 échecs, avec déverrouillage automatique après 15 à 30 minutes), ou, si la PSO protège des comptes de service qu'un verrouillage rendrait indisponibles, imposer une longueur minimale de 25 caractères et migrer ces comptes vers des gMSA.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PROTO-009 - Active le verrouillage de compte dans une PSO.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. Les paramètres de la PSO
    sont sauvegardés (Export-Clixml) avant toute modification.
.EXAMPLE
    .\RMP-PROTO-009.ps1 -Name "PSO-Admins" -Threshold 5 -Apply
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $Name,
    [ValidateRange(3, 50)] [int] $Threshold = 5,
    [ValidateRange(1, 1440)] [int] $DurationMinutes = 15,
    [string] $BackupDirectory = $env:TEMP,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$pso = Get-ADFineGrainedPasswordPolicy -Identity $Name
$backup = Join-Path $BackupDirectory "RMP-PROTO-009_$($Name)_$(Get-Date -Format 'yyyyMMdd-HHmmss').xml"
$pso | Export-Clixml -Path $backup -WhatIf:$false
Write-Host "PSO sauvegardée dans $backup"
$window = New-TimeSpan -Minutes $DurationMinutes
if ($PSCmdlet.ShouldProcess($pso.DistinguishedName, "Verrouillage après $Threshold échecs pendant $DurationMinutes min")) {
    Set-ADFineGrainedPasswordPolicy -Identity $pso -LockoutThreshold $Threshold -LockoutDuration $window -LockoutObservationWindow $window
}
```

</details>

### RMP-PROTO-010

**Ordinateurs Windows actifs sans LAPS**

*Active Windows computers without LAPS*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 2 |
| Poids | 5 |
| Statut | stable (révision 1) |
| Collection | `computers` |
| Sources requises | `ldap` |
| Références | MITRE ATT&CK T1078.003, T1550.002 |

Un ordinateur Windows actif (connecté au domaine depuis moins de 90 jours), autre qu'un contrôleur de domaine, n'a aucun mot de passe administrateur local géré par LAPS dans l'annuaire : ni Windows LAPS (msLAPS-PasswordExpirationTime), ni l'ancien LAPS (ms-Mcs-AdmPwdExpirationTime). Son compte administrateur local a probablement le même mot de passe que sur d'autres postes, issu du master ou d'un script : compromettre un poste permet alors de rebondir sur tous les autres par pass-the-hash. Un ordinateur dont LAPS sauvegarde le mot de passe dans Entra ID seulement apparaît aussi : ce cas se vérifie dans Entra ID.

Condition :

```
obj.enabled && !obj.domainController && obj.laps == "" &&
obj.operatingSystem contains "Windows" &&
obj.lastLogonDays >= 0 && obj.lastLogonDays <= 90
```

**Correction** (effort 3) : Déployer Windows LAPS (intégré à Windows depuis avril 2023) : étendre le schéma (Update-LapsADSchema), autoriser les ordinateurs à écrire leur mot de passe (Set-LapsADComputerSelfPermission sur leurs UO), puis activer la stratégie « Configurer la sauvegarde du mot de passe » vers Active Directory par GPO, avec le chiffrement du mot de passe. Restreindre la lecture des mots de passe aux seuls administrateurs du tier concerné.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PROTO-010 - Diagnostic en lecture seule du déploiement de LAPS.
.DESCRIPTION
    L'extension du schéma pour Windows LAPS est irréversible : le script ne
    modifie rien. Il indique si le schéma est prêt, puis liste les
    ordinateurs Windows actifs sans mot de passe LAPS, par UO, pour cibler
    la GPO de déploiement. Aucun mot de passe n'est lu.
#>
[CmdletBinding()]
param([ValidateRange(1, 3650)] [int] $ActiveDays = 90)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$schemaNC = (Get-ADRootDSE).schemaNamingContext
foreach ($attr in 'msLAPS-PasswordExpirationTime', 'ms-Mcs-AdmPwdExpirationTime') {
    $found = Get-ADObject -SearchBase $schemaNC -LDAPFilter "(lDAPDisplayName=$attr)" | Select-Object -First 1
    Write-Host ("Schéma {0} : {1}" -f $attr, $(if ($found) { 'présent' } else { 'absent' }))
}
$since = (Get-Date).AddDays(-$ActiveDays)
$props = 'OperatingSystem', 'LastLogonDate', 'msLAPS-PasswordExpirationTime', 'ms-Mcs-AdmPwdExpirationTime', 'PrimaryGroupID'
$props = $props | Where-Object { $_ -notlike '*Expiration*' -or (Get-ADObject -SearchBase $schemaNC -LDAPFilter "(lDAPDisplayName=$_)") }
Get-ADComputer -Filter { Enabled -eq $true -and OperatingSystem -like '*Windows*' } -Properties $props |
    Where-Object { $_.PrimaryGroupID -notin 516, 521 -and $_.LastLogonDate -ge $since -and
        -not ($_.PSObject.Properties['msLAPS-PasswordExpirationTime'] -and $_.'msLAPS-PasswordExpirationTime') -and
        -not ($_.PSObject.Properties['ms-Mcs-AdmPwdExpirationTime'] -and $_.'ms-Mcs-AdmPwdExpirationTime') } |
    Select-Object Name, OperatingSystem, LastLogonDate, @{ n = 'UO'; e = { $_.DistinguishedName -replace '^CN=[^,]+,', '' } } |
    Sort-Object UO, Name | Format-Table -AutoSize
```

</details>

### RMP-PROTO-019

**Comptes Tier 0 ajoutés par GPO aux administrateurs ou au Bureau à distance de machines hors Tier 0**

*Tier 0 accounts added by GPO to local administrators or remote desktop users of non-Tier 0 machines*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 3 |
| Poids | 4 |
| Statut | stable (révision 1) |
| Collection | `gpo_local_groups` |
| Sources requises | `ldap`, `smb_gpo_content` |
| Références | MITRE ATT&CK T1078.002, T1003.001 |

Une GPO ajoute un compte ou groupe Tier 0 du domaine (Admins du domaine, Administrateurs de l'entreprise, comptes privilégiés…) au groupe des Administrateurs, à un autre groupe d'administration ou aux Utilisateurs du Bureau à distance d'ordinateurs hors Tier 0. Cela invite à administrer ces machines avec des identités Tier 0, qui y laissent alors leurs identifiants (mémoire de LSASS, tickets Kerberos) : un attaquant administrateur de la machine les récupère. C'est une rupture du modèle de tiering. Les groupes BUILTIN et les comptes locaux ne sont pas signalés. Les Admins du domaine sont membres des Administrateurs locaux par défaut (jonction au domaine) : seul le cas où une GPO l'impose ou l'étend est signalé ici.

Condition :

```
len(obj.tier0Domain) > 0 && obj.otherHostsCount > 0
```

**Correction** (effort 2) : Retirer les principaux Tier 0 de la GPO et confier l'administration des machines à un groupe du tier correspondant (administrateurs Tier 1 pour les serveurs, Tier 2 pour les postes). Compléter par les droits de refus d'ouverture de session pour les groupes Tier 0 sur les GPO des Tier 1 et 2 (voir RMP-PROTO-016), ou par des silos d'authentification.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules GroupPolicy
<#
.SYNOPSIS
    RMP-PROTO-019 - Liste les groupes locaux remplis par une GPO.
.DESCRIPTION
    Diagnostic en lecture seule : lit les groupes restreints (section
    [Group Membership] de GptTmpl.inf) et les préférences de groupes locaux
    (Machine\Preferences\Groups\Groups.xml) de la GPO dans SYSVOL et traduit
    les SID. La modification se fait dans la console de gestion des
    stratégies de groupe ; -Backup sauvegarde d'abord la GPO (Backup-GPO).
.EXAMPLE
    .\RMP-PROTO-019.ps1 -Name 'Serveurs - Administrateurs locaux' -Backup
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $Name,
    [string] $Domain = $env:USERDNSDOMAIN,
    [switch] $Backup,
    [string] $BackupDirectory = (Join-Path $env:TEMP 'RMP-PROTO-019')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
function Resolve-Name([string] $t) {
    $t = $t.Trim().Trim('"')
    if ($t.StartsWith('*')) {
        try { return (New-Object System.Security.Principal.SecurityIdentifier($t.Substring(1))).Translate([System.Security.Principal.NTAccount]).Value }
        catch { return $t }
    }
    return $t
}
$gpo = Get-GPO -Name $Name -Domain $Domain
$root = "\\$Domain\SYSVOL\$Domain\Policies\{$($gpo.Id)}\Machine"
$inf = Join-Path $root 'Microsoft\Windows NT\SecEdit\GptTmpl.inf'
if (Test-Path -LiteralPath $inf) {
    $section = $false
    foreach ($line in Get-Content -LiteralPath $inf) {
        if ($line -match '^\s*\[(.+)\]\s*$') { $section = ($Matches[1] -eq 'Group Membership'); continue }
        if (-not $section -or $line -notmatch '^\s*(.+?)__(Members|Memberof)\s*=\s*(.*)$') { continue }
        $names = foreach ($t in ($Matches[3] -split ',') | Where-Object { $_.Trim() }) { Resolve-Name $t }
        [pscustomobject]@{
            Mecanisme = 'Groupes restreints'
            Groupe    = Resolve-Name $Matches[1]
            Ligne     = $Matches[2]
            Membres   = ($names -join ', ')
        }
    }
}
$xml = Join-Path $root 'Preferences\Groups\Groups.xml'
if (Test-Path -LiteralPath $xml) {
    [xml] $doc = Get-Content -LiteralPath $xml -Raw
    foreach ($g in $doc.SelectNodes('//Group')) {
        $p = $g.Properties
        $members = foreach ($m in $p.SelectNodes('Members/Member')) {
            $n = if ($m.sid) { Resolve-Name ('*' + $m.sid) } else { $m.name }
            '{0} {1}' -f $m.action, $n
        }
        [pscustomobject]@{
            Mecanisme = 'Préférences' + $(if ($g.disabled -eq '1') { ' (désactivé)' } else { '' })
            Groupe    = $p.groupName
            Ligne     = 'action ' + $p.action + $(if ($p.deleteAllUsers -eq '1' -or $p.deleteAllGroups -eq '1') { ', membres existants retirés' } else { '' })
            Membres   = ($members -join ', ')
        }
    }
}
if ($Backup) {
    New-Item -ItemType Directory -Path $BackupDirectory -Force | Out-Null
    Backup-GPO -Guid $gpo.Id -Domain $Domain -Path $BackupDirectory -Comment 'Avant modification des groupes locaux (RMP-PROTO-019)' | Out-Null
    Write-Host "GPO sauvegardée dans $BackupDirectory"
}
```

</details>

### RMP-PROTO-022

**Liaison de canal LDAP (EPA) non exigée par un contrôleur de domaine**

*LDAP channel binding (EPA) not always required by a domain controller*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 3 |
| Poids | 4 |
| Statut | stable (révision 1) |
| Collection | `dc_hardening` |
| Sources requises | `ldap` |
| Références | MITRE ATT&CK T1557 |

Le contrôleur de domaine n'exige pas toujours la liaison de canal sur LDAPS (« Contrôleur de domaine : conditions requises pour le jeton de liaison de canal du serveur LDAP », LdapEnforceChannelBinding différent de 2). Sans elle, une authentification NTLM relayée vers LDAPS est acceptée : la signature LDAP ne protège pas LDAPS, puisque le canal TLS est déjà chiffré. La valeur 1 (« si pris en charge ») ne protège que les clients récents qui envoient le jeton. Avant de passer à 2, repérer les clients sans jeton (événement 3039 du journal Directory Service). Valeur lue dans le registre de chaque DC quand la collecte tourne sous Windows avec --auth sspi ; sinon déduite des GPO qui s'appliquent au DC (GptTmpl.inf), à défaut la valeur par défaut de Windows Server. L'origine de la valeur figure dans la preuve.

Condition :

```
!obj.channelBindingAlways
```

**Correction** (effort 2) : Régler d'abord la liaison de canal sur « Si pris en charge » (1), suivre les événements 3039, corriger ou mettre à jour les clients concernés, puis passer à « Toujours » (2) dans la GPO des contrôleurs de domaine.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory, GroupPolicy
<#
.SYNOPSIS
    RMP-PROTO-022 - Liaison de canal LDAP des contrôleurs de domaine.
.DESCRIPTION
    Lit HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters\LdapEnforceChannelBinding sur chaque contrôleur de domaine (registre à
    distance) et indique ceux qui ne sont pas à la valeur attendue (2 = toujours).
    Par défaut, simulation seulement. Avec -Apply, sauvegarde la GPO
    indiquée (Backup-GPO) puis y écrit la valeur (Set-GPRegistryValue) ;
    lier cette GPO à l'UO Domain Controllers si ce n'est pas déjà le cas.
    Passer d'abord par la valeur 1 et suivre les événements 3039 : les clients sans jeton seront refusés à 2.
.EXAMPLE
    .\RMP-PROTO-022.ps1
.EXAMPLE
    .\RMP-PROTO-022.ps1 -GpoName 'Default Domain Controllers Policy' -Apply
#>
[CmdletBinding()]
param(
    [string] $Domain = $env:USERDNSDOMAIN,
    [string] $GpoName = 'Default Domain Controllers Policy',
    [switch] $Apply,
    [string] $BackupDirectory = (Join-Path $env:TEMP 'RMP-PROTO-022')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$key = 'SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
$name = 'LdapEnforceChannelBinding'
$want = 2
$bad = 0
foreach ($dc in Get-ADDomainController -Filter * -Server $Domain) {
    try {
        $hklm = [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey('LocalMachine', $dc.HostName)
        $k = $hklm.OpenSubKey($key)
        $v = if ($k) { $k.GetValue($name) } else { $null }
        $hklm.Close()
    } catch { Write-Warning "$($dc.HostName) : registre illisible ($($_.Exception.Message))"; continue }
    $state = if ($null -eq $v) { 'non configuré' } else { $v }
    $ok = $null -ne $v -and [int]$v -ge 2
    if (-not $ok) { $bad++ }
    [pscustomobject]@{ DC = $dc.HostName; Valeur = $state; Conforme = $ok }
}
if ($bad -eq 0) { Write-Host 'Tous les contrôleurs de domaine sont conformes.'; return }
if (-not $Apply) {
    Write-Host "Simulation : $bad DC non conforme(s). Relancer avec -Apply pour écrire $name = $want dans la GPO « $GpoName »."
    return
}
$gpo = Get-GPO -Name $GpoName -Domain $Domain
New-Item -ItemType Directory -Path $BackupDirectory -Force | Out-Null
Backup-GPO -Guid $gpo.Id -Domain $Domain -Path $BackupDirectory -Comment 'Avant RMP-PROTO-022' | Out-Null
Write-Host "GPO sauvegardée dans $BackupDirectory"
Set-GPRegistryValue -Guid $gpo.Id -Domain $Domain -Key "HKLM\$key" -ValueName $name -Type DWord -Value $want | Out-Null
Write-Host "$name = $want écrit dans la GPO « $GpoName » ; appliqué au prochain rafraîchissement (gpupdate /force sur les DC)."
```

</details>

### RMP-PROTO-028

**Sécurité de session NTLM minimale insuffisante**

*Weak minimum NTLM session security*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 3 |
| Poids | 3 |
| Statut | stable (révision 1) |
| Collection | `host_hardening` |
| Sources requises | `ldap`, `smb_gpo_content` |
| Références | MITRE ATT&CK T1557 |

Les stratégies « Sécurité réseau : sécurité de session minimale pour les clients (et les serveurs) basés sur NTLM SSP » (NTLMMinClientSec, NTLMMinServerSec) n'exigent pas à la fois la sécurité de session NTLMv2 et le chiffrement 128 bits (0x20080000 = 537395200) sur un ordinateur actif. Une session NTLM peut alors être négociée sans la protection d'intégrité de NTLMv2, ce qui facilite le relais et la manipulation des sessions. Windows n'exige par défaut que le chiffrement 128 bits : la règle reste en défaut tant qu'aucune GPO ne règle ces deux options (recommandation CIS et guide de durcissement de l'ANSSI). Valeurs lues dans le registre des DC quand il est collecté, sinon déduites des GPO.

Condition :

```
!obj.ntlmSessionSecure
```

**Correction** (effort 1) : Dans une GPO liée à tout le domaine (DC compris), régler les deux stratégies de sécurité de session minimale NTLM sur « Exiger la sécurité de session NTLMv2 » et « Exiger un chiffrement 128 bits » (537395200).

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory, GroupPolicy
<#
.SYNOPSIS
    RMP-PROTO-028 - Sécurité de session NTLM minimale.
.DESCRIPTION
    Lit HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0\NTLMMinClientSec et NTLMMinServerSec
    sur les ordinateurs Windows actifs (connectés depuis 90 jours ; -SearchBase
    pour limiter à une UO).
    Par défaut, simulation seulement : lit le registre de chaque ordinateur
    visé (registre à distance ; un ordinateur injoignable est signalé et
    ignoré) et indique ceux qui ne sont pas conformes (les deux valeurs contiennent 0x20080000).
    Avec -Apply, sauvegarde la GPO indiquée (Backup-GPO) puis y écrit les
    valeurs attendues (Set-GPRegistryValue, lu par Rempart dans Registry.pol) ;
    lier cette GPO aux UO concernées si ce n'est pas déjà le cas.
    Les clients et serveurs NTLM sans NTLMv2 ne pourront plus établir de session.
.EXAMPLE
    .\RMP-PROTO-028.ps1
.EXAMPLE
    .\RMP-PROTO-028.ps1 -GpoName 'SEC - Durcissement NTLM' -Apply
#>
[CmdletBinding()]
param(
    [string] $Domain = $env:USERDNSDOMAIN,
    [string] $GpoName,
    [string] $SearchBase,
    [switch] $Apply,
    [string] $BackupDirectory = (Join-Path $env:TEMP 'RMP-PROTO-028')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$values = @(
    @{ Key = 'SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0'; Name = 'NTLMMinClientSec'; Want = 537395200 }
    @{ Key = 'SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0'; Name = 'NTLMMinServerSec'; Want = 537395200 }
)
$limit = (Get-Date).AddDays(-90)
$search = @{ Filter = 'Enabled -eq $true -and OperatingSystem -like "Windows*"'; Properties = 'DNSHostName','LastLogonDate','OperatingSystem'; Server = $Domain }
if ($SearchBase) { $search.SearchBase = $SearchBase }
$targets = Get-ADComputer @search | Where-Object { $_.LastLogonDate -ge $limit -and $_.DNSHostName } | ForEach-Object { $_.DNSHostName }
$bad = 0
foreach ($h in $targets) {
    try {
        $hklm = [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey('LocalMachine', $h)
        $read = @{}
        foreach ($v in $values) {
            $k = $hklm.OpenSubKey($v.Key)
            $read[$v.Name] = if ($k) { $k.GetValue($v.Name); $k.Close() } else { $null }
        }
        $hklm.Close()
    } catch { Write-Warning "$h : registre illisible ($($_.Exception.Message))"; continue }
    $ok = @($values | Where-Object { $x = $read[$_.Name]; $null -eq $x -or ([int64]$x -band 0x20080000) -ne 0x20080000 }).Count -eq 0
    if (-not $ok) { $bad++ }
    $state = ($values | ForEach-Object { $x = $read[$_.Name]; '{0}={1}' -f $_.Name, $(if ($null -eq $x) { 'non configuré' } else { $x }) }) -join ', '
    [pscustomobject]@{ Ordinateur = $h; Valeurs = $state; Conforme = $ok }
}
if ($bad -eq 0) { Write-Host 'Aucun ordinateur lu n''est en défaut.' }
if (-not $Apply) {
    Write-Host "Simulation : $bad ordinateur(s) non conforme(s). Relancer avec -GpoName <GPO> -Apply pour écrire les valeurs attendues dans une GPO."
    return
}
if (-not $GpoName) { throw 'Préciser -GpoName : la GPO (liée aux UO concernées) qui recevra les valeurs.' }
$gpo = Get-GPO -Name $GpoName -Domain $Domain
New-Item -ItemType Directory -Path $BackupDirectory -Force | Out-Null
Backup-GPO -Guid $gpo.Id -Domain $Domain -Path $BackupDirectory -Comment 'Avant RMP-PROTO-028' | Out-Null
Write-Host "GPO sauvegardée dans $BackupDirectory"
foreach ($v in $values) {
    Set-GPRegistryValue -Guid $gpo.Id -Domain $Domain -Key "HKLM\$($v.Key)" -ValueName $v.Name -Type DWord -Value $v.Want | Out-Null
    Write-Host "$($v.Name) = $($v.Want) écrit dans la GPO « $GpoName »."
}
Write-Host 'Appliqué au prochain rafraîchissement (gpupdate /force sur les ordinateurs, ou au prochain redémarrage).'
```

</details>

### RMP-PROTO-031

**Protection de LSA absente sur les serveurs et postes**

*LSA protection missing on servers and workstations*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 3 |
| Poids | 3 |
| Statut | stable (révision 1) |
| Collection | `host_hardening` |
| Sources requises | `ldap`, `smb_gpo_content` |
| Références | MITRE ATT&CK T1003.001 |

LSASS ne tourne pas en processus protégé (RunAsPPL) sur un serveur membre ou un poste de travail actif hors Tier 0. Les identifiants des comptes qui s'y connectent (administrateurs du tier, comptes de service, utilisateurs) se lisent dans la mémoire de LSASS dès qu'un attaquant y est administrateur local, et servent à rebondir vers d'autres machines. Sur une nouvelle installation de Windows 11 22H2 ou plus récent compatible HVCI, la protection est active par défaut sans configuration : ces postes ne sont pas signalés, car l'annuaire ne permet pas de le vérifier. Valeur déduite des GPO (modèles d'administration, Registry.pol, préférences de registre non ciblées) ; une valeur posée localement n'est pas vue.

Portée (objets examinés) :

```
obj.role != "dc" && obj.tier != "tier0"
```

Condition :

```
!obj.lsaProtected && obj.lsaProtectionState != "default-client"
```

**Correction** (effort 2) : Activer la protection de LSA par GPO sur les UO des serveurs puis des postes, en commençant par le mode audit (événements CodeIntegrity 3065 et 3066) pour repérer les modules non signés.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory, GroupPolicy
<#
.SYNOPSIS
    RMP-PROTO-031 - Protection de LSA (LSASS en processus protégé, RunAsPPL).
.DESCRIPTION
    Lit RunAsPPL (sur les ordinateurs Windows actifs autres que les contrôleurs de domaine
    (connectés depuis 90 jours ; -SearchBase pour limiter à une UO)) dans
    HKLM\SOFTWARE\Policies\Microsoft\Windows\System et
    HKLM\SYSTEM\CurrentControlSet\Control\Lsa (registre à distance ; un
    ordinateur injoignable est signalé et ignoré), et l'événement WinInit 12
    (« LSASS.exe was started as a protected process ») du dernier démarrage
    quand le journal Système est lisible.
    Par défaut, simulation seulement. Avec -Apply, sauvegarde la GPO indiquée
    (Backup-GPO) puis y écrit RunAsPPL = -Mode dans
    HKLM\SYSTEM\CurrentControlSet\Control\Lsa (Set-GPRegistryValue) ; actif
    au redémarrage suivant. -Mode 2 (défaut) : sans verrou UEFI, réversible
    par GPO ; -Mode 1 : avec verrou UEFI, qui ne se retire qu'avec l'outil
    LSA Protected Process Opt-out.
    Tester d'abord en mode audit (IFEO LSASS.exe, AuditLevel = 8 ;
    événements CodeIntegrity 3065 et 3066) : un module d'authentification
    ou un pilote non signé par Microsoft ne sera plus chargé.
.EXAMPLE
    .\RMP-PROTO-031.ps1
.EXAMPLE
    .\RMP-PROTO-031.ps1 -GpoName 'SEC - Protection LSA' -Apply
#>
[CmdletBinding()]
param(
    [string] $Domain = $env:USERDNSDOMAIN,
    [string] $GpoName,
    [string] $SearchBase,
    [ValidateSet(1, 2)] [int] $Mode = 2,
    [switch] $Apply,
    [string] $BackupDirectory = (Join-Path $env:TEMP 'RMP-PROTO-031')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$limit = (Get-Date).AddDays(-90)
$search = @{ Filter = 'Enabled -eq $true -and OperatingSystem -like "Windows*"'; Properties = 'DNSHostName','LastLogonDate','PrimaryGroupID'; Server = $Domain }
if ($SearchBase) { $search.SearchBase = $SearchBase }
# Contrôleurs de domaine (groupe principal 516 ou 521) écartés : voir RMP-PROTO-030.
$targets = Get-ADComputer @search | Where-Object { $_.LastLogonDate -ge $limit -and $_.DNSHostName -and @(516, 521) -notcontains $_.PrimaryGroupID } | ForEach-Object { $_.DNSHostName }
$bad = 0
foreach ($h in $targets) {
    try {
        $hklm = [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey('LocalMachine', $h)
        $vals = foreach ($key in 'SOFTWARE\Policies\Microsoft\Windows\System', 'SYSTEM\CurrentControlSet\Control\Lsa') {
            $k = $hklm.OpenSubKey($key)
            if ($k) { $k.GetValue('RunAsPPL'); $k.Close() } else { $null }
        }
        $hklm.Close()
    } catch { Write-Warning "$h : registre illisible ($($_.Exception.Message))"; continue }
    $v = @($vals | Where-Object { $null -ne $_ } | Select-Object -First 1)
    $ok = $v.Count -gt 0 -and @(1, 2) -contains [int]$v[0]
    $running = 'inconnu'
    try {
        $ev = Get-WinEvent -ComputerName $h -FilterHashtable @{ LogName = 'System'; ProviderName = 'Wininit'; Id = 12 } -MaxEvents 1 -ErrorAction Stop
        $running = 'oui (' + $ev.TimeCreated + ')'
    } catch { }
    if (-not $ok) { $bad++ }
    [pscustomobject]@{ Ordinateur = $h; RunAsPPL = $(if ($v.Count) { $v[0] } else { 'non configuré' }); LsassProtégé = $running; Conforme = $ok }
}
if ($bad -eq 0) { Write-Host 'Aucun ordinateur lu n''est en défaut.' }
if (-not $Apply) {
    Write-Host "Simulation : $bad ordinateur(s) non conforme(s). Relancer avec -GpoName <GPO> -Apply pour écrire RunAsPPL = $Mode dans une GPO."
    return
}
if (-not $GpoName) { throw 'Préciser -GpoName : la GPO (liée aux UO concernées) qui recevra la valeur.' }
$gpo = Get-GPO -Name $GpoName -Domain $Domain
New-Item -ItemType Directory -Path $BackupDirectory -Force | Out-Null
Backup-GPO -Guid $gpo.Id -Domain $Domain -Path $BackupDirectory -Comment 'Avant RMP-PROTO-031' | Out-Null
Write-Host "GPO sauvegardée dans $BackupDirectory"
Set-GPRegistryValue -Guid $gpo.Id -Domain $Domain -Key 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' -ValueName 'RunAsPPL' -Type DWord -Value $Mode | Out-Null
Write-Host "RunAsPPL = $Mode écrit dans la GPO « $GpoName » ; actif après gpupdate et redémarrage des ordinateurs."
```

</details>

### RMP-PROTO-032

**Credential Guard inactif sur les serveurs et postes**

*Credential Guard not enabled on servers and workstations*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 3 |
| Poids | 3 |
| Statut | stable (révision 1) |
| Collection | `host_hardening` |
| Sources requises | `ldap`, `smb_gpo_content` |
| Références | MITRE ATT&CK T1003.001 |

Credential Guard n'est ni imposé par GPO ni actif par défaut sur un serveur membre ou un poste de travail actif : une GPO le désactive, ou aucune ne l'active sur un système qui ne l'active pas de lui-même (Windows 10, Windows 11 Professionnel, Windows Server 2022 et antérieurs). Sans lui, les hachages NT et les tickets Kerberos des sessions ouvertes restent dans la mémoire de LSASS, même protégé (RunAsPPL), et se volent avec un pilote. Credential Guard les isole dans un environnement virtualisé (VBS). Il est actif par défaut, si le matériel le permet, sur Windows 11 22H2+ Entreprise et Éducation et sur Windows Server 2025 membres d'un domaine : ces ordinateurs sont considérés conformes faute de GPO contraire (l'état réel se vérifie avec le script). Il est sans objet sur les contrôleurs de domaine. Valeurs déduites des GPO (stratégie DeviceGuard, sinon LsaCfgFlags direct).

Portée (objets examinés) :

```
obj.role != "dc"
```

Condition :

```
!obj.credentialGuardEnabled
```

**Correction** (effort 3) : Activer « Activer la sécurité basée sur la virtualisation » avec la configuration Credential Guard (sans verrou UEFI d'abord) dans une GPO liée aux UO des serveurs et des postes, en commençant par le Tier 0 et le Tier 1 ; vérifier le matériel (UEFI, démarrage sécurisé, virtualisation) et les applications qui reposent sur NTLMv1, MS-CHAPv2 ou la délégation non contrainte.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory, GroupPolicy
<#
.SYNOPSIS
    RMP-PROTO-032 - Credential Guard sur les serveurs membres et les postes.
.DESCRIPTION
    Interroge Win32_DeviceGuard (CIM, espace root\Microsoft\Windows\DeviceGuard)
    sur les ordinateurs Windows actifs autres que les contrôleurs de domaine
    (connectés depuis 90 jours ; -SearchBase pour limiter à une UO) : Credential
    Guard est actif si SecurityServicesRunning contient 1. Un ordinateur
    injoignable est signalé et ignoré.
    Par défaut, simulation seulement. Avec -Apply, sauvegarde la GPO indiquée
    (Backup-GPO) puis y écrit la stratégie « Activer la sécurité basée sur la
    virtualisation » (HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard :
    EnableVirtualizationBasedSecurity = 1, RequirePlatformSecurityFeatures = 1,
    LsaCfgFlags = -Mode) ; actif au redémarrage sur le matériel compatible
    (UEFI, démarrage sécurisé, virtualisation). -Mode 2 (défaut) : sans verrou
    UEFI ; -Mode 1 : avec verrou UEFI, qui ne se retire pas par GPO.
    Credential Guard bloque la délégation non contrainte, NTLMv1, MS-CHAPv2
    et DES pour les identifiants protégés : vérifier les applications
    (Wi-Fi/VPN en PEAP-MSCHAPv2 notamment) avant de l'imposer.
.EXAMPLE
    .\RMP-PROTO-032.ps1
.EXAMPLE
    .\RMP-PROTO-032.ps1 -GpoName 'SEC - Credential Guard' -Apply
#>
[CmdletBinding()]
param(
    [string] $Domain = $env:USERDNSDOMAIN,
    [string] $GpoName,
    [string] $SearchBase,
    [ValidateSet(1, 2)] [int] $Mode = 2,
    [switch] $Apply,
    [string] $BackupDirectory = (Join-Path $env:TEMP 'RMP-PROTO-032')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$limit = (Get-Date).AddDays(-90)
$search = @{ Filter = 'Enabled -eq $true -and OperatingSystem -like "Windows*"'; Properties = 'DNSHostName','LastLogonDate','PrimaryGroupID'; Server = $Domain }
if ($SearchBase) { $search.SearchBase = $SearchBase }
# Contrôleurs de domaine (groupe principal 516 ou 521) écartés : voir RMP-PROTO-030.
$targets = Get-ADComputer @search | Where-Object { $_.LastLogonDate -ge $limit -and $_.DNSHostName -and @(516, 521) -notcontains $_.PrimaryGroupID } | ForEach-Object { $_.DNSHostName }
$bad = 0
foreach ($h in $targets) {
    try {
        $dg = Get-CimInstance -ComputerName $h -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop
    } catch { Write-Warning "$h : Win32_DeviceGuard illisible ($($_.Exception.Message))"; continue }
    $ok = @($dg.SecurityServicesRunning) -contains 1
    if (-not $ok) { $bad++ }
    [pscustomobject]@{ Ordinateur = $h; VBS = $dg.VirtualizationBasedSecurityStatus; Configuré = (@($dg.SecurityServicesConfigured) -contains 1); Actif = $ok }
}
if ($bad -eq 0) { Write-Host 'Credential Guard est actif sur tous les ordinateurs lus.' }
if (-not $Apply) {
    Write-Host "Simulation : $bad ordinateur(s) sans Credential Guard actif. Relancer avec -GpoName <GPO> -Apply pour l'activer par GPO."
    return
}
if (-not $GpoName) { throw 'Préciser -GpoName : la GPO (liée aux UO concernées, hors contrôleurs de domaine) qui recevra la stratégie.' }
$gpo = Get-GPO -Name $GpoName -Domain $Domain
New-Item -ItemType Directory -Path $BackupDirectory -Force | Out-Null
Backup-GPO -Guid $gpo.Id -Domain $Domain -Path $BackupDirectory -Comment 'Avant RMP-PROTO-032' | Out-Null
Write-Host "GPO sauvegardée dans $BackupDirectory"
$key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard'
foreach ($v in @(@{ N = 'EnableVirtualizationBasedSecurity'; V = 1 }, @{ N = 'RequirePlatformSecurityFeatures'; V = 1 }, @{ N = 'LsaCfgFlags'; V = $Mode })) {
    Set-GPRegistryValue -Guid $gpo.Id -Domain $Domain -Key $key -ValueName $v.N -Type DWord -Value $v.V | Out-Null
    Write-Host "$($v.N) = $($v.V) écrit dans la GPO « $GpoName »."
}
Write-Host 'Actif après gpupdate et redémarrage des ordinateurs compatibles.'
```

</details>

### RMP-PROTO-033

**Interface RPC de coercition (EFSRPC, MS-DFSNM) joignable sur un contrôleur de domaine**

*RPC coercion interface (EFSRPC, MS-DFSNM) reachable on a domain controller*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 3 |
| Poids | 4 |
| Statut | stable (révision 3) |
| Collection | `dc_hardening` |
| Sources requises | `ldap`, `rpc_coercion` |
| Références | MITRE ATT&CK T1187, T1557 ; <https://learn.microsoft.com/openspecs/windows_protocols/ms-efsr/1baaad2f-7a84-4238-b113-f32827a39cd2> ; <https://learn.microsoft.com/openspecs/windows_protocols/ms-dfsnm/95a506a8-cae6-4c42-b19d-9c1ed1223979> |

Le contrôleur de domaine accepte une liaison RPC aux interfaces MS-EFSR (PetitPotam, par \pipe\efsrpc ou \pipe\lsarpc) ou MS-DFSNM (DFSCoerce, par \pipe\netdfs). Tout compte du domaine peut alors forcer le DC à s'authentifier auprès d'une machine qu'il contrôle, puis relayer cette authentification (vers l'inscription web AD CS, LDAP ou SMB) ou abuser d'une délégation non contrainte, jusqu'à la compromission du domaine. Le service Spouleur (MS-RPRN) est traité par RMP-PROTO-024. Test facultatif : la collecte doit être lancée avec --rpc-coercion-probe ; Rempart ouvre le canal nommé avec l'identité de la session et n'envoie qu'une requête de liaison, sans appel de méthode. Un filtre RPC bloque l'appel de méthode mais pas la liaison : Rempart lit donc aussi les filtres RPC persistants du DC (registre, BFE\\Parameters\\Policy\\Persistent\\Filter) et ne retient une interface que si la liaison est acceptée et qu'aucun filtre ne la bloque. Une interface bloquée ou réservée à certains comptes (MS-DFSNM aux Admins du domaine) par un filtre, une liaison refusée ou un canal absent sont conformes. Si le registre du DC n'a pas pu être lu, les filtres sont inconnus et une liaison acceptée est retenue.

Condition :

```
obj.coercionProbed && len(obj.coercionExposed) > 0
```

**Correction** (effort 3) : Sur chaque contrôleur de domaine, ajouter des filtres RPC (netsh rpc filter) qui bloquent les interfaces MS-EFSR (c681d488-d850-11d0-8c52-00c04fd90f7e et df1941c5-fe89-4e79-bf10-463657acf44d) et réservent MS-DFSNM (4fc742e0-4a10-11cf-8273-00aa004ae673) aux Admins du domaine. Vérifier au préalable qu'aucun usage distant légitime n'existe (EFS distant, administration des espaces de noms DFS par un autre groupe). En complément, imposer la signature LDAP, la liaison de canal, la protection étendue sur l'inscription web AD CS et la signature SMB, qui rendent le relais inopérant.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PROTO-033 - Filtres RPC contre la coercition (PetitPotam, DFSCoerce) sur les contrôleurs de domaine.
.DESCRIPTION
    Affiche les filtres RPC présents sur chaque contrôleur de domaine
    (netsh rpc filter show filter, par PowerShell à distance). Par défaut,
    simulation seulement : affiche le script netsh qui serait appliqué.
    Avec -Apply, exécute ce script sur chaque DC : blocage des deux
    interfaces MS-EFSR, et MS-DFSNM permise aux seuls Admins du domaine.
    Retour arrière : netsh rpc filter delete filter filterkey=<clé> (clés
    affichées par netsh rpc filter show filter). Exige WinRM sur les DC.
.EXAMPLE
    .\RMP-PROTO-033.ps1
.EXAMPLE
    .\RMP-PROTO-033.ps1 -Apply
#>
[CmdletBinding()]
param(
    [string] $Domain = $env:USERDNSDOMAIN,
    [string[]] $ComputerName,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script = @(
    'rpc filter'
    'add rule layer=um actiontype=block'
    'add condition field=if_uuid matchtype=equal data=c681d488-d850-11d0-8c52-00c04fd90f7e'
    'add filter'
    'add rule layer=um actiontype=block'
    'add condition field=if_uuid matchtype=equal data=df1941c5-fe89-4e79-bf10-463657acf44d'
    'add filter'
    'add rule layer=um actiontype=permit'
    'add condition field=if_uuid matchtype=equal data=4fc742e0-4a10-11cf-8273-00aa004ae673'
    'add condition field=remote_user_token matchtype=equal data=D:(A;;CC;;;DA)'
    'add filter'
    'add rule layer=um actiontype=block'
    'add condition field=if_uuid matchtype=equal data=4fc742e0-4a10-11cf-8273-00aa004ae673'
    'add filter'
    'quit'
) -join "`r`n"
if (-not $ComputerName) { $ComputerName = (Get-ADDomainController -Filter * -Server $Domain).HostName }
foreach ($dc in $ComputerName) {
    try {
        $current = Invoke-Command -ComputerName $dc -ScriptBlock { netsh rpc filter show filter } -ErrorAction Stop
    } catch { Write-Warning "$dc : PowerShell à distance indisponible ($($_.Exception.Message))"; continue }
    Write-Host "=== $dc : filtres RPC actuels ==="
    $current | Write-Host
    if (-not $Apply) { continue }
    Invoke-Command -ComputerName $dc -ArgumentList $script -ScriptBlock {
        param($s)
        $f = Join-Path $env:TEMP 'rmp-proto-033.netsh'
        Set-Content -Path $f -Value $s -Encoding ASCII
        netsh -f $f
        Remove-Item $f
    }
    Write-Host "$dc : filtres ajoutés."
}
if (-not $Apply) {
    Write-Host 'Simulation : script netsh qui serait exécuté sur chaque DC avec -Apply :'
    Write-Host $script
}
```

</details>

### RMP-PROTO-034

**Audit avancé insuffisant sur un contrôleur de domaine**

*Insufficient advanced audit policy on a domain controller*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 2 |
| Poids | 4 |
| Statut | stable (révision 2) |
| Collection | `audit_policy` |
| Sources requises | `ldap`, `smb_gpo_content` |
| Références | MITRE ATT&CK T1562.002 ; <https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations> |

Un contrôleur de domaine dont la stratégie d'audit avancé n'enregistre pas l'authentification Kerberos, la gestion des comptes et des groupes, les modifications de l'annuaire, les ouvertures de session ni les changements de la stratégie d'audit ne permet ni de détecter les attaques courantes (Kerberoasting, DCSync, ajout à un groupe privilégié, Golden Ticket) ni de reconstituer un incident. Rempart lit l'audit.csv des GPO qui s'appliquent au DC (Default Domain Controllers Policy comprise) et compare, par sous-catégorie (identifiée par son GUID, donc indépendante de la langue), le réglage effectif à l'audit recommandé par Microsoft et l'ANSSI. Une sous-catégorie qu'aucune stratégie avancée ne définit prend la valeur de la stratégie d'audit de base ([Event Audit] de GptTmpl.inf) quand Windows l'applique (aucune stratégie avancée sur le DC, ou forçage des sous-catégories désactivé), sinon la valeur par défaut de Windows Server (relevée avec auditpol sur Windows Server 2022). L'audit posé localement (auditpol /set) n'est pas lisible à distance : l'origine « défaut de Windows » de la preuve le signale.

Condition :

```
obj.role == "dc" && len(obj.missing) > 0
```

**Correction** (effort 2) : Dans la GPO des contrôleurs de domaine (Default Domain Controllers Policy ou une GPO dédiée liée à l'UO Domain Controllers), configurer la stratégie d'audit avancée (Configuration de l'ordinateur > Paramètres Windows > Paramètres de sécurité > Configuration avancée de la stratégie d'audit) pour les sous-catégories listées, et activer « Forcer les paramètres de sous-catégorie de la stratégie d'audit à remplacer ceux de la catégorie » (SCENoApplyLegacyAuditPolicy = 1). Dimensionner le journal Sécurité et l'exporter vers un collecteur central.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
<#
.SYNOPSIS
    RMP-PROTO-034 - Audit avancé d'un contrôleur de domaine.
.DESCRIPTION
    À exécuter sur le serveur concerné, en administrateur local. Affiche,
    pour chaque sous-catégorie exigée (par GUID, indépendant de la langue),
    l'état local de l'audit avancé. Avec -Apply, active localement ce qui
    manque. Un réglage local n'est durable que s'il est reporté dans la
    GPO du rôle (Configuration avancée de la stratégie d'audit) : sinon la
    GPO le réécrit. Masque : 1 réussite, 2 échec.
.EXAMPLE
    .\RMP-PROTO-034.ps1
    .\RMP-PROTO-034.ps1 -Apply
#>
[CmdletBinding(SupportsShouldProcess)]
param([switch] $Apply)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$exigences = @(
    @{ Guid = '{0CCE923F-69AE-11D9-BED3-505054503030}'; Nom = 'Validation des informations d'identification'; Min = 3 }
    @{ Guid = '{0CCE9242-69AE-11D9-BED3-505054503030}'; Nom = 'Service d'authentification Kerberos'; Min = 3 }
    @{ Guid = '{0CCE9240-69AE-11D9-BED3-505054503030}'; Nom = 'Opérations de ticket de service Kerberos'; Min = 3 }
    @{ Guid = '{0CCE9235-69AE-11D9-BED3-505054503030}'; Nom = 'Gestion des comptes d'utilisateurs'; Min = 3 }
    @{ Guid = '{0CCE9236-69AE-11D9-BED3-505054503030}'; Nom = 'Gestion des comptes d'ordinateurs'; Min = 1 }
    @{ Guid = '{0CCE9237-69AE-11D9-BED3-505054503030}'; Nom = 'Gestion des groupes de sécurité'; Min = 1 }
    @{ Guid = '{0CCE923A-69AE-11D9-BED3-505054503030}'; Nom = 'Autres événements de gestion des comptes'; Min = 1 }
    @{ Guid = '{0CCE923B-69AE-11D9-BED3-505054503030}'; Nom = 'Accès au service d'annuaire'; Min = 2 }
    @{ Guid = '{0CCE923C-69AE-11D9-BED3-505054503030}'; Nom = 'Modification du service d'annuaire'; Min = 1 }
    @{ Guid = '{0CCE9215-69AE-11D9-BED3-505054503030}'; Nom = 'Ouverture de session'; Min = 3 }
    @{ Guid = '{0CCE921B-69AE-11D9-BED3-505054503030}'; Nom = 'Ouverture de session spéciale'; Min = 1 }
    @{ Guid = '{0CCE922F-69AE-11D9-BED3-505054503030}'; Nom = 'Modification de la stratégie d'audit'; Min = 1 }
    @{ Guid = '{0CCE9228-69AE-11D9-BED3-505054503030}'; Nom = 'Utilisation de privilèges sensibles'; Min = 3 }
)
foreach ($e in $exigences) {
    $csv = & auditpol.exe /get /subcategory:$($e.Guid) /r | ConvertFrom-Csv
    $actuel = [string]$csv.'Inclusion Setting'
    $reussite = ($actuel -match 'Success|Réussite|Succès') ; $echec = ($actuel -match 'Failure|Échec|Echec')
    $masque = [int]$reussite + 2 * [int]$echec
    $ok = ($masque -band $e.Min) -eq $e.Min
    [pscustomobject]@{ SousCategorie = $e.Nom; Exige = $e.Min; Effectif = $masque; Conforme = $ok }
    if (-not $ok -and $Apply -and $PSCmdlet.ShouldProcess($e.Nom, 'auditpol /set')) {
        $nouveau = $masque -bor $e.Min
        $s = if ($nouveau -band 1) { 'enable' } else { 'disable' }; $f = if ($nouveau -band 2) { 'enable' } else { 'disable' }
        & auditpol.exe /set /subcategory:$($e.Guid) /success:$s /failure:$f | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "auditpol /set a échoué pour $($e.Nom)" }
    }
}
```

</details>

### RMP-PROTO-044

**Aucune sauvegarde récente de l'annuaire**

*No recent Active Directory backup*

| | |
|---|---|
| Sévérité | moyenne |
| Niveau ANSSI | 2 |
| Poids | 5 |
| Statut | stable (révision 1) |
| Collection | `ad_backups` |
| Sources requises | `ldap`, `ldap_backup` |
| Références | MITRE ATT&CK T1490 |

La partition du domaine n'a pas été sauvegardée depuis plus de 30 jours, d'après la date d'écriture de dSASignature que les sauvegardes compatibles avec l'AD mettent à jour. Sans sauvegarde de moins de 180 jours (durée de vie des objets supprimés), la forêt ne peut pas être restaurée après une destruction. Un produit de sauvegarde qui ne met pas l'attribut à jour se déclare par exception.

Condition :

```
obj.ageDays < 0 || obj.ageDays > 30
```

**Correction** (effort 2) : Sauvegarder chaque jour l'état du système d'au moins deux contrôleurs de domaine, conserver une copie hors ligne et tester la restauration de la forêt.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PROTO-044 - Affiche la dernière sauvegarde de chaque partition.
.DESCRIPTION
    Lecture seule : aucun changement.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
repadmin /showbackup $Server
```

</details>

### RMP-AUDIT-004

**Aucun transfert d'événements natif configuré sur un contrôleur de domaine**

*No native event forwarding configured on a domain controller*

| | |
|---|---|
| Sévérité | faible |
| Niveau ANSSI | 3 |
| Poids | 3 |
| Statut | stable (révision 2) |
| Collection | `dc_event_logs` |
| Sources requises | `rpc_dc_registry` |
| Références | MITRE ATT&CK T1070.001 |

Aucun abonnement au transfert d'événements Windows (WEF, SubscriptionManager) n'est configuré sur le contrôleur de domaine. Si les journaux ne sont envoyés nulle part, un attaquant qui obtient l'administration du DC peut les effacer ou les modifier, et l'incident n'est plus reconstituable. Rempart ne voit que le transfert natif : un agent tiers (Splunk, Elastic, Wazuh, Sentinel…) n'est pas détectable ; dans ce cas le constat est à écarter par une exception documentée (exceptions.yaml).

Condition :

```
obj.registryRead && !obj.eventForwarding
```

**Correction** (effort 3) : Centraliser les journaux des contrôleurs de domaine sur un collecteur hors du Tier 0 d'administration : abonnement WEF (stratégie « Configurer le gestionnaire d'abonnements cible ») ou agent de collecte. Si un agent est déjà déployé, accepter le constat par une exception documentée.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules GroupPolicy
<#
.SYNOPSIS
    RMP-AUDIT-004 - Configure le serveur d'abonnement WEF d'une GPO.
.DESCRIPTION
    Simulation par défaut ; -Apply pour modifier. Écrit la valeur « 1 » du gestionnaire
    d'abonnements (Server=http://<collecteur>:5985/wsman/SubscriptionManager/WEC,Refresh=60)
    dans la GPO indiquée. Le collecteur et ses abonnements sont à créer séparément (wecutil).
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)] [string] $GpoName,
    [Parameter(Mandatory = $true)] [string] $Collector,
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
$value = "Server=http://$Collector:5985/wsman/SubscriptionManager/WEC,Refresh=60"
if ($PSCmdlet.ShouldProcess($GpoName, "SubscriptionManager = $value")) {
    Set-GPRegistryValue -Name $GpoName -Key 'HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager' -ValueName '1' -Type String -Value $value -WhatIf:$false | Out-Null
}
```

</details>

### RMP-PROTO-005

**Niveau fonctionnel du domaine inférieur à Windows Server 2016**

*Domain functional level below Windows Server 2016*

| | |
|---|---|
| Sévérité | faible |
| Niveau ANSSI | 3 |
| Poids | 2 |
| Statut | stable (révision 1) |
| Collection | `domains` |
| Sources requises | `ldap` |
| Références | <https://learn.microsoft.com/windows-server/identity/ad-ds/active-directory-functional-levels> |

Le niveau fonctionnel du domaine est antérieur à Windows Server 2016. Des protections ne sont alors pas disponibles ou pas complètes : rotation automatique des secrets NTLM des comptes « carte à puce obligatoire », restrictions de Protected Users et des silos d'authentification (2012 R2), ainsi que l'élimination des derniers DC anciens.

Condition :

```
obj.domainFunctionalLevel < 7
```

**Correction** (effort 4) : Remplacer les contrôleurs de domaine antérieurs à 2016, puis élever le niveau fonctionnel du domaine et de la forêt. L'opération est irréversible : la préparer (inventaire des DC, sauvegarde) et la valider.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PROTO-005 - Inventaire préalable à l'élévation du niveau fonctionnel.
.DESCRIPTION
    Lecture seule : l'élévation (Set-ADDomainMode) est irréversible et doit
    être faite à la main une fois tous les DC en 2016 ou plus.
#>
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$d = Get-ADDomain
"Domaine : $($d.DNSRoot), niveau $($d.DomainMode) ; forêt : $((Get-ADForest).ForestMode)"
Get-ADDomainController -Filter * | Sort-Object OperatingSystem |
    Format-Table HostName, OperatingSystem, OperatingSystemVersion, IsReadOnly -AutoSize
```

</details>

### RMP-PROTO-011

**Mot de passe LAPS expiré depuis plus de 30 jours sur un ordinateur actif**

*LAPS password expired for more than 30 days on an active computer*

| | |
|---|---|
| Sévérité | faible |
| Niveau ANSSI | 3 |
| Poids | 3 |
| Statut | stable (révision 1) |
| Collection | `computers` |
| Sources requises | `ldap` |
| Références | MITRE ATT&CK T1078.003 |

Le mot de passe administrateur local géré par LAPS d'un ordinateur actif (connecté au domaine depuis moins de 30 jours) a expiré depuis plus de 30 jours sans être renouvelé. Le client LAPS ne fait plus son travail : GPO qui ne s'applique plus, client désinstallé, droits d'écriture retirés, ou ancien LAPS remplacé sans migration. Le mot de passe stocké ne change plus et a pu être lu par de nombreuses personnes depuis sa création.

Condition :

```
obj.enabled && !obj.domainController && obj.laps != "" && obj.lapsExpiredDays > 30 &&
obj.lastLogonDays >= 0 && obj.lastLogonDays <= 30
```

**Correction** (effort 2) : Vérifier sur l'ordinateur le journal Microsoft-Windows-LAPS/Operational (Windows LAPS) ou l'application de la GPO et du client AdmPwd (ancien LAPS), corriger la cause, puis forcer un renouvellement (Invoke-LapsPolicyProcessing ou Reset-LapsPassword sur le poste pour Windows LAPS). Si l'ancien LAPS a été abandonné, migrer vers Windows LAPS.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PROTO-011 - Diagnostic en lecture seule des mots de passe LAPS non renouvelés.
.DESCRIPTION
    Liste les ordinateurs actifs dont le mot de passe LAPS a expiré depuis
    plus de -Days jours, avec la date d'expiration et la dernière
    connexion. Le renouvellement se lance sur l'ordinateur lui-même
    (Reset-LapsPassword) : le script ne modifie rien et ne lit aucun mot de
    passe.
#>
[CmdletBinding()]
param([ValidateRange(1, 3650)] [int] $Days = 30)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$limit = (Get-Date).AddDays(-$Days)
$schemaNC = (Get-ADRootDSE).schemaNamingContext
foreach ($attr in 'msLAPS-PasswordExpirationTime', 'ms-Mcs-AdmPwdExpirationTime') {
    if (-not (Get-ADObject -SearchBase $schemaNC -LDAPFilter "(lDAPDisplayName=$attr)")) { continue }
    Get-ADComputer -LDAPFilter "($attr=*)" -Properties $attr, LastLogonDate, Enabled |
        Where-Object { $_.Enabled -and [DateTime]::FromFileTimeUtc([Int64]$_.$attr) -lt $limit -and $_.LastLogonDate -ge (Get-Date).AddDays(-30) } |
        Select-Object Name, @{ n = 'LAPS'; e = { $attr } }, @{ n = 'Expiration'; e = { [DateTime]::FromFileTimeUtc([Int64]$_.$attr) } }, LastLogonDate |
        Format-Table -AutoSize
}
```

</details>

### RMP-PROTO-029

**Contrôleurs de domaine sans audit de NTLM**

*Domain controllers without NTLM auditing*

| | |
|---|---|
| Sévérité | faible |
| Niveau ANSSI | 4 |
| Poids | 2 |
| Statut | stable (révision 1) |
| Collection | `host_hardening` |
| Sources requises | `ldap`, `smb_gpo_content` |
| Références | MITRE ATT&CK T1550.002 |

Ni « Sécurité réseau : restreindre NTLM : auditer l'authentification NTLM dans ce domaine » (AuditNTLMInDomain) ni « … : auditer le trafic NTLM entrant » (AuditReceivingNTLMTraffic) ne sont activés sur un contrôleur de domaine. Sans ces journaux (Applications et services > Microsoft > Windows > NTLM > Operational), impossible de savoir quels clients et serveurs utilisent encore NTLM, préalable à toute restriction de NTLM et au passage du niveau LAN Manager à 5. Valeurs lues dans le registre des DC quand il est collecté, sinon déduites des GPO.

Portée (objets examinés) :

```
obj.role == "dc"
```

Condition :

```
!obj.ntlmAudited
```

**Correction** (effort 1) : Dans la GPO des contrôleurs de domaine, activer « Restreindre NTLM : auditer l'authentification NTLM dans ce domaine » (Activer tout, 7) et « Restreindre NTLM : auditer le trafic NTLM entrant » (pour tous les comptes, 2), puis exploiter le journal NTLM/Operational.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory, GroupPolicy
<#
.SYNOPSIS
    RMP-PROTO-029 - Audit de NTLM sur les contrôleurs de domaine.
.DESCRIPTION
    Lit HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\AuditNTLMInDomain et
    HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0\AuditReceivingNTLMTraffic sur chaque
    contrôleur de domaine.
    Par défaut, simulation seulement : lit le registre de chaque ordinateur
    visé (registre à distance ; un ordinateur injoignable est signalé et
    ignoré) et indique ceux qui ne sont pas conformes (au moins l'un des deux audits activé).
    Avec -Apply, sauvegarde la GPO indiquée (Backup-GPO) puis y écrit les
    valeurs attendues (Set-GPRegistryValue, lu par Rempart dans Registry.pol) ;
    lier cette GPO aux UO concernées si ce n'est pas déjà le cas.
    L'audit ne bloque rien : il remplit le journal NTLM/Operational des DC.
.EXAMPLE
    .\RMP-PROTO-029.ps1
.EXAMPLE
    .\RMP-PROTO-029.ps1 -GpoName 'Default Domain Controllers Policy' -Apply
#>
[CmdletBinding()]
param(
    [string] $Domain = $env:USERDNSDOMAIN,
    [string] $GpoName = 'Default Domain Controllers Policy',
    [switch] $Apply,
    [string] $BackupDirectory = (Join-Path $env:TEMP 'RMP-PROTO-029')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$values = @(
    @{ Key = 'SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'; Name = 'AuditNTLMInDomain'; Want = 7 }
    @{ Key = 'SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0'; Name = 'AuditReceivingNTLMTraffic'; Want = 2 }
)
$targets = Get-ADDomainController -Filter * -Server $Domain | ForEach-Object { $_.HostName }
$bad = 0
foreach ($h in $targets) {
    try {
        $hklm = [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey('LocalMachine', $h)
        $read = @{}
        foreach ($v in $values) {
            $k = $hklm.OpenSubKey($v.Key)
            $read[$v.Name] = if ($k) { $k.GetValue($v.Name); $k.Close() } else { $null }
        }
        $hklm.Close()
    } catch { Write-Warning "$h : registre illisible ($($_.Exception.Message))"; continue }
    $ok = @($values | Where-Object { $null -ne $read[$_.Name] -and [int]$read[$_.Name] -gt 0 }).Count -gt 0
    if (-not $ok) { $bad++ }
    $state = ($values | ForEach-Object { $x = $read[$_.Name]; '{0}={1}' -f $_.Name, $(if ($null -eq $x) { 'non configuré' } else { $x }) }) -join ', '
    [pscustomobject]@{ Ordinateur = $h; Valeurs = $state; Conforme = $ok }
}
if ($bad -eq 0) { Write-Host 'Aucun ordinateur lu n''est en défaut.' }
if (-not $Apply) {
    Write-Host "Simulation : $bad ordinateur(s) non conforme(s). Relancer avec -GpoName <GPO> -Apply pour écrire les valeurs attendues dans une GPO."
    return
}
if (-not $GpoName) { throw 'Préciser -GpoName : la GPO (liée aux UO concernées) qui recevra les valeurs.' }
$gpo = Get-GPO -Name $GpoName -Domain $Domain
New-Item -ItemType Directory -Path $BackupDirectory -Force | Out-Null
Backup-GPO -Guid $gpo.Id -Domain $Domain -Path $BackupDirectory -Comment 'Avant RMP-PROTO-029' | Out-Null
Write-Host "GPO sauvegardée dans $BackupDirectory"
foreach ($v in $values) {
    Set-GPRegistryValue -Guid $gpo.Id -Domain $Domain -Key "HKLM\$($v.Key)" -ValueName $v.Name -Type DWord -Value $v.Want | Out-Null
    Write-Host "$($v.Name) = $($v.Want) écrit dans la GPO « $GpoName »."
}
Write-Host 'Appliqué au prochain rafraîchissement (gpupdate /force sur les DC).'
```

</details>

### RMP-PROTO-035

**Corbeille Active Directory non activée**

*Active Directory Recycle Bin not enabled*

| | |
|---|---|
| Sévérité | faible |
| Niveau ANSSI | 3 |
| Poids | 2 |
| Statut | stable (révision 2) |
| Collection | `domains` |
| Sources requises | `ldap`, `ldap_forest` |
| Références | <https://learn.microsoft.com/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-#ad_recycle_bin_mgmt> |

La corbeille Active Directory (fonctionnalité facultative « Recycle Bin Feature ») conserve les objets supprimés avec tous leurs attributs, ce qui permet de restaurer un utilisateur, un groupe ou une unité d'organisation effacés par erreur ou par un attaquant, sans restauration faisant autorité d'une sauvegarde. Sans elle, un objet supprimé perd ses appartenances et la plupart de ses attributs. Elle exige le niveau fonctionnel de forêt Windows Server 2008 R2 ; son activation est irréversible. Rempart lit l'attribut msDS-EnabledFeatureBL de la fonctionnalité dans la partition de configuration.

Condition :

```
obj.recycleBinKnown && obj.recycleBinAvailable && !obj.recycleBinEnabled
```

**Correction** (effort 1) : Activer la corbeille Active Directory pour la forêt (Enable-ADOptionalFeature), avec un compte Enterprise Admins. L'opération est irréversible et ne perturbe pas les services ; elle augmente un peu la taille de la base NTDS (les objets supprimés sont conservés pendant la durée de vie des objets supprimés, 180 jours par défaut).

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PROTO-035 - Active la corbeille Active Directory.
.DESCRIPTION
    Affiche l'état de la corbeille. Avec -Apply, l'active pour toute la
    forêt. Irréversible. Compte Enterprise Admins, niveau fonctionnel de
    forêt 2008 R2 ou plus. Simulation par défaut.
.EXAMPLE
    .\RMP-PROTO-035.ps1
    .\RMP-PROTO-035.ps1 -Apply
#>
[CmdletBinding(SupportsShouldProcess)]
param([switch] $Apply)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$feature = Get-ADOptionalFeature -Filter "Name -eq 'Recycle Bin Feature'"
Write-Host ("Corbeille AD : " + $(if ($feature.EnabledScopes.Count -gt 0) { 'activée' } else { 'désactivée' }))
if ($feature.EnabledScopes.Count -eq 0) {
    $forest = (Get-ADForest).Name
    if ($Apply -and $PSCmdlet.ShouldProcess($forest, 'Activer la corbeille AD (irréversible)')) {
        Enable-ADOptionalFeature -Identity $feature -Scope ForestOrConfigurationSet -Target $forest -Confirm:$false
        Write-Host 'Corbeille activée.'
    } else {
        Write-Host 'Simulation : relancer avec -Apply pour activer (irréversible).'
    }
}
```

</details>

### RMP-PROTO-036

**Chiffrement SMB non exigé par un contrôleur de domaine**

*SMB encryption not required by a domain controller*

| | |
|---|---|
| Sévérité | faible |
| Niveau ANSSI | 4 |
| Poids | 2 |
| Statut | stable (révision 2) |
| Collection | `dc_hardening` |
| Sources requises | `ldap`, `rpc_dc_registry` |
| Références | MITRE ATT&CK T1040, T1557 ; <https://learn.microsoft.com/windows-server/storage/file-server/smb-security-hardening> ; <https://learn.microsoft.com/powershell/module/smbshare/set-smbserverconfiguration> |

Le serveur SMB du contrôleur de domaine n'exige pas le chiffrement (Set-SmbServerConfiguration -EncryptData, valeur EncryptData de LanmanServer\Parameters à 0 ou absente), ou l'exige tout en acceptant les clients qui ne chiffrent pas (RejectUnencryptedAccess à 0). Les échanges avec SYSVOL et NETLOGON (scripts, fichiers de GPO, Groups.xml) et les canaux nommés RPC transportés par SMB circulent alors en clair sur le réseau : la signature les protège contre l'altération, pas contre la lecture. Mesure de défense en profondeur recommandée par Microsoft pour les serveurs sensibles ; elle exige SMB 3.0 ou plus chez les clients (Windows 8 et Windows Server 2012 au minimum). La valeur est lue dans le registre de chaque DC (collecte sous Windows avec --auth sspi) : Windows n'écrit pas une valeur restée au défaut, une valeur absente vaut donc « non exigé ». Le chiffrement activé partage par partage (Set-SmbShare -EncryptData) n'est pas évalué.

Condition :

```
obj.registryRead && !obj.smbEncryptionRequired
```

**Correction** (effort 2) : Vérifier d'abord qu'aucun client SMB antérieur à 3.0 ne se connecte aux contrôleurs de domaine (sessions SMB ouvertes, dialecte inférieur à 3.0), puis exiger le chiffrement sur chaque DC : Set-SmbServerConfiguration -EncryptData $true -RejectUnencryptedAccess $true. Pour un réglage centralisé, pousser EncryptData = 1 par une préférence de registre (GPP) dans la GPO des contrôleurs de domaine. Garder la signature SMB exigée (RMP-PROTO-025).

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PROTO-036 - Chiffrement SMB exigé par les contrôleurs de domaine.
.DESCRIPTION
    Interroge chaque contrôleur de domaine à distance (WinRM) : réglage du
    serveur SMB (EncryptData, RejectUnencryptedAccess) et sessions SMB
    ouvertes dont le dialecte est inférieur à 3.0 (clients qui seraient
    refusés une fois le chiffrement exigé).
    Par défaut, simulation seulement. Avec -Apply, exige le chiffrement
    (Set-SmbServerConfiguration -EncryptData $true
    -RejectUnencryptedAccess $true) sur les DC non conformes sans client
    SMB 2 ou 1 connecté ; -Force passe outre ces clients. Retour arrière :
    Set-SmbServerConfiguration -EncryptData $false -Force.
.EXAMPLE
    .\RMP-PROTO-036.ps1
.EXAMPLE
    .\RMP-PROTO-036.ps1 -Apply
#>
[CmdletBinding()]
param(
    [string] $Domain = $env:USERDNSDOMAIN,
    [switch] $Apply,
    [switch] $Force
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$probe = {
    $c = Get-SmbServerConfiguration
    $legacy = @(Get-SmbSession | Where-Object { [version]$_.Dialect -lt [version]'3.0' } |
        ForEach-Object { "$($_.ClientComputerName) ($($_.ClientUserName), SMB $($_.Dialect))" })
    [pscustomobject]@{ EncryptData = $c.EncryptData; Reject = $c.RejectUnencryptedAccess; Legacy = $legacy }
}
$todo = @()
foreach ($dc in Get-ADDomainController -Filter * -Server $Domain) {
    try { $r = Invoke-Command -ComputerName $dc.HostName -ScriptBlock $probe }
    catch { Write-Warning "$($dc.HostName) : injoignable ($($_.Exception.Message))"; continue }
    $ok = $r.EncryptData -and $r.Reject
    [pscustomobject]@{
        DC = $dc.HostName; EncryptData = $r.EncryptData; RejectUnencryptedAccess = $r.Reject
        ClientsAvantSMB3 = ($r.Legacy -join ' ; '); Conforme = $ok
    }
    if (-not $ok) { $todo += [pscustomobject]@{ Host = $dc.HostName; Legacy = $r.Legacy.Count } }
}
if ($todo.Count -eq 0) { Write-Host 'Tous les contrôleurs de domaine exigent le chiffrement SMB.'; return }
if (-not $Apply) {
    Write-Host "Simulation : $($todo.Count) DC non conforme(s). Relancer avec -Apply pour exiger le chiffrement SMB."
    return
}
foreach ($t in $todo) {
    if ($t.Legacy -gt 0 -and -not $Force) {
        Write-Warning "$($t.Host) : $($t.Legacy) session(s) SMB antérieure(s) à 3.0 ; ignoré (relancer avec -Force après vérification)."
        continue
    }
    Invoke-Command -ComputerName $t.Host -ScriptBlock {
        Set-SmbServerConfiguration -EncryptData $true -RejectUnencryptedAccess $true -Force
    }
    Write-Host "$($t.Host) : chiffrement SMB exigé."
}
```

</details>

### RMP-PROTO-037

**Client SMB d'un contrôleur de domaine sans chiffrement exigé**

*SMB client of a domain controller does not require encryption*

| | |
|---|---|
| Sévérité | faible |
| Niveau ANSSI | 4 |
| Poids | 1 |
| Statut | stable (révision 2) |
| Collection | `dc_hardening` |
| Sources requises | `ldap`, `rpc_dc_registry` |
| Références | MITRE ATT&CK T1040, T1557 ; <https://learn.microsoft.com/windows-server/storage/file-server/configure-smb-client-require-encryption> ; <https://learn.microsoft.com/windows/client-management/mdm/policy-csp-lanmanworkstation> |

Le client SMB du contrôleur de domaine n'exige pas le chiffrement (stratégie « Réseau > Station de travail LanMan > Exiger le chiffrement », RequireEncryption). Les connexions SMB sortantes du DC (vers un autre DC, un serveur de fichiers, une autorité de certification) peuvent alors circuler en clair, et un serveur malveillant ou usurpé peut négocier une session non chiffrée. Le réglage n'existe qu'à partir de Windows Server 2025 (build 26100) : un DC plus ancien n'est pas relevé. La stratégie, lue dans le registre du DC, l'emporte sur le réglage local (Set-SmbClientConfiguration -RequireEncryption) ; une stratégie désactivée retire l'exigence. Une fois exigé, le DC refuse tout serveur qui ne chiffre pas (SMB antérieur à 3.0, certains NAS).

Condition :

```
obj.registryRead && obj.smbClientEncryptionSupported && !obj.smbClientEncryptionRequired
```

**Correction** (effort 2) : Dans la GPO des contrôleurs de domaine, activer « Configuration ordinateur > Modèles d'administration > Réseau > Station de travail LanMan > Exiger le chiffrement » (modèles d'administration Windows 11 24H2 ou ultérieurs ; valeur RequireEncryption = 1 sous HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation). Vérifier au préalable que chaque serveur SMB joint par les DC prend en charge le chiffrement SMB 3.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory, GroupPolicy
<#
.SYNOPSIS
    RMP-PROTO-037 - Chiffrement exigé par le client SMB des contrôleurs de domaine (Windows Server 2025).
.DESCRIPTION
    Lit sur chaque contrôleur de domaine (registre à distance) le build de
    Windows et RequireEncryption (stratégie, puis réglage local), et
    indique les DC Windows Server 2025 ou ultérieurs qui ne l'exigent pas.
    Par défaut, simulation seulement. Avec -Apply, sauvegarde la GPO
    indiquée (Backup-GPO) puis y écrit la stratégie (Set-GPRegistryValue) ;
    lier cette GPO à l'UO Domain Controllers si ce n'est pas déjà le cas.
    Les DC plus anciens ignorent la valeur.
.EXAMPLE
    .\RMP-PROTO-037.ps1
.EXAMPLE
    .\RMP-PROTO-037.ps1 -GpoName 'Default Domain Controllers Policy' -Apply
#>
[CmdletBinding()]
param(
    [string] $Domain = $env:USERDNSDOMAIN,
    [string] $GpoName = 'Default Domain Controllers Policy',
    [switch] $Apply,
    [string] $BackupDirectory = (Join-Path $env:TEMP 'RMP-PROTO-037')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$polKey = 'SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation'
$locKey = 'SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
$name = 'RequireEncryption'
$bad = 0
foreach ($dc in Get-ADDomainController -Filter * -Server $Domain) {
    try {
        $hklm = [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey('LocalMachine', $dc.HostName)
        $cv = $hklm.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion')
        $build = [int]$cv.GetValue('CurrentBuildNumber')
        $p = $hklm.OpenSubKey($polKey); $pv = if ($p) { $p.GetValue($name) } else { $null }
        $l = $hklm.OpenSubKey($locKey); $lv = if ($l) { $l.GetValue($name) } else { $null }
        $hklm.Close()
    } catch { Write-Warning "$($dc.HostName) : registre illisible ($($_.Exception.Message))"; continue }
    if ($build -lt 26100) {
        [pscustomobject]@{ DC = $dc.HostName; Build = $build; Valeur = 'non pris en charge'; Conforme = $true }
        continue
    }
    $v = if ($null -ne $pv) { $pv } else { $lv }
    $ok = $null -ne $v -and [int]$v -eq 1
    if (-not $ok) { $bad++ }
    $state = if ($null -ne $pv) { "stratégie = $pv" } elseif ($null -ne $lv) { "local = $lv" } else { 'non configuré' }
    [pscustomobject]@{ DC = $dc.HostName; Build = $build; Valeur = $state; Conforme = $ok }
}
if ($bad -eq 0) { Write-Host 'Aucun contrôleur de domaine Windows Server 2025 sans chiffrement client exigé.'; return }
if (-not $Apply) {
    Write-Host "Simulation : $bad DC non conforme(s). Relancer avec -Apply pour écrire $name = 1 dans la GPO « $GpoName »."
    return
}
$gpo = Get-GPO -Name $GpoName -Domain $Domain
New-Item -ItemType Directory -Path $BackupDirectory -Force | Out-Null
Backup-GPO -Guid $gpo.Id -Domain $Domain -Path $BackupDirectory -Comment 'Avant RMP-PROTO-037' | Out-Null
Write-Host "GPO sauvegardée dans $BackupDirectory"
Set-GPRegistryValue -Guid $gpo.Id -Domain $Domain -Key "HKLM\$polKey" -ValueName $name -Type DWord -Value 1 | Out-Null
Write-Host "$name = 1 écrit dans la GPO « $GpoName » ; appliqué au prochain rafraîchissement (gpupdate /force sur les DC)."
```

</details>

### RMP-PROTO-043

**Contrôleur de domaine hors des sous-réseaux déclarés**

*Domain controller outside any declared subnet*

| | |
|---|---|
| Sévérité | faible |
| Niveau ANSSI | 3 |
| Poids | 2 |
| Statut | stable (révision 1) |
| Collection | `dc_subnets` |
| Sources requises | `ldap`, `ldap_sites` |
| Références | MITRE ATT&CK T1590.004 |

L'adresse IPv4 d'un contrôleur de domaine n'appartient à aucun sous-réseau déclaré dans Sites et services Active Directory. Les clients de ce réseau ne sont rattachés à aucun site : ils peuvent s'authentifier auprès d'un DC quelconque, et les événements qui les concernent se dispersent. Les adresses sont celles que le DNS rend au moment de la collecte.

Condition :

```
!obj.covered
```

**Correction** (effort 1) : Créer le sous-réseau dans Sites et services Active Directory et le rattacher au bon site.

<details><summary>Script PowerShell</summary>

```powershell
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    RMP-PROTO-043 - Liste les sous-réseaux déclarés.
.DESCRIPTION
    Lecture seule : aucun changement.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string] $Server = (Get-ADDomainController -Discover).HostName[0],
    [switch] $Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true; Write-Warning 'Mode simulation : ajoutez -Apply pour appliquer.' }
Get-ADReplicationSubnet -Filter * -Server $Server | Select-Object Name, Site
```

</details>

## Constats d'entreprise (`rempart merge`)

Ils portent sur les approbations entre forêts : hors du score des domaines, mais couverts par `--exceptions` et `--matrix-csv`.

### RMP-ENT-001

**Approbation vers une forêt ou un domaine non audité**

| | |
|---|---|
| Sévérité | moyenne |

Une approbation relie un domaine audité à un partenaire qui n'a pas été collecté : son niveau de sécurité est inconnu.

**Correction** : Collecter le partenaire et relancer « rempart merge », ou supprimer l'approbation si elle n'a plus d'usage.

### RMP-ENT-002

**Approbation vers une forêt nettement moins bien protégée**

| | |
|---|---|
| Sévérité | élevée |

Une forêt approuve une forêt dont le score est inférieur d'au moins 20 points : un compte compromis chez le partenaire peut s'authentifier chez elle.

**Correction** : Corriger d'abord la forêt la plus faible ; en attendant, activer l'authentification sélective et le filtrage des SID.

### RMP-ENT-003

**Principal d'une forêt auditée membre d'un groupe Tier 0 d'une autre forêt**

| | |
|---|---|
| Sévérité | critique |

Un compte ou un groupe d'une forêt est membre d'un groupe Tier 0 d'une autre : la forêt d'origine fait partie du Tier 0 de la seconde.

**Correction** : Retirer le membre externe du groupe Tier 0 et administrer chaque forêt avec ses propres comptes.

### RMP-ENT-004

**Chemin d'une forêt vers le Tier 0 d'une autre**

| | |
|---|---|
| Sévérité | critique |

Un compte d'une forêt atteint le Tier 0 d'une autre qui l'approuve, par les droits ou appartenances que celle-ci donne à un principal de la première.

**Correction** : Retirer le droit ou l'appartenance accordé au principal étranger, ou activer l'authentification sélective sur l'approbation.

### RMP-ENT-005

**Historique des SID accepté depuis une forêt exposée**

| | |
|---|---|
| Sévérité | élevée |
| Références | ANSSI `vuln1_trusts_forest_sidhistory` (related) ; ANSSI `vuln1_trusts_domain_notfiltered` (related) |

Une approbation accepte l'historique des SID d'une forêt où un compte ordinaire atteint le Tier 0.

**Correction** : Activer le filtrage des SID sur l'approbation et fermer les chemins vers le Tier 0 de la forêt partenaire.

