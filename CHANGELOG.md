# Journal des modifications

Format inspiré de [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) ; versions
selon [SemVer](https://semver.org/lang/fr/).

## [Non publié]

### Ajouté

- **Export CSV des défauts** : `rempart analyze --csv defauts.csv` (ou `--format csv`), une
  ligne par objet en défaut avec règle, sévérité, objet, DN, Tier 0, message, correction,
  références ANSSI et MITRE, et l'empreinte SARIF pour suivre un constat d'un audit à
  l'autre. Séparateur `;` et BOM UTF-8 par défaut (Excel en français) ; `--csv-delimiter`
  (`;`, `,`, `tab`) et `--csv-no-bom`. Les cellules commençant par `=`, `+`, `-` ou `@`
  sont neutralisées (injection de formules).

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

[1.1.0]: https://github.com/adham75/rempart/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/adham75/rempart/releases/tag/v1.0.0
