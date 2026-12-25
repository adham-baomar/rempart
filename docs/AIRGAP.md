# Rempart en réseau cloisonné (air-gapped)

Rempart est un binaire unique, sans dépendance : règles, schémas et modèles de rapport sont
embarqués. Il n'a besoin d'aucune connexion Internet, ni pour s'installer, ni pour fonctionner.

## 1. Vérifier l'intégrité de l'archive

Les empreintes SHA-256 sont dans `SHA256SUMS`. Elles garantissent que les fichiers n'ont pas été
altérés depuis leur construction ; elles ne remplacent pas une signature. Depuis la machine
connectée, vérifiez d'abord la signature de l'archive (`SHA256SUMS.sig` de la page de la
version, procédure `docs/RELEASE-SIGNING.md` du dépôt).

Windows (PowerShell) :

```
Get-FileHash .\rempart.exe -Algorithm SHA256
Get-Content .\SHA256SUMS
```

Linux :

```
sha256sum -c SHA256SUMS
```

## 2. Ce que fait l'outil

- **Collecte** (`rempart collect`) : lecture seule de l'annuaire (LDAP/LDAPS), du registre distant
  des contrôleurs de domaine et des autorités, de SYSVOL (SMB) et de points PKI (HTTP). Aucune
  écriture dans l'annuaire. Aucune sonde active n'est émise sans `--probe`. La sonde de coercition (`--probe rpc`) ne fait que lier
  l'interface RPC. La lecture des SACL (`--collect-sacl`) exige `SeSecurityPrivilege`.
- **Analyse** (`rempart analyze`, `diff`, `merge`) : travaille uniquement sur les fichiers
  JSON ; elle peut s'exécuter sur une machine sans accès au domaine.
- Aucune donnée n'est envoyée ailleurs : l'outil n'ouvre de connexion que vers les serveurs
  que vous désignez pour la collecte.

## 3. Déroulement conseillé

1. Sur le poste d'administration du domaine : `rempart collect --forest --auth sspi --domain <domaine>`.
2. Copier le fichier `rempart-foret-<domaine>-*.json` sur la machine d'analyse (il décrit les
   faiblesses du domaine : le traiter comme confidentiel, réservé au compte courant). Pour le chiffrer : créer
   la clé sur la machine d'analyse (`rempart keygen`), copier seulement `rempart-cle.txt.pub` sur le
   poste de collecte, ajouter `--encrypt-to rempart-cle.txt.pub` à `collect` puis
   `--identity rempart-cle.txt` à `analyze`, `inspect` et `merge`.
3. `rempart analyze <fichier> --emergency-account <compte> --html rapport.html -o rapport.json`.
4. Plusieurs forêts : une collecte par forêt, puis `rempart merge foret1.json foret2.json --html entreprise.html`.
5. Suivi dans le temps : `rempart analyze … --baseline ancien-rapport.json`, ou `rempart diff`.
6. Avant de corriger : `rempart simulate <fichier> --suggest 5` classe les coupures (ajouter
   `--domain <domaine>` sur une collecte de forêt). Rien n'est modifié dans l'annuaire.
7. Preuve pour l'homologation : `rempart keygen --sign` une fois, puis `rempart sign` sur la
   collecte et les rapports, et `rempart verify` par le destinataire (README, « Signer les preuves »).
8. Après correction : `rempart export <fichier> --pester chemins.Tests.ps1` avant, puis
   `Invoke-Pester` après ; `--graph` et `--sigma` pour la présentation et la surveillance.
9. Date opposable : `rempart timestamp request`, puis `verify` avec la réponse de votre
   autorité de temps. Seule l'empreinte du fichier lui est transmise.
10. Entra ID : le script de `rempart entra script` s'exécute sur un poste connecté ; son
    export JSON (confidentiel) est rapporté sur la machine d'analyse.

## 4. Contenu de l'archive

| Fichier | Rôle |
|---|---|
| `rempart.exe`, `rempart-linux-amd64` | binaires (CGO désactivé) |
| `SHA256SUMS` | empreintes de tous les fichiers de l'archive |
| `README.md` | documentation complète |
| `QUICKSTART.md` | guide de prise en main |
| `RULES.md` | catalogue des règles |
| `exceptions.example.yaml` | modèle de fichier d'exceptions (acceptation de risque) |
| `schemas/` | schémas JSON des règles et des rapports |
| `demo/` | deux collectes factices pour essayer `rempart merge` |
| `sbom/` | nomenclature logicielle (CycloneDX) des deux binaires, pour le suivi des vulnérabilités |
| `CHANGELOG.md`, `CONTRIBUTING.md`, `LICENSE`, `SECURITY.md` | historique, contribution, licence, signalement de vulnérabilité |
