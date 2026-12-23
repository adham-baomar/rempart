<!-- SECURITY.md -->
# Politique de sécurité

## Versions prises en charge

Seule la dernière version publiée reçoit des correctifs de sécurité.

## Signaler une vulnérabilité

Ne publiez jamais une vulnérabilité dans une issue, même dans un dépôt privé.

Le dépôt est privé : signalez la vulnérabilité directement au mainteneur, par un
canal privé convenu au préalable, et non dans une issue. Indiquez la version
(`rempart version`), le système, les étapes pour reproduire et l'impact. N'envoyez pas de
snapshot ou de rapport réel : ils décrivent votre domaine. Préparez un exemple minimal ou
anonymisé.

Nous accusons réception sous 7 jours et visons un correctif sous 90 jours, publié avec un
avis de sécurité qui vous crédite si vous le souhaitez.

## Périmètre

Entrent dans le périmètre, par exemple :

- une action de Rempart qui modifie l'annuaire, SYSVOL ou le registre d'une autorité ;
- un secret (mot de passe, empreinte NT, ticket) écrit dans un snapshot, un rapport ou un
  journal ;
- un snapshot ou un rapport malveillant qui provoque l'exécution de code ou de script dans
  le rapport HTML, ou un plantage de `analyze`, `diff` ou `inspect` ;
- un script de correction qui modifie quelque chose sans `-Apply`, ou sans sauvegarde
  préalable ;
- un défaut de vérification TLS ou de channel binding.

Hors périmètre : les vulnérabilités d'Active Directory ou d'AD CS que Rempart détecte, et
l'usage de `--insecure-skip-verify`, qui désactive volontairement la vérification.

## Bonnes pratiques

- Vérifiez la signature de `SHA256SUMS` puis l'empreinte du binaire
  (voir `docs/RELEASE-SIGNING.md`).
- Conservez snapshots et rapports comme des documents confidentiels.
- Relisez chaque script de correction et lancez-le d'abord sans `-Apply`.
