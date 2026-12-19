# Scripts Shell

[English](shell-en.md)

Les commandes qui modifient la PKI exigent Python 3.8+ via `pki-durable.sh` et
`pki-durable.py`. Ces composants rendent durables l’intention et le résultat local,
et bloquent après une coupure incertaine ; voir le [guide de reprise](recovery-fr.md).
Les barrières Linux et macOS sont prises en charge ; les coupures matérielles
réelles restent à qualifier.

Ce document récapitule les scripts du répertoire `bin/`, leur rôle principal et leurs dépendances les plus visibles.

Voir aussi `profiles-fr.md` pour la référence des profils OpenSSL utilisés par ces scripts.

## Vue d'ensemble

| Script | Description | Dépendances principales |
| --- | --- | --- |
| `bin/pki-env.sh` | Bibliothèque shell partagée du projet : helpers de log, validation, verrous, résolution `INT_DIR`/`KIND`, contrôles OpenSSL, génération de métadonnées et fonctions utilitaires communes. | `openssl`, `awk`, `sed`, `grep`, `mktemp`, `install`, `date`, `tr`, `wc`, shell Bash |
| `bin/gen-root.sh` | Crée ou valide l'autorité racine, son arborescence, sa clé privée, son certificat et ses métadonnées. | `bin/pki-env.sh`, `openssl`, `awk`, `sed`, `mktemp`, `date` |
| `bin/gen-intm.sh` | Génère ou réémet une AC intermédiaire (`intm-<kind>-ca`), avec gestion de rotation de clé, chaîne, métadonnées et garde-fous de réémission. | `bin/pki-env.sh`, `openssl`, `awk`, `sed`, `mktemp`, `install`, `cp`, `mv`, `rm`, `date` |
| `bin/gen-leaf.sh` | Script cœur pour émettre les certificats finaux (`server`, `user`, `dev`, `email`, `doc`) avec SAN, profils OpenSSL, rotation de clé et contrôles d'état de l'intermédiaire. | `bin/pki-env.sh`, `openssl`, `awk`, `sed`, `grep`, `mktemp`, `install`, `cp`, `mv`, `rm`, `date` |
| `bin/gen-server.sh` | Wrapper pour émettre un certificat serveur en déléguant à `gen-leaf.sh` avec `ACTION=server`. | `bin/pki-env.sh`, `bin/gen-leaf.sh` |
| `bin/gen-user.sh` | Wrapper pour émettre un certificat utilisateur/client en déléguant à `gen-leaf.sh` avec `ACTION=user`. | `bin/pki-env.sh`, `bin/gen-leaf.sh` |
| `bin/gen-code.sh` | Wrapper pour émettre un certificat de signature de code en déléguant à `gen-leaf.sh` avec `ACTION=dev`. | `bin/pki-env.sh`, `bin/gen-leaf.sh` |
| `bin/gen-email.sh` | Wrapper pour émettre un certificat S/MIME en déléguant à `gen-leaf.sh` avec `ACTION=email`. | `bin/pki-env.sh`, `bin/gen-leaf.sh` |
| `bin/gen-archive.sh` | Wrapper pour émettre un certificat d'archivage/document en déléguant à `gen-leaf.sh` avec `ACTION=doc`. | `bin/pki-env.sh`, `bin/gen-leaf.sh` |
| `bin/verify.sh` | Vérifie un certificat leaf contre la racine et un intermédiaire, avec option de contrôle CRL et différents modes de sortie. | `bin/pki-env.sh`, `openssl`, `awk`, `grep`, `sed` |
| `bin/revoke-leaf.sh` | Révoque un certificat final unique à partir d'un `FILE`, d'un `SERIAL` ou d'un `CN`, puis regénère la CRL intermédiaire si demandé. | `bin/pki-env.sh`, `openssl`, `awk`, `grep`, `sed`, `mktemp`, `install`, `rm` |
| `bin/revoke-intm.sh` | Révoque une AC intermédiaire dans la base de la racine, pose un flag `.disabled` et peut republier la CRL racine. | `bin/pki-env.sh`, `openssl`, `awk`, `grep`, `mktemp`, `install`, `rm` |
| `bin/revoke-intm-and-leafs.sh` | Révoque une AC intermédiaire puis révoque en lot les certificats finaux sélectionnés dans son historique, avec mise à jour optionnelle des CRL racine et intermédiaire. | `bin/pki-env.sh`, `openssl`, `awk`, `grep`, `mktemp`, `install`, `rm` |
| `bin/intm-rollover.sh` | Effectue un rollover d'intermédiaire sans symlink : archive l'ancien dossier actif, recrée un nouvel intermédiaire actif et génère sa chaîne. | `bin/pki-env.sh`, `openssl`, `mv`, `cat`, `date` |
| `bin/intm-rollback-to-legacy.sh` | Restaure un intermédiaire `legacy` comme intermédiaire actif et sauvegarde au passage l'actif courant avant rollback. | `bin/pki-env.sh`, `mv`, `cat`, `sort`, `head`, `sed`, `date` |
| `bin/list-leafs-by-issuer.sh` | Extrait depuis `index.txt` la liste des leafs émis par un intermédiaire actif ou `legacy`, et produit un TSV exploitable pour une réémission batch. | `bin/pki-env.sh`, `awk`, `sort`, `head`, `sed`, `grep`, `mkdir` |
| `bin/intm-reissue-leafs.sh` | Réémet en lot les leafs listés dans un fichier TSV, en appelant automatiquement les wrappers adaptés selon le `KIND`. | `bin/pki-env.sh`, `bash`, `sort`, `head`, wrappers `gen-*` |
| `bin/recovery.sh` | Affiche les opérations en attente et enregistre un examen manuel terminé. | Bash, outils de fichiers |
| `bin/crl.sh` | Opérations CRL racine, courantes ou historiques sous verrou. | OpenSSL, fonctions partagées |
| `bin/intm-publish-final-crl.sh` | Génère une CRL finale d'intermédiaire, produit PEM/DER/empreintes SHA256 et peut publier les artefacts via une commande externe. | `bin/pki-env.sh`, `openssl`, `sed`, `awk`, `date`, `ln`, `bash` |

## Notes

- Les scripts `gen-server.sh`, `gen-user.sh`, `gen-code.sh`, `gen-email.sh` et `gen-archive.sh` sont des wrappers légers autour de `gen-leaf.sh`.
- Presque tous les scripts s'appuient sur `bin/pki-env.sh`, qui joue le rôle de socle commun du toolkit.
- La dépendance externe structurante du projet est `OpenSSL` (versions stables 1.1.1, 3.x ou 4.1.x ; LibreSSL et les autres familles sont refusés par `pki-env.sh`). L’admission est distincte de la qualification ; voir le [chapitre 09](../09-compatibility-and-limitations-fr.md#prise-en-charge-dopenssl-et-preuves).
- Les dépendances listées ici sont les principales dépendances visibles dans les scripts ; elles ne prétendent pas être une matrice exhaustive commande par commande.

Voir les [commandes et valeurs par défaut](../02-commands-and-configuration-fr.md) et le [guide de reprise](recovery-fr.md).

## Contrôles ajoutés après audit

`pki-input.sh` valide les options scalaires avant mutation. `pki-state.sh` refuse
un état existant incomplet sans recréer les bases ou compteurs. `pki-policy.sh`
contrôle la force des clés générées/réutilisées et compare les SAN prévus et émis
avec `pki-san-output.awk`. La validation UTF-8 exige `iconv` ; les ensembles de SAN
utilisent `sort`. Leur compilation préalable emploie des CSR et une clé temporaire,
jamais une clé d’autorité.

## Opérations courantes renforcées

- `make clean` affiche un aperçu. `CLEAN_APPLY=1` applique la suppression après
  examen des chemins et sauvegarde si nécessaire ; clés et historiques sont
  inclus. Un candidat symbolique ou une autorité reconnue incomplète bloque le plan.
- L’émission refuse les émetteurs invalides et les durées DAYS dépassant la chaîne.
  Le message précise le maximum permis. Aucun certificat existant n’est modifié.
  `pki-validity.sh` et `pki-time.awk` assurent ce contrôle avant mutation.
- Exemple strict, sur une seule ligne : `make verify KIND=web CN=app.example.test
  VERIFY_MODE=strict VERIFY_DNS=app.example.test VERIFY_PURPOSE=sslserver`.
  Ce mode exige le SAN attendu, l’usage et les CRL locales de toute la chaîne.
  VERIFY_IP et VERIFY_EMAIL permettent les autres types d’identité.
- `make crl-all CRL_HISTORY=1` renouvelle les CRL de la racine et des émetteurs
  courants/historiques découverts. Pour un chemin personnalisé, utiliser sur une
  ligne `make crl INT_DIR=pki-data/custom CRL_HISTORY=1`. Les anciennes clés doivent
  être conservées. Il n’y a ni récupération de clés ni publication distante.
- Le batch conserve par défaut le sujet, les SAN, le profil et les paramètres
  cryptographiques depuis les certificats sources et profils archivés. Le mode
  historique exige `REISSUE_MODE=cn-only` ; il annonce la perte d’informations.
  Voir le chapitre 07 pour le précontrôle et les sources requises.

`pki-clean.sh` contrôle le nettoyage ; `pki-crl-history.sh` prépare les CRL à
renouveler. Leur remplacement est individuel : un échec tardif peut laisser des
renouvellements déjà acquis. Voir les chapitres 02, 05 et 06 pour les contrats.

La vérification accepte aussi VERIFY_URI (SAN URI exact), VERIFY_SUBJECT (sujet
RFC2253 complet sans `subject=`) et VERIFY_ATTIME (secondes Unix positives ou nulles).
Le sujet explicite permet le mode strict sans SAN. La date choisie vaut pour les
certificats et les CRL ; les CRL conservées doivent couvrir cette date.
