# 01 — Périmètre et domaine

[English](01-scope-and-domain.md)

## Objet

Certnify crée et exploite une PKI privée composée d’une racine autosignée, d’autorités intermédiaires signées par la racine et de certificats d’entité finale signés par les intermédiaires. Son opérateur est un administrateur local ou un processus d’automatisation ayant accès, par le système de fichiers, aux clés et à l’état des AC. L’autorisation découle de cet accès ; il n’existe ni compte applicatif ni rôle.

Le toolkit prend en charge les serveurs TLS, l’authentification client, la signature de code, la signature et le chiffrement S/MIME, le scellement de documents et les certificats adaptés à la signature d’horodatages. Il émet des certificats pour ces usages ; lui-même ne signe ni logiciel ni document, ne chiffre pas de courrier, ne sert pas TLS et n’implémente pas de service d’horodatage.

## Entités du domaine

| Entité | Identité et responsabilités |
| --- | --- |
| Espace de travail | Une racine physique de projet ; contient une autorité racine et zéro, un ou plusieurs répertoires d’intermédiaires |
| Autorité | Paire de clés, certificat d’AC, configuration, base d’émission, prochain numéro de série de certificat, prochain numéro de CRL |
| Type d’intermédiaire (kind) | Catégorie d’émission : `web`, `auth`, `code`, `smime`, `archive`, ou `generic` sans restriction |
| Génération d’autorité | Un certificat d’AC et une clé précis, distincts du nom du répertoire actif |
| Certificat | Numéro de série propre à l’émetteur, sujet, clé publique, intervalle de validité, extensions, signature |
| Demande | Sujet, clé publique et extensions demandées dans une CSR PKCS#10 |
| Enregistrement d’émission | Statut, expiration, données de révocation, numéro de série, localisation du certificat, sujet |
| Profil | Politique d’extensions nommée, appliquée à la signature |
| CRL | Liste de révocation signée appartenant à une seule autorité émettrice, avec dates de mise à jour et numéro de CRL |
| Inventaire | Sélection TSV d’enregistrements d’émission servant d’entrée à un lot |
| Opération en attente | Journal de reprise consignant une émission ou une transition de répertoire incertaine ou inachevée |
| Marqueur de désactivation | Interrupteur de politique locale empêchant l’émission ordinaire depuis un intermédiaire |

Un CN est un attribut du sujet, pas une identité de certificat globalement unique ni un nom de fichier universel. Les noms des nouveaux artefacts suivent la correspondance du chapitre 03. Les numéros de série sont uniques dans la base d’un émetteur, pas dans tout l’espace de travail. Deux intermédiaires peuvent émettre indépendamment le numéro `1000`. Un type détermine le routage et la politique d’émission du toolkit définie au chapitre 04. Tous les profils finaux standard restent présents dans les configurations générées, mais seuls les usages compatibles peuvent être émis avec Certnify. Cela ne limite pas l’utilisation directe d’une clé privée hors du toolkit.

## Modèle d’état

Une autorité est absente, incomplètement initialisée, active, désactivée localement ou représentée par un répertoire historique (legacy). Indépendamment, son certificat d’AC peut être valide, expiré ou révoqué par son parent. Ces dimensions ne doivent pas être confondues en un statut unique.

Une ligne d’émission OpenSSL utilise `V` (enregistrement valide), `R` (révoqué) ou `E` (enregistrement expiré). Une ligne encore marquée `V` peut déjà avoir dépassé sa date de validité jusqu’à l’exécution de la maintenance de la base. La révocation reste une propriété d’un certificat précis, même après l’émission d’un nouveau certificat de même sujet.

La création de la racine est idempotente lorsque le sujet et la clé correspondent. La génération d’un intermédiaire peut ne rien faire, renouveler le certificat ou remplacer la clé. La génération d’un certificat final refuse normalement un CN déjà actif au lieu de renvoyer le certificat antérieur. Le rollover conserve un répertoire entier et crée une nouvelle autorité active ; le renouvellement d’un intermédiaire sur place conserve la même base de certificats finaux. Le rollback change le rôle des répertoires et n’annule pas une révocation.

## Limites opérationnelles

### Propriété exclusive de l’état opérationnel de la PKI

Toute écriture dans l’état opérationnel de la PKI DOIT passer par les opérations
Certnify prises en charge, y compris les sous-processus OpenSSL qu’elles contrôlent.
Cela couvre les clés, les certificats, la configuration installée des autorités, les
index, les compteurs, les CRL, les métadonnées, l’historique, les alias, les verrous et
les journaux de reprise. L’administration directe par OpenSSL, la modification manuelle
de fichiers et les scripts tiers écrivant cet état ne sont pas pris en charge, même
lorsqu’aucune commande du toolkit n’est en cours. Modifier les modèles sources pour de
futures autorités est différent de modifier l’état installé d’une autorité.

Le déploiement DOIT exclure les écrivains externes : les autres comptes et applications
ne doivent pas disposer d’un accès en écriture, et les agents de synchronisation ne
doivent ni restaurer, ni fusionner, ni remplacer des fichiers dans la PKI active. Les
hooks de publication peuvent lire ou exporter les artefacts finaux, mais NE DOIVENT PAS
modifier l’état local de la PKI. Les sauvegardes doivent utiliser une copie hors ligne
cohérente ou un instantané qualifié ; la restauration et la réparation exceptionnelle
exigent une procédure de maintenance hors ligne documentée séparément avant de reprendre
l’utilisation du toolkit. Une telle maintenance n’est pas une interface d’écriture
alternative prise en charge.

Il s’agit d’un contrat d’exploitation obligatoire, pas d’une protection actuellement
imposée à tous les processus. Le toolkit shell hérite des privilèges du compte appelant ;
son verrou ne peut pas exclure un autre processus disposant des mêmes permissions sur le
système de fichiers. L’imposer exige une isolation des accès par le système
d’exploitation, généralement un compte dédié et un point d’entrée contrôlé sans accès
arbitraire en écriture ni au shell. L’absence d’une commande de maintenance prise en
charge appelle une extension explicite du toolkit, pas des modifications manuelles
courantes. Voir le chapitre 08 pour la fiabilité et le chapitre 09 pour les limites
résiduelles.

Aucun des éléments suivants n’est implémenté : planificateur de renouvellement automatique, enrôlement ACME, commande d’enrôlement de CSR externe, répondeur OCSP, installation dans un magasin de confiance, intégration d’une AC publique, interface HSM, gestion de mots de passe de clés chiffrées, export PKCS#12, intégration à la transparence des certificats, dépôt distant ou service de sauvegarde. Les opérations d’AC ordinaires n’installent aucun paquet à l’exécution et n’accèdent pas implicitement au réseau.

La publication n’existe que sous la forme d’une commande shell explicite fournie par l’administrateur pour les artefacts de CRL finale. Le rollover de la racine n’est pas implémenté. La hiérarchie est normalement racine → intermédiaire → certificat final ; les profils d’intermédiaires interdisent les AC subordonnées par `pathlen:0`.

L’implémentation actuelle exige Bash, Make pour sa façade publique, un OpenSSL accepté par le contrôle de version partagé, Python 3.8+ pour les barrières de durabilité et les outils Unix ordinaires de traitement de texte et de fichiers. Les primitives de durabilité prennent en charge macOS et Linux sur un unique système de fichiers local ; la qualification du stockage reste distincte. La portabilité Bash 3.2 est un objectif d’implémentation visible dans le code, pas l’affirmation que chaque commande a été testée sur chaque plateforme.
