# 09 — Compatibilité et limites

[English](09-compatibility-and-limitations.md)

## Compatibilité exigée

Conserver la couverture des opérations, le routage et les défauts explicites, les profils et la
criticité des extensions, les contrôles de réutilisation et de rotation des clés, l’ordre des chaînes,
les contrôles CRL stricts demandés, l’unicité des numéros de série par émetteur, le traitement exact des
ambiguïtés de CN et les résultats d’échec. Les formats interopérables sont définis au chapitre 03. Le
stockage interne ou le langage ne peut changer qu’avec un comportement explicite d’import et d’export ;
les noms de fichiers ne sont pas des identités.

| Entrée ou état | Traitement requis |
| --- | --- |
| Noms de fichiers CN bruts existants | Les préserver à l’import et à la recherche ; utiliser des noms sûrs mis en correspondance pour les nouveaux artefacts |
| Configuration existante complète sans version | Valider les sections et chemins requis ; conserver la politique de l’opérateur |
| Fragments de profils sources modifiés | N’affecter que les nouvelles configurations ; changer une politique installée exige une opération prise en charge du toolkit ou une maintenance hors ligne documentée séparément selon le chapitre 01, jamais des modifications directes courantes |
| Ancien meta ou ancienne chaîne en fichier ordinaire | Normaliser les fichiers associés sans inventer de nouvel émetteur ni perdre le matériel d’origine |
| Générations d’émetteur archivées | Préserver la liaison du certificat final au certificat et à la clé réellement émetteurs |
| Historique manquant ou ambigu, ou chemins absolus de configuration obsolètes | Refuser ; exiger une réconciliation ou une nouvelle liaison explicite |
| Numéro hexadécimal grand ou à zéros initiaux | Préserver l’identité numérique dans la plage contrôlée de 64 bits non signés ; ne jamais abaisser les compteurs |
| CHAIN non vide | Refuser ; aucun remplacement arbitraire de chaîne de confiance |
| CN ambigu | Indiquer les candidats ; exiger une sélection explicite par SERIAL/FILE lorsqu’elle est prise en charge |
| Liste SAN explicite | Supprimer le SAN implicite tiré du CN ; refuser une syntaxe non prise en charge plutôt que l’abandonner |
| Émission ou déplacement de répertoire en échec | Ne reprendre qu’un plan d’installation complet et vérifié ; sinon, préserver les preuves pour revue manuelle |
| Publication de CRL en échec | Préserver la CRL locale validée ; ne reprendre avec FINAL_CRL que si l’état local de reprise concorde ; sinon générer une nouvelle CRL ; conserver les résultats par artefact |
| Réémission à quatre colonnes | La migration avec préservation, par défaut, exige le certificat source et le profil archivé ; un `REISSUE_MODE=cn-only` explicite permet une perte examinée |

## Exclusions délibérées

Ne sont pas implémentés : le rollover de la racine, la réconciliation arbitraire après arrêt brutal, le
déplacement d’un espace de travail en service ou concurrent, et la migration par lot sans perte de toute
la politique. La levée individuelle de certificateHold, la reprise d’installation vérifiée et la nouvelle
liaison explicite hors ligne d’un espace de travail sont prises en charge avec les gardes des chapitres
02, 06 et 08. Une CRL finale est indicative, pas un retrait persistant. Ce sont des limites de périmètre,
pas une liste de corrections inachevées.

Il n’existe ni transaction atomique multifichier, ni qualification par coupure matérielle, ni
verrouillage distribué, ni qualification de systèmes de fichiers réseau, ni protection contre des
écrivains externes concurrents. Des barrières de persistance contrôlées et une barrière durable de
commande interrompue sont implémentées comme décrit au chapitre 08. Les écritures externes sont interdites
par le contrat d’exploitation du chapitre 01, qu’elles soient concurrentes ou hors ligne ; leur exclusion
repose sur l’isolation du déploiement et n’est pas garantie par le code shell actuel. La durabilité exige
désormais Python 3.8+ sous Linux ou macOS et un unique système de fichiers local respectant les barrières
de persistance. Les autres plateformes sont refusées ; le comportement réel lors d’une coupure exige
toujours une qualification. Les commandes de publication sont du code d’opérateur privilégié ; un code de
sortie nul n’est pas une livraison distante vérifiée indépendamment. Une publication répétée doit être
sans danger pour la commande choisie. Les permissions en lecture seule n’établissent ni immuabilité ni
preuve d’altération.

Le type des options scalaires partagées est contrôlé avant toute mutation ; les fragments de configuration
restent des entrées d’opérateur de confiance. La validation DN/SAN est le sous-ensemble borné du chapitre
04, pas une normalisation Unicode, une syntaxe complète d’adresse ou d’URI, ni une preuve de propriété du
domaine. Une validité demandée excessive est refusée par rapport à la chaîne complète ; elle n’est pas
plafonnée silencieusement. Des contrôles explicites d’identité et d’usage applicatif et un mode de
vérification stricte sont disponibles ; la vérification par défaut reste limitée à la chaîne. Les points
d’accès de CRL ne sont ni intégrés ni téléchargés automatiquement. Les autres services hors périmètre sont
listés au chapitre 01.

## Qualification et limites de sécurité

L’acceptation fonctionnelle complète actuelle a réussi avec OpenSSL 4.1.0 sous macOS 26.7.1 x86_64,
Bash 3.2.57, GNU Make 3.81 et Python 3.15.2 : 162 méthodes des suites numérotées (stages 0 à 14) et smoke.
Voir le [tableau de support](#prise-en-charge-dopenssl-et-preuves) pour la distinction entre acceptation
complète et contrôles ciblés de backends.

La qualification complète historique utilisait macOS avec Bash 3.2.57, GNU Make 3.81, OpenSSL 3.6.4 et
Python 3.14.7. Le contrôle d’exécutable accepte OpenSSL stable 1.1.1/3.x/4.1.x et refuse LibreSSL et les
autres familles de versions ; l’acceptation n’est ni un test ni une affirmation sur le support d’un éditeur.
La [matrice de backends](../test/README.md#openssl-backend-matrix) facultative soumet des identités
d’exécutables réelles aux contrats d’ASN.1, de métadonnées de clés, de CRL, de dates et de vérification
stricte, la migration avec préservation étant sélectionnée sur les backends 3.x et 4.1.x admis. Les alias
d’un même exécutable installé ne qualifient pas des versions supplémentaires. Les résultats actuels et les
combinaisons non testées sont consignés dans le
[tableau de support](#prise-en-charge-dopenssl-et-preuves) et au
[chapitre 10](10-acceptance-and-traceability-fr.md#tranche-4-de-qualification-openssl-41-2026-10-28). Les
autres versions de backend, Linux ou un Bash plus récent, les véritables systèmes de publication distants
et les systèmes de fichiers réseau nécessitent encore leur propre qualification.

Les clés sont des fichiers non chiffrés sous des permissions restrictives. Utiliser les emplacements de
données documentés ou ajouter des exclusions explicites pour les emplacements personnalisés avant la
génération. Les règles d’exclusion Git ne retirent pas les secrets déjà suivis et ne constituent pas un
audit de l’historique. Les paquets sources utilisent un manifeste explicite et ne copient jamais l’état
opérationnel de la PKI.

## Admission du backend OpenSSL

L’initialisation partagée accepte les versions stables `1.1.1` (avec lettres de correctif minuscules
facultatives), `3.MINOR.PATCH` et `4.1.PATCH`, où MINOR/PATCH sont des chiffres décimaux non vides. OpenSSL
4.0, 4.2 et les familles majeures inconnues sont refusés. Les versions préliminaires ou de développement et
les suffixes d’éditeur accolés (`-beta`, `-dev`, `+vendor`, etc.) sont refusés. Aucune acceptation
automatique d’une future version majeure n’est impliquée.

`openssl version` doit réussir et renvoyer une bannière standard complète `OpenSSL VERSION`, suivie
facultativement d’une date de version et d’un champ `(Library: OpenSSL VERSION [date])`. La version de
bibliothèque, si elle est présente, doit correspondre exactement à celle de l’exécutable. Les champs de date
ont une syntaxe jour/mois/année ; ce sont des métadonnées, pas un contrôle d’authenticité de version ni de
validité du calendrier. Les bannières incluses dans un autre texte, les lignes supplémentaires, les
annotations arbitraires d’éditeur et les sorties mal formées sont refusées. Le saut de ligne final normal de
la commande est ignoré. C’est une politique d’identité et d’admission de l’exécutable, pas une vérification
de la provenance du binaire.

Make et les scripts directs utilisent tous deux ce contrôle avant l’admission opérationnelle. Accepter un
backend ne contourne jamais le verrou de l’espace de travail, le journal de reprise en attente ni la barrière
d’opération durable. Les identités refusées et les commandes de version en échec ou absentes doivent laisser
inchangé l’état des environnements de test, y compris dans des contextes shell neutralisant errexit.

L’admission et la qualification ont des périmètres distincts, consignés dans le
[tableau de support](#prise-en-charge-dopenssl-et-preuves). La matrice de backends sélectionne sept méthodes
classiques pour les versions 3.x et 4.1.x admises, migration avec préservation comprise ; 1.1.1 conserve six
méthodes communes et un enregistrement explicite de migration non applicable. Le parcours par défaut
ML-DSA-65 et chaque algorithme post-quantique facultatif forment des groupes distincts, sélectionnés d’après
une capacité observée ; une capacité absente est enregistrée comme non applicable, pas comme réussie. Le
benchmark utilise le même sélecteur de fonctionnalités après une admission d’exécution sans mutation dans un
paquet source jetable. Aucun des deux outils ne traite la sélection par version comme une preuve du
comportement d’une fonctionnalité. Le contrôle préalable réel de migration et la politique cryptographique
restent inchangés. Voir les
[preuves de la tranche 1](10-acceptance-and-traceability-fr.md#tranche-1-dadmission-openssl-41-2026-10-27) et les
[preuves de la tranche 2](10-acceptance-and-traceability-fr.md#tranche-2-doutillage-openssl-41-2026-10-27).

La [suite de transitions entre backends](../test/README.md#openssl-backend-transitions) facultative contrôle
des installations réelles 3.x/4.1.x sélectionnées sur des PKI jetables. Le changement de backend doit préserver
la progression des numéros propres à chaque émetteur, le matériel d’identité existant et les générations
conservées ; revenir à l’exécutable précédent n’annule ni émission, ni révocation, ni rollover validés. La
reprise d’installation vérifiée doit utiliser les artefacts enregistrés et conserver les compteurs, sans jamais
signer à nouveau. Un changement de backend ne permet pas de contourner une reprise en attente, de retirer des
barrières ni d’affaiblir la vérification stricte. Les preuves obtenues pour une paire testée ne qualifient pas
toutes les compilations, les politiques importées ou les opérations arbitrairement interrompues. Voir les
[résultats de la tranche 3](10-acceptance-and-traceability-fr.md#tranche-3-de-transitions-openssl-41-2026-10-28).

## Prise en charge d’OpenSSL et preuves

L’admission s’applique aux familles de versions stables ci-dessous. La disponibilité des fonctionnalités dépend
toujours du contrôle préalable réel des capacités et de la politique cryptographique configurée. La
qualification ne s’applique qu’aux compilations et à l’environnement exacts testés, pas à toute version admise
par le contrôle.

| Backend | Admission | Fonctionnalités disponibles | Compatibilité ciblée | Suites numérotées complètes et smoke |
| --- | --- | --- | --- | --- |
| OpenSSL 4.1.0 | Accepté | Opérations principales et migration avec préservation | Tranche 3 : matrice réelle 7/7 et deux méthodes de transition avec 3.5.9 | 162/162 méthodes (stages 0 à 14) et smoke réussis sous macOS 26.7.1 x86_64 / Python 3.15.2 |
| Autres 4.1.x stables | Accepté | Même sélection de fonctionnalités ; contrôle préalable réel requis | Aucun autre correctif ou compilation testé | Non qualifié |
| OpenSSL 3.x stable | Accepté | Opérations principales et migration avec préservation | 3.5.9 : matrice 7/7, stage 2 complet 17/17 et transitions entre backends | Aucune exécution complète actuelle en 3.x ; les preuves historiques 3.6.4 relèvent de leur instantané de sources et d’environnement consigné |
| OpenSSL 1.1.1 stable | Accepté | Opérations principales ; migration avec préservation et son benchmark indisponibles | 1.1.1w : matrice commune 6/6 | Aucune qualification complète par les suites actuelles |
| LibreSSL, 4.0, 4.2, familles inconnues et identités mal formées ou préliminaires | Refusé | Aucune | LibreSSL 3.3.6 réel refusé par Make et les scripts directs ; autres identités non prises en charge testées avec des réponses synthétiques en stage 2 | Sans objet |

Voir le [relevé d’acceptation daté](10-acceptance-and-traceability-fr.md#tranche-4-de-qualification-openssl-41-2026-10-28)
pour les commandes, les nombres et les identités de compilation. Les résultats de transition 3.5.9/4.1.0 sont
[consignés séparément](10-acceptance-and-traceability-fr.md#tranche-3-de-transitions-openssl-41-2026-10-28). Ces
résultats ne qualifient ni Linux, ni d’autres architectures, ni des fournisseurs non standard ou FIPS, ni des
systèmes de fichiers réseau, ni une coupure réelle, ni une véritable publication distante.
