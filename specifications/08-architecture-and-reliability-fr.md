# 08 — Architecture et fiabilité

[English](08-architecture-and-reliability.md)

## Contrats de composants suggérés

Ces interfaces décrivent une architecture de remplacement ; ce ne sont pas des API publiques existantes.

| Composant | Responsabilités et contrat |
| --- | --- |
| Adaptateur de commande | Analyser l’opération et ses options ; distinguer les valeurs omises, vides et explicitement fixées ; traduire les défauts historiques |
| Résolveur d’espace de travail | Canonicaliser le confinement, identifier les répertoires et générations d’autorités, résoudre les chemins relatifs d’artefacts |
| Moteur de politique | Validation du sujet et des SAN, sélection de profil, règles de doublons, décisions de réutilisation ou rotation de clé |
| Fournisseur cryptographique | Générer et inspecter les clés, créer les demandes, signer, analyser et vérifier certificats et CRL ; aucune décision sur les chemins métier |
| Dépôt d’autorité | Enregistrements d’émission, compteurs, état désactivé, métadonnées, liaisons historiques aux générations |
| Magasin d’artefacts | Fichiers temporaires restrictifs, installation durable, sauvegardes, ordre des chaînes, liens symboliques lorsqu’ils sont pris en charge |
| Service d’émission | Parcours racine, intermédiaire et certificat final, et postconditions |
| Service de révocation | Transitions de base unitaires ou en masse et actualisation des CRL |
| Service de cycle de vie | Rollover et rollback avec journal de reprise |
| Exécuteur de lots | Sélection déterministe d’inventaire, résultats par élément, planification en aperçu |
| Adaptateur de publication | Destination ou commande explicitement configurée, résultat par artefact, limite de nouvelle tentative |

Les types centraux suggérés sont AuthorityId, AuthorityGenerationId, CertificateId(issuerGeneration, serial), DistinguishedName, SubjectAlternativeNames, KeySpec, CertificateProfile, ValidityRequest, RevocationReason, IssuanceResult, VerificationResult et BatchResult. Les chemins localisent des artefacts ; ce ne sont pas des identités cryptographiques. Les numéros de série ne doivent pas être représentés par des nombres à virgule flottante.

Chaque service effectuant des mutations devrait accepter une référence d’autorité résolue et une demande immuable, valider les préconditions, réserver ou mettre à jour l’état de l’émetteur de manière sérialisée, installer les artefacts, puis renvoyer l’état validé et les résultats des traitements ultérieurs. Aucune fonction auxiliaire ne devrait déduire un autre espace de travail après le début d’une transaction.

## Verrou de transaction

Le contrat d’exploitation du chapitre 01 imposant un écrivain exclusif est obligatoire. Le
verrou sérialise les opérations prises en charge par le toolkit ; il n’impose pas ce contrat
aux processus disposant d’un accès direct en écriture. Des contrôles de permissions ou une
détection de changements ne suffisent pas à établir une propriété exclusive. L’isolation du
déploiement doit aussi couvrir les hooks de publication, les outils de synchronisation et le
compte appelant.

Chaque transaction d’AC de bas niveau, lecteurs ordinaires compris, utilise le
`.locks/root-ca.lock` de l’espace de travail physique. Un unique verrou à gros grain sérialise
délibérément les autorités, la révocation par la racine, les mises à jour de CRL et les
transitions de répertoires. Les alias partagent ce verrou. Le rollover appelle le générateur
ordinaire dans le même shell en le conservant. La réémission par lot libère son verrou de
contrôle préalable avant les commandes enfants et fixe l’identité attendue du certificat de
l’émetteur ; un émetteur modifié interrompt l’émission enfant. Le lot dans son ensemble n’est pas
atomique. La planification DRY_RUN prise en charge est une vue indicative en lecture seule et
sans verrou, définie au chapitre 06.

`LOCK_TIMEOUT` est un nombre entier de secondes (30 par défaut). Une sortie normale et les
signaux INT/TERM traités libèrent le verrou. Si le `pid` du propriétaire ne peut pas être écrit
dans un verrou que la commande vient de créer, elle retire ce verrou et échoue avant toute
mutation. Les verrous laissés par un arrêt brutal ne sont jamais repris sur la base de
l’existence ou de l’âge d’un PID. À l’expiration du délai, inspecter le `pid` du verrou et
établir qu’aucune opération ne le possède encore avant de le retirer manuellement. Il n’y a
aucune garantie de verrou distribué ni de protection contre un écrivain externe hostile. Les
hooks de publication s’exécutent sous verrou ; ils ne doivent pas appeler récursivement des
transactions du toolkit.

## Contrat d’initialisation et de propriété du shell

`bin/pki-env.sh` est l’unique point d’entrée d’initialisation. Son premier chargement établit le
`ROOT_DIR` physique, le `PKI_CALL_DIR` initial, un umask privé, l’admission du backend et les
définitions des fonctions auxiliaires. L’ordre de chargement est : état, CRL, politique,
reprise, durabilité, resume, hold, validité, puis fonctions d’entrée et validation des entrées
publiques. Le chargeur ordonné refuse explicitement les fichiers auxiliaires absents ou
illisibles avant de les sourcer : Bash 3.2 pourrait sinon exposer un statut nul à un trap EXIT
après l’échec d’un source. Les fichiers auxiliaires se limitent à déclarer des fonctions et à
initialiser l’état interne. Le corps des fonctions peut faire référence à des fonctions
chargées plus tard, mais aucune transaction ne peut commencer avant la réussite de toute
l’initialisation et de la validation. Les fichiers auxiliaires ne doivent pas être sourcés
individuellement.

Une déclaration finale en lecture seule et non exportée, `__CERTNIFY_ENV_READY=1`, marque la fin
de l’initialisation. Un nouveau source dans le shell propriétaire rend la main sans
réinitialiser l’état, les défauts ni les traps. Une valeur d’environnement ordinaire ne porte pas
l’attribut de lecture seule, et une fonction `pki_begin` préexistante ne prouve pas que
l’initialisation est achevée. Un nouveau processus Bash initialise sa propre propriété, même si
des valeurs de variables internes ou des fonctions ont été exportées par son appelant. Ce
marqueur est une garde de maintenance interne, pas une protection contre du code s’exécutant dans
le shell.

| État | Propriétaire et signification |
| --- | --- |
| `ROOT_DIR`, `PKI_CALL_DIR` | Initialisation : espace de travail physique et répertoire d’appel d’origine ; ne pas les changer pendant une transaction |
| `__CERTNIFY_LOCK_DIRS` | Fonctions de verrou : verrous réellement acquis par ce shell ; jamais reconstruits à partir de l’environnement |
| `PKI_RECOVERY_OWNED`, `PKI_OPERATION_COMPLETE` | Fonctions de reprise : journal en attente détenu et autorisation de le retirer lors d’une sortie réussie |
| `PKI_DURABLE_OWNED` | Fonctions de durabilité : identité de la barrière courante, effacée seulement après un finish réussi |
| `PKI_DURABLE_KEEP`, `PKI_DURABLE_COMPLETED` | Fonctions de durabilité et de sortie : conserver une barrière interrompue ; accuser réception d’une persistance locale achevée |

| Fonction | Entrées, effets et obligations de l’appelant |
| --- | --- |
| `pki_begin [read\|write]` | Contexte entièrement initialisé ; write par défaut. Passe le répertoire courant à `ROOT_DIR`, acquiert ou réutilise le verrou de l’espace de travail, contrôle l’admission de la reprise et de la barrière, et ouvre ou réutilise une barrière d’écriture si demandé. Réinstalle les traps EXIT/INT/TERM même en réentrée. Installer ensuite le nettoyage propre à la commande. |
| `recovery_start operation...` | Transaction admise ; crée un journal détenu ou ajoute une note d’opération imbriquée sans remplacer l’identité externe. `recovery_complete` marque l’achèvement ; elle ne libère rien. |
| `durability_begin`, `durability_finish` | Appelées sous le verrou détenu. Begin réutilise la barrière de ce shell ; finish rend l’état persistant et efface la propriété, sauf si KEEP impose la conservation. Les échecs se propagent ; ne jamais déduire un succès d’une copie locale effacée dans un sous-shell. |
| `release_locks` | Achève la durabilité avant de libérer les verrous détenus. Un échec de barrière empêche la libération. Les appelants doivent propager l’échec. |
| `pki_exit status` | Gestionnaire terminal. Préserve les journaux incertains et les barrières après signal, libère les verrous lorsque c’est possible, retire son trap EXIT et quitte. Un nettoyage personnalisé doit enregistrer le statut d’origine avant d’agir et appeler ce gestionnaire une seule fois. |

Les appels modifiant la propriété doivent s’exécuter dans le shell propriétaire, pas dans un pipeline ni une substitution de commande. Les sous-shells ne conviennent qu’à une préparation ou une inspection isolée ; ils ne peuvent pas transmettre leurs changements de variables au parent. Les commandes enfants d’un lot sont des transactions distinctes, engagées après la libération du verrou parent.

Le source de `gen-intm.sh` par le rollover est une **transmission terminale dans le même shell**,
pas une fonction renvoyant un résultat. Il fournit `INT_DIR`, un `CN` validé, des paramètres de
clé normalisés et les entrées de durée. Le générateur conserve l’identité du verrou, de la
barrière et du journal externes, installe son propre nettoyage EXIT des fichiers temporaires et
appelle finalement `pki_exit`. Sa branche idempotente peut quitter directement le shell. Ne pas
ajouter de travail de rollover après cette transmission et ne pas supposer que les variables
globales de travail du générateur restent inchangées. Une API réutilisable avec retour exigerait
un contrat explicite distinct.

Stage2 couvre les collisions d’initialisation, l’état hérité, la réentrée, les traps de nettoyage
et les échecs ordinaires ou par signal. Stage6 exerce la véritable transmission du rollover en
cas de succès et d’échec de signature, ainsi que les échecs de déplacement existants et le refus
lié à la reprise. Ces contrats réduisent le couplage de maintenance ; ils n’éliminent pas l’état
global de Bash.

## Ouverture d’autorités établies

L’initialisation de l’arborescence se limite aux répertoires d’autorité absents ou vides.
L’absence de l’index, du compteur de certificats ou du compteur de CRL est une erreur dans une
autorité existante, y compris pendant la génération d’une racine ou d’un intermédiaire. Ne jamais
reconstruire une base vide ni réinitialiser un compteur à titre de réparation implicite. Une
autorité possédant une clé ou un certificat exige aussi sa politique conservée. L’émission
contrôle les collisions numériques avec les certificats et liaisons conservés avant la
maintenance ou la signature. Ces contrôles détectent un état manquant et les conflits du prochain
numéro ; ils ne constituent pas une reconstruction forensique complète d’une base tronquée ou
modifiée de l’extérieur.

## Limites de validation

Un refus préalable n’est pas une émission. La préparation de la configuration et de
l’arborescence ainsi que la maintenance `AUTO_UPDATEDB` peuvent néanmoins précéder la signature.
Dès qu’OpenSSL commence à signer, un échec est un **résultat incertain**, pas la preuve que rien
ne s’est produit. OpenSSL peut mettre à jour `newcerts`, `index.txt` et `serial` avant de renvoyer
un échec ou avant que Certnify n’installe le certificat nommé, la liaison, l’enregistrement de
politique, la chaîne et les métadonnées. Un certificat validé reste émis même si l’installation ou
la vérification de la chaîne échoue. Ne jamais restaurer un compteur antérieur ni supprimer sa
ligne d’index pour réessayer. De même, une révocation est validée avant l’actualisation facultative
de la CRL ; un échec d’actualisation n’annule pas la révocation. Une CRL générée peut consommer son
compteur avant l’échec de la validation de sortie ou de la publication.

Le verrou de l’espace de travail physique sérialise les opérations du toolkit. Les appels directs à
OpenSSL ou les modifications externes de fichiers contournent cette protection. Un processus tué
peut laisser un verrou ; le toolkit ne s’en empare jamais. Confirmer que le propriétaire enregistré
ne s’exécute plus avant de retirer manuellement un répertoire de verrou obsolète.

La création de la racine, l’émission d’intermédiaires et de certificats finaux et les déplacements
du cycle de vie enregistrent une opération en attente dans `.recovery/pending` avant le
remplacement de clé, la signature ou le premier déplacement. Son identifiant, ses chemins, le
numéro attendu et ses phases et événements survivent aux échecs ordinaires de commande. La
signature est marquée incertaine avant l’exécution du backend, validée après lecture du numéro du
certificat obtenu, puis installée et vérifiée. L’autosignature de la racine n’écrit aucun
enregistrement dans une base d’émetteur ; sa clé et son certificat préparé sont consignés
séparément. Les événements de déplacement enregistrent la source et la destination avant le
renommage. Seul un achèvement réussi retire le journal en attente. SIGKILL le laisse intact. Les
commandes verrouillées suivantes refusent un journal non résolu avant de modifier l’état de la
PKI. Les erreurs préalables à cette limite ne créent pas de journal en attente.

Le journal de diagnostic est une aide à la reprise ; seule une barrière de persistance achevée
établit la limite logicielle de durabilité. Une phase peut être en retard sur une opération validée.
Un portage doit inspecter la base et les artefacts réels, et ne pas assimiler l’absence d’un reçu de
succès à une autorisation de réémettre. L’émission par lot conserve aussi ses reçus de revue par
élément.

## Garanties et limites du remplacement de fichiers

Les clés sont générées dans un fichier temporaire du même répertoire et renommées seulement après
une génération réussie. Un remplacement de clé d’intermédiaire en échec laisse intacts l’ancienne
clé, le certificat, la chaîne et les métadonnées canoniques jusqu’à la réussite de la signature et
de la vérification du remplacement. Les anciennes paires sont archivées ensemble dans un répertoire
de génération préparatoire. Le remplacement forcé d’un certificat final sauvegarde l’éventuelle clé
existante et prépare sa clé et sa CSR. Un jeu complet clé/CSR/certificat/fullchain nommé par numéro
de série est conservé. Ce n’est qu’après vérification de la chaîne que le plan d’installation est
scellé et que les quatre chemins conventionnels sont remplacés à partir du même jeu
clé/certificat contrôlé. Les certificats, liaisons, enregistrements de politique, métadonnées et
chaînes sont remplacés par renommage préparé fichier par fichier ; les alias latest sont créés dans
un répertoire temporaire voisin puis renommés individuellement.

Il n’existe **aucune transaction atomique multifichier**. La barrière durable décrite ci-dessous
bloque les opérations suivantes après une interruption brutale ; elle n’annule pas les écritures
partielles. L’installation de la clé et du certificat d’un intermédiaire ou d’un certificat final à
remplacement forcé, la publication d’une chaîne et de métadonnées, le renommage des artefacts d’un
certificat final en rotation, ainsi que le déplacement et la nouvelle liaison d’autorités
comportent des fenêtres d’interruption. Le journal en attente bloque les nouvelles tentatives
ordinaires ; les plans vérifiés complets peuvent être repris comme décrit plus loin. Les archives
conservent les anciennes identités. Cela ne rend pas des fichiers intermédiaires hétérogènes sûrs
pour des consommateurs qui contournent le verrouillage du toolkit. Les permissions 0400/0444 sont
de simples permissions de lecture, pas un stockage immuable. Des opérations en échec peuvent
conserver pour inspection des fichiers privés `.key.*`/`.replacement.*` et des fichiers temporaires
publics.

Les fichiers de travail hors de l’espace de travail (configurations de requête, listes
d’enregistrements, paquets de vérification, sorties capturées du backend et clés jetables de
contrôle préalable) sont créés par `pki_mktemp` sous `${TMPDIR:-/tmp}`, en mode 0600, et supprimés
par leur opération. Un modèle explicite rend `TMPDIR` déterminant sur toutes les plateformes :
sans modèle, `mktemp` sous macOS utilise le répertoire temporaire Darwin propre à l’utilisateur
même si `TMPDIR` est défini, ce qu’un appelant en sandbox peut interdire. Les clés d’autorité n’y
sont jamais placées.

La révocation et l’actualisation normale des CRL restent explicitement réessayables sans ce journal
d’émission : la ligne R existante est reconnue, aucune seconde révocation n’est effectuée et une
actualisation génère une nouvelle CRL au compteur supérieur. Une actualisation de CRL peut échouer
après une révocation ; l’erreur indique quel changement local reste validé.

## Représentation du journal

### Résistance aux coupures : barrière durable et points de reprise vérifiés

Le protocole logiciel est implémenté par `bin/pki-durable.py` et son adaptateur shell. Python 3.8+
est désormais une dépendance à l’exécution. Les primitives de persistance prises en charge sont
`fsync` sous Linux, et `fsync` suivi d’une barrière de périphérique `F_FULLFSYNC` contrôlée sous
macOS. Il n’y a ni repli silencieux ni option désactivant la durabilité. La qualification par
coupure matérielle réelle reste à faire ; le stockage doit respecter ces barrières.

Sous le verrou de l’espace de travail, chaque commande effectuant des mutations rend persistants
`.recovery/power-loss` et ses répertoires parents **avant** la préparation de l’arborescence ou
l’exécution du backend. Cette barrière couvre l’initialisation, les mises à jour par OpenSSL de
l’index, des compteurs et de newcerts, les opérations normales de révocation et de CRL, les
déplacements du cycle de vie, les inventaires et reçus de lots, le nettoyage et le déplacement
d’espace. La vérification ordinaire et les commandes d’inspection de CRL (`crl-show`,
`show-intermediate-serial`, `crl-root-revoked`, `verify-intermediate-revoked`) contrôlent
l’admission sous le verrou sans créer de nouvelle barrière ni synchroniser l’arborescence. Les
preuves de reprise en attente font l’objet des mêmes contrôles d’admission que pour les autres
lecteurs. Les aperçus sans verrou pris en charge et le rapport de reprise restent en lecture seule.

Lors d’une sortie ordonnée, y compris après l’échec ordinaire signalé d’une commande, la fonction
auxiliaire synchronise les fichiers réguliers et répertoires de l’espace de travail de bas en haut
avant de retirer la barrière. Les journaux de reprise propres aux opérations continuent de bloquer
les résultats de signature incertains. Synchroniser un résultat partiel ne le répare pas et ne
transforme pas un échec en succès. Les sorties sur signal conservent la barrière, sauf pendant
l’admission : un signal INT ou TERM reçu avant que la commande ne possède sa nouvelle barrière
la retire, car rien n’a été modifié. Une erreur de
persistance fait échouer la commande, conserve l’état bloquant et empêche de nouvelles opérations ;
lorsque c’est possible, un diagnostic `.recovery/power-loss-error` mémorise l’erreur pour éviter une
nouvelle tentative à la sortie. Seule une sortie réussie avec `Local state durably synchronized`
constitue l’accusé de réception d’une commande de mutation achevée ; les messages de progression
antérieurs n’en sont pas.

Le périmètre prudent de synchronisation est l’espace de travail physique, à l’exclusion de `.git`,
de `.locks`, des fichiers sources exacts listés dans le manifeste de distribution de confiance et
des arborescences annexes réservées `notes/`, `draft/`, `image/`, `.vscode/`. Les entrées annexes
sont inspectées par leur nom afin de refuser les anciens marqueurs d’autorité (`index.txt`,
`serial`, `crlnumber`, `ca.meta`, `ca.key.pem`), mais leurs fichiers ne sont jamais ouverts ni
synchronisés. Les chemins d’autorité et alias menant à ces arborescences sont refusés. Des données
d’autorité qui s’y trouvent doivent être déplacées hors ligne avant utilisation. Les mêmes
barrières de synchronisation et de périphérique s’exécutent avant la création d’une nouvelle
barrière de commande : une entrée opérationnelle existante non prise en charge ou une erreur d’E/S
refuse donc l’admission avant toute mutation, sans laisser de nouvelle barrière ni de verrou détenu.
Les liens symboliques ne sont jamais suivis ; leurs répertoires parents sont synchronisés. Les
montages imbriqués et les fichiers spéciaux non pris en charge sont refusés. Garder l’état
opérationnel séparé des fichiers sources de la distribution et sur un unique système de fichiers
local. La résolution des chemins opérationnels refuse `.git`, `.locks` et les chemins sources exacts
de la distribution, y compris les alias menant à ces exclusions et aux arborescences annexes
réservées. Les copies de reprise, autorités personnalisées ou imbriquées, générations, exports et
autres entrées non exclues restent entièrement couverts. Le coût du parcours croît avec l’historique
conservé ; cette implémentation privilégie une limite de persistance complète plutôt que le suivi des
écritures par fichier. Aucun fichier hors de l’espace de travail n’est couvert.

Mesurer le coût lié à l’historique avec le
[benchmark de lots](../test/README.md#retained-history-performance-measurement) jetable et
facultatif. Il fait varier le nombre de fichiers réguliers conservés indépendamment de la taille des
lots réels avec préservation et enregistre les parcours complets, les appels de synchronisation et le
temps écoulé avec les vraies barrières actives. C’est un diagnostic de performance, pas un
contournement de la durabilité ni une garantie de débit. Un changement du périmètre de
synchronisation exige une conception distincte de la couverture des écritures et une validation des
échecs et de la reprise ; des mesures de temps écoulé ne suffisent pas à justifier l’exclusion de
journaux achevés ou d’autorités historiques.

Avant d’installer un plan vérifié, le toolkit rend persistants l’état du backend, les copies sources,
les gardes, le manifeste et `ready`, puis lie l’empreinte du fichier ready à la barrière. Après un arrêt
brutal, `resume` exige ce point de reprise durable **et** tous les contrôles existants de sémantique,
d’empreinte et d’identité. Un fichier ready seul est insuffisant lorsqu’une barrière de coupure
subsiste. Les plans créés avant l’achèvement du point de reprise, les artefacts endommagés et les mises
à jour interrompues du backend restent bloqués pour revue manuelle. La reprise ne signe jamais à
nouveau, ne fait pas reculer les compteurs et ne reconstruit pas la base. Lorsqu’un échec ordonné a
retiré sa barrière en laissant un plan vérifié, la reprise scelle un nouveau point de reprise durable
avant l’installation. Une seconde interruption pendant cette reprise peut donc suivre le même parcours
vérifié. Une interruption après le déplacement du journal achevé mais avant le retrait de la barrière
peut, par prudence, exiger une revue manuelle ; les reçus d’achèvement doivent être conservés.

Le comportement normal de nouvelle tentative des CRL est préservé après des erreurs ordonnées. Après
une coupure brutale, même une révocation ou une opération de CRL sans journal d’émission est bloquée
par la barrière. La publication distante ne commence qu’après une barrière de persistance locale ;
l’accusé de réception distant et les nouvelles tentatives restent à la charge du système de
publication.

`RECOVERY_ACTION=acknowledge` enregistre la revue explicite et synchronise l’état réconcilié avant de
retirer une barrière de coupure. C’est une affirmation de l’administrateur, pas un contrôle
automatique d’intégrité. Les enregistrements de revue sont conservés sous
`.recovery/power-loss-reviewed-<ID>`. Les verrous obsolètes ne sont jamais repris.

L’objectif est d’obtenir des opérations locales réussies et durables, ou la reprise vérifiée ou le
blocage explicite des opérations interrompues, en supposant des écritures exclusives par le toolkit et
une pile de stockage qualifiée. Il n’existe ni transaction atomique de base sur plusieurs fichiers, ni
réparation automatique de dommages OpenSSL arbitraires, ni garantie contre la destruction du support ou
une altération privilégiée. Des sauvegardes indépendantes restent nécessaires. Les tests de SIGKILL et
d’erreurs de barrière injectées établissent le comportement du logiciel, pas une qualification par
coupure réelle. Les dossiers synchronisés et les systèmes de fichiers réseau restent non qualifiés.

Voir [Linux fsync(2)](https://man7.org/linux/man-pages/man2/fsync.2.html) et les
[recommandations d’Apple sur la persistance](https://developer.apple.com/documentation/xcode/reducing-disk-writes).

### Représentation actuelle

`.recovery/pending/operation` contient une ligne `id=YYYYMMDDTHHMMSSZ-pid` et une description
`operation=...`. `phase` contient la dernière ligne `phase=...`, remplacée au moyen d’un fichier
temporaire voisin. `events` reçoit en ajout les notes de phase, de chemin et de numéro attendu. Ce sont
des textes de diagnostic, jamais une entrée shell ni un journal de transactions de base. Les mises à
jour de phase sont synchronisées, mais une phase ne prouve pas la cohérence du backend. Un répertoire
acquitté contient aussi la note `review` de l’opérateur. Conserver les diagnostics non reconnus lors
d’un import ; utiliser les artefacts réels de l’AC pour établir l’état de validation. Un plan
d’installation achevé contient en outre `manifest`, `guards`, `files/` et un marqueur `ready` publié en
dernier, avec schéma et empreintes SHA-256. Les fichiers sont copiés avant le scellement, en mode 400
dans des répertoires privés. Ils peuvent comprendre des clés privées : les journaux sont soumis aux
mêmes exigences de confidentialité que le stockage privé des autorités et doivent rester exclus de Git,
des paquets et des archives publiques. Les chemins des plans sont relatifs à l’espace de travail ; aucun
contenu de journal n’est évalué comme du code shell.

## Interface de reprise

bin/recovery.sh affiche par défaut un rapport en lecture seule, y compris en présence d’un verrou
obsolète. `RECOVERY_ACTION=resume` achève un plan scellé sous le verrou de l’espace de travail.
`AUTO_RECOVER=1` active le même parcours avant les opérations verrouillées ordinaires ; il est
facultatif et ne s’applique jamais lorsque DRY_RUN=1, y compris pour un lecteur verrouillé ordinaire.
Les plans pris en charge couvrent la publication validée d’un certificat final (normale, rotate et
remplacement forcé), la levée de suspension et la nouvelle liaison des configurations de tout l’espace
de travail. Les contrôles cryptographiques précèdent le scellement ; resume contrôle toutes les
empreintes sources, les gardes d’état, les échéances de validité et les identités de destination avant
d’écrire. Une destination doit encore être égale à son état enregistré avant ou après. Les gardes de
compteur et d’index empêchent la reprise en cas d’émission ou de révocation intervenue entre-temps.
L’installation utilise des renommages préparés fichier par fichier et peut elle-même être interrompue
puis reprise. Les journaux achevés sont déplacés sous `.recovery/completed-<ID>` comme reçus privés. Les
alias internes de répertoires sont remplacés sans suivre leur cible ; le plan prend en charge une
interruption entre suppression et recréation, mais le remplacement d’alias comporte un état absent
temporaire.

La reprise ne signe jamais de certificat, ne régénère pas de CRL, ne réinitialise pas les compteurs,
n’exécute pas de commandes enregistrées et ne s’empare pas d’un verrou obsolète. Une revue reste exigée
en cas de marqueur ready absent, d’artefacts altérés ou manquants, de validité expirée, de résultat
incertain du backend, d’émission d’une racine ou d’un intermédiaire avant un plan pris en charge, ou de
déplacements de répertoires du cycle de vie interrompus. La reprise après coupure exige en outre le point
de reprise durable décrit plus haut. Il n’existe pas de transaction atomique multifichier. La
conservation des reçus est gérée par l’opérateur ; ils ne sont pas purgés automatiquement.

`RECOVERY_ACTION=relocate` donne un aperçu de la nouvelle liaison de tout l’espace de travail ;
`RELOCATE_APPLY=1` ne l’applique qu’après validation complète et scellement. Voir le chapitre 02.

RECOVERY_ACTION=acknowledge exige le RECOVERY_ID exact du rapport et un RECOVERY_NOTE non vide. Sous le
verrou de l’espace de travail, il déplace le journal en attente vers `.recovery/reviewed-<ID>`. Il ne
valide ni ne répare l’état de l’AC ; l’acquittement est l’affirmation par l’administrateur que la
réconciliation manuelle est terminée. Un identifiant incorrect, une note vide ou une destination de
revue occupée échouent. Un journal interrompu avant l’écriture de son identifiant exige une conservation
et une réconciliation manuelles, pas un identifiant inventé. Voir
[la procédure de reprise](guides/recovery-fr.md) et sa [version anglaise](guides/recovery-en.md).

## Validation et confinement

Traiter les fragments de configuration et les modèles de commandes comme des entrées d’administration de confiance. Traiter le CN, les valeurs SAN, les champs d’inventaire, les métadonnées et les chemins comme des données. Ne pas les soumettre à une évaluation shell. Ne pas sourcer les fichiers de métadonnées. Un nouveau schéma de nommage des artefacts devrait utiliser des identifiants sûrs et une correspondance explicite avec les noms affichés ; la compatibilité d’import doit conserver les noms de fichiers bruts existants sans permettre de traversée de chemin à la création.

Vérifier un émetteur avec son certificat ou sa clé publique et la liaison d’émission, pas avec le seul texte du nom de sujet. Lier les certificats finaux archivés à leur génération d’émetteur d’origine, même si le même répertoire ou CN a été réutilisé. Lors de l’import de fichiers texte OpenSSL, valider tous les champs et les recouper avec les certificats avant d’autoriser des mutations.

## Observabilité et annulation

L’interface shell émet des messages OK, d’avertissement, d’erreur et de débogage lisibles par un
humain, des statuts de vérification explicites, des résultats de lot par élément et des reçus de
publication. Il n’existe ni résultat JSON stable ni API d’annulation. Les signaux INT/TERM traités
libèrent le verrou de l’espace de travail ; SIGKILL peut laisser le verrou et le journal en attente. Une
phase de reprise peut être en retard sur les écritures réelles. Aucun succès ou échec journalisé ne
remplace l’inspection de l’état validé.

Une implémentation native devrait renvoyer des résultats typés comprenant l’autorité et la génération,
le numéro de série, la certitude de validation, les chemins d’artefacts et des erreurs exploitables, sans
matériel de clé privée. L’annulation doit signaler le travail déjà validé. La génération locale et la
publication externe doivent rester des résultats distincts.

## Exigences d’import et de migration

Un importateur devrait découvrir les répertoires racine, actifs, historiques et de rollback ; analyser les certificats, clés, index et compteurs, métadonnées et chemins de configuration ; vérifier les paires de clés ; réconcilier les PEM archivés et les numéros propres à chaque émetteur ; signaler les artefacts manquants ou les liaisons de répertoire obsolètes. Ne jamais réinitialiser un compteur d’émetteur sous l’historique émis. Ne pas déduire de leurs seuls noms que `meta` et `ca.meta` ont une autorité cryptographique différente.

Conserver l’export PEM/DER et l’ordre des chaînes pour les consommateurs externes. En cas de remplacement interne de la base OpenSSL, fournir une correspondance d’import et d’export documentée ainsi qu’un rapport de migration. Préserver l’historique révoqué, les marqueurs de désactivation, les horodatages, les clés historiques et les contenus bruts de sujet et de SAN. Des certificats identiques octet par octet ne sont pas exigés, car les clés, la politique de numérotation, les dates et les signatures peuvent varier ; la sémantique décodée et le comportement de confiance sont les critères de compatibilité.

Le projet n’établit aucun objectif de performance, population maximale, garantie de verrouillage multihôte ou engagement de disponibilité. De telles exigences doivent être choisies séparément, pas déduites de ces scripts.

### Admission des chemins de données (AUD-02)

La création, la sélection d’autorité, les déplacements de répertoires et la reprise vérifiée partagent
la même règle d’admission des chemins de données. Les arborescences sources de l’espace de travail
(`bin`, `test`, `profiles`, `specifications`), celles de Git, des verrous et de la reprise, et
l’arborescence d’inventaire `out` ne peuvent pas contenir de données d’autorité. Les noms demandés et les
cibles physiques des alias sont tous deux contrôlés. Les autorités personnalisées imbriquées et les alias
vers des données admises restent pris en charge. L’émission d’un certificat final valide les futurs
chemins d’installation et de preuve, y compris les noms dérivés du numéro de série et les sorties de
remplacement, avant la signature ; la reprise répète cette validation avant l’installation. Ces contrôles
ne remplacent pas le verrou de l’espace de travail et ne protègent pas contre des écrivains externes non
coopératifs.

Validation du 2026-09-22 : 31 méthodes distinctes ont réussi de manière incrémentale, réparties entre
stage 1 (10), stage 2 (9), stage 10 (11) et le test de chemin exclu de stage 11 (1), avec des réexécutions
réussies après correction du parent `issuers/` initialement manquant au contrôle préalable. Les contrôles
de syntaxe Bash/Python et de diff ont réussi. PKI locales jetables uniquement ; aucune qualification par
suite complète, smoke, AC réelle ou matériel n’est revendiquée.
