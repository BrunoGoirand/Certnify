# 07 — Cycle de vie des autorités et migration par lot

[English](07-lifecycle-and-migration.md)

## Rollover et rollback

Le rollover exige KIND, INT_CN et une racine utilisable dans l’espace de travail. Il opère
sur le répertoire canonique `intm-<kind>-ca`, pas sur un alias ; d’anciennes options
inutilisées comme INT_DIR_NEW/MAKE_ALIAS ne sélectionnent pas de seconde destination. Il
valide l’ancienne configuration et l’ancienne paire, prouve que le backend peut générer et
signer avec un algorithme post-quantique demandé (chapitre 04) et complète l’historique avant
de journaliser le déplacement. Une lecture interrompue de l’index arrête la commande en
laissant le répertoire actif en place ; elle n’est jamais prise pour la fin de l’historique.
La configuration déplacée est liée à son nouveau chemin et validée ; les artefacts sont
normalisés. Le générateur ordinaire d’intermédiaire crée ensuite l’autorité active sous le
même verrou conservé. Le rollover n’implique ni migration de certificats finaux, ni
révocation, ni génération de CRL.

Le rollback utilise le LEGACY_DIR explicite ou, à défaut, le chemin historique correspondant
le plus récent dans l’ordre lexicographique inverse. KIND peut être déduit d’un nom historique
conventionnel explicite. Il valide la paire historique, la signature par la racine et les
liaisons des certificats finaux avant la promotion. Le répertoire actif courant est d’abord
préservé. Les deux déplacements sont journalisés, puis suivis d’une nouvelle liaison validée
des configurations et d’une normalisation. La révocation par la racine, les enregistrements
de certificats finaux, les compteurs et les marqueurs de désactivation sont conservés, pas
réinitialisés.

## Transitions de répertoires et disposition

Le rollover conserve l’ancienne autorité sous `intm-<kind>-ca-legacy-<timestamp>` et utilise
le générateur ordinaire pour créer la nouvelle autorité active. Le rollback conserve le
répertoire actif courant sous `...-pre-rollback-<timestamp>` avant de promouvoir le répertoire
historique sélectionné. Les deux formes de noms reçoivent un suffixe numérique en cas de
collision. Les noms actifs du cycle de vie doivent être de vrais répertoires canoniques, pas
des alias. Chaque configuration déplacée et le champ de répertoire de son `ca.meta` sont liés
au nouveau chemin.

Les deux transitions utilisent la disposition commune et les règles d’import historique du
[chapitre 03](03-persistence-and-artifacts-fr.md).

## Sélection de la source et de la sortie d’inventaire

INT_DIR explicite sélectionne la source. Sinon, KIND sélectionne le répertoire historique le
plus récent, avec repli sur l’actif uniquement si aucun répertoire historique n’existe. Le plus
récent est le dernier nom dans l’ordre des octets, comparé sans tri externe. Inclure les lignes V et, en option, R/E par
INCLUDE_REVOKED/INCLUDE_EXPIRED ; le listage n’exécute pas la maintenance des expirations et ne
prouve pas l’appartenance cryptographique à l’émetteur. Le format strict à quatre colonnes et
le remplacement préparé de la sortie sont spécifiés au chapitre 03. OUT=- n’émet que le TSV,
les diagnostics allant sur stderr.

Avec un suffixe historique sélectionné automatiquement, la sortie par défaut est
`out/<kind>-leafs-<suffix>.tsv`. Sinon, c’est `out/<kind>-leafs.tsv`, ou `out/leafs.tsv` sans
type connu. Un OUT explicite remplace ce choix.

## Découverte de l’entrée d’un lot

Un KIND explicite l’emporte ; l’appel direct du script peut le déduire de la convention
documentée `<kind>-leafs[-timestamp].tsv`. Un suffixe historique le plus récent exige son
inventaire daté lorsque INPUT est absent ou vaut le générique `out/<kind>-leafs.tsv` ; si cet
inventaire manque, la commande échoue au lieu d’utiliser silencieusement une liste plus
ancienne. Un autre INPUT explicite est accepté. Sans répertoire historique, sélectionner
l’inventaire daté non vide le plus récent, puis le générique. Une entrée absente échoue ; une
entrée vide réussit. ACTIVE_DIR vaut par défaut `intm-<kind>-ca`. Résoudre et valider la
destination, le répertoire historique sélectionné et l’émetteur avant d’exécuter un lot non
vide.

## Commande de réémission

`make reissue-leafs-web INPUT=out/custom-name.tsv ACTIVE_DIR=pki-data/web` transmet le type de
la cible et les entrées facultatives dans un seul appel shell. Le type de la cible prévaut sur
le nom du fichier d’entrée. Les valeurs facultatives omises sont sans risque. L’appel direct
du script ne peut déduire un type que de la convention documentée
`<kind>-leafs[-timestamp].tsv`. `ACTIVE_DIR` détermine la destination réelle de l’émission
intégrée, pas seulement ses contrôles préalables.

L’inventaire à quatre colonnes conserve le format du chapitre 03. Toutes les lignes sont
validées avant l’exécution d’une commande enfant. Le texte de l’inventaire n’est jamais évalué
comme du code shell.

### Migration avec préservation (par défaut)

`REISSUE_MODE=preserve` résout chaque numéro de série d’origine dans `LEGACY_DIR/index.txt`,
contrôle le CN et l’expiration exportée, et lit le `newcerts/<serial>.pem` immuable. Il vérifie
la liaison et la signature du certificat et exige un enregistrement `issuers/<serial>.policy`
de schéma 1 ainsi que sa configuration archivée intacte. Une preuve source manquante provoque
un échec ; le TSV seul ne suffit pas. Sans répertoire historique détecté, sélectionner
`LEGACY_DIR` explicitement. Les empreintes des certificats sources sont recontrôlées dans la
transaction d’émission enfant.

La section d’extensions enregistrée est sélectionnée dans la configuration de destination. Un
contrôle préalable par CSR et certificat jetables compare à la source le DER complet du sujet
et toutes les valeurs et criticités d’extensions, hors SKI/AKI, qui relèvent de la nouvelle clé
et du nouvel émetteur. Les SAN sont copiés directement depuis le certificat, y compris un SAN
absent ; aucun défaut tiré du CN n’est ajouté. Seuls les SAN sont copiés dans la CSR : les autres
extensions doivent être fournies à l’identique par le profil de destination, sans quoi la
migration échoue. Les profils ou extensions personnalisés non pris en charge ne sont jamais
abandonnés silencieusement. Toutes les lignes passent ce contrôle avant l’écriture du premier
reçu ou certificat. `DRY_RUN=1` exécute ce même contrôle avec des fichiers temporaires, sans
modifier l’état de l’AC.

La clé publique source détermine la taille RSA (exposant 65537), la courbe EC nommée, ou la
variante Ed25519/Ed448, ML-DSA ou SLH-DSA. Le contrôle préalable du lot prouve une fois par
algorithme post-quantique que le backend peut générer et signer avec lui ; un fournisseur
manquant arrête ainsi un lot mixte avant sa première ligne. Les restrictions courantes de
robustesse minimale et d’algorithme restent applicables. De nouvelles clés privées sont
toujours générées en mode rotation ; les anciennes clés privées ne sont pas lues. Les options
ambiantes de sujet, SAN, profil ou clé ne peuvent pas remplacer les valeurs sources. Le sujet
et les extensions réellement émis sont recontrôlés avant l’installation ; une discordance
après validation laisse un journal de reprise et un reçu exigeant une revue. Ce mode exige la
copie d’extensions du certificat vers la CSR sur un backend OpenSSL 3.x ou 4.1.x admis. Voir le
[tableau de support](09-compatibility-and-limitations-fr.md#prise-en-charge-dopenssl-et-preuves)
pour les versions testées et les limites de qualification. Le contrôle préalable réel continue
de faire autorité : l’incapacité à préserver subjectAltName dans la CSR est un défaut de
capacité, pas une raison de se rabattre silencieusement sur le mode cn-only. Ce mode n’ajoute
pas de dépendance à Python à l’exécution.

L’émetteur, le numéro de série, la signature, SKI/AKI et la validité sont renouvelés, pas
copiés. `DAYS` conserve sa signification normale et les contrôles de durée de la chaîne ; les
durées par défaut sont de 397, 825, 730, 730 et 3600 jours pour web, auth/user, smime, code et
archive. Les anciens certificats finaux ne sont pas révoqués automatiquement. Les politiques
de stockage, de chiffrement ou de HSM des clés ne peuvent pas être déduites d’un certificat et
restent hors de ce toolkit local.

### Mode de compatibilité explicite

`REISSUE_MODE=cn-only` conserve, avec un avertissement, l’ancien comportement avec perte. Web
ajoute DNS:CN ; auth/user/smime ajoutent email:CN lorsque le CN contient @. Les autres valeurs
par défaut des wrappers et les options configurées s’appliquent. Ce mode ne retrouve ni le
sujet, ni les SAN, ni le profil, ni les paramètres de clé d’origine et n’exige pas les
certificats sources. Ne l’utiliser qu’après examen de cette perte.

`ISSUE_CMD` exige `ALLOW_ADMIN_HOOKS=1` et reste une commande Bash de confiance. Elle reçoit
`CN`, `SERIAL`, `EXPIRES`, `INT_DIR`, `ACTIVE_DIR`, `LEGACY_DIR` et l’identité attendue de
l’émetteur par l’environnement. Protéger normalement les expansions de variables :

```sh
ALLOW_ADMIN_HOOKS=1 ISSUE_CMD='SAN="DNS:$CN" DAYS=397 bin/gen-server.sh' \
  make reissue-leafs-web INPUT=out/custom-name.tsv
```

Les anciennes substitutions textuelles `%CN%`, `%SERIAL%` et `%EXPIRES%` sont refusées, avec
des indications de migration. Insérer le texte de l’inventaire dans des guillemets shell
arbitraires pourrait l’exécuter comme du code. Les commandes personnalisées doivent respecter
la destination et l’émetteur et renvoyer un code non nul en cas d’échec. Leur code de sortie
nul est le résultat d’une commande, pas une preuve indépendante qu’elles ont émis un certificat
ou préservé sa politique. Les commandes d’émission reçoivent une entrée standard vide, jamais
l’inventaire.

## Résultats par élément et protection des nouvelles tentatives

Chaque ligne sélectionnée produit un `[ITEM]` avec son numéro de série et un statut :
`planned`, `completed`, `already_completed`, `failed` ou `needs_review`. Le résumé final compte
les lignes de chaque catégorie. Un échec requis ou une tentative précédente non résolue renvoie
un code non nul. L’échec d’une ligne n’empêche pas d’essayer les suivantes. Un lot
qui a traité moins de lignes qu’il n’en a sélectionné échoue aussi. Un inventaire vide
renvoie un succès avec des compteurs nuls. `DRY_RUN=1` indique les lignes prévues et n’exécute
aucune commande d’émission ni écriture de reçu.

Les reçus de réémission résident dans l’autorité active sous `reissues/<id>`. L’identifiant est
le SHA-256 des valeurs suivantes, chacune terminée par un saut de ligne et dans cet ordre :
identifiant du certificat de l’émetteur, répertoire historique résolu (ou chaîne vide), ancien
numéro de série, expiration exportée et CN. La migration avec préservation ajoute `preserve` et
l’identifiant du certificat source. Les commandes de compatibilité et personnalisées conservent
l’identité historique de reçu à cinq champs. Le fichier contient un état terminé par un saut de
ligne : `started`, `completed` ou `needs_review`. La réservation d’un élément et la mise à jour
de son reçu utilisent le verrou de l’espace de travail ; il est libéré avant la transaction
enfant. Une exécution concurrente ne peut pas réserver un reçu existant. Changer de commande ou
de profil ne réinitialise pas le reçu d’une même identité d’entrée.

Un reçu réussi est omis lors d’une nouvelle exécution. Un résultat enfant non nul ou une
tentative interrompue est bloqué pour revue manuelle, même si la commande a pu échouer avant
l’émission. Un résultat non nul peut survenir après la validation de l’index et du numéro de
série de l’AC. Inspecter l’index de destination, les archives de certificats, la liaison et les
artefacts de publication avant toute nouvelle tentative. Une fois le résultat réel établi, un
opérateur peut marquer `completed` une tentative achevée, ou supprimer uniquement le reçu de
cette tentative si aucune émission n’a été validée et qu’une nouvelle tentative convient. Ne pas
supprimer tous les reçus ni réinitialiser les compteurs pour forcer un lot. Un changement
d’identité d’inventaire ou d’émetteur constitue une tentative différente ; les reçus ne sont pas
un détecteur général de doublons.

Les transitions de répertoires peuvent déplacer les reçus pendant l’exécution d’un enfant. Le
parent refuse d’écrire l’achèvement dans une autorité de remplacement ; le reçu `started`
conservé exige une revue. Le journal de reprise de l’espace de travail est décrit au
chapitre 08. La réconciliation automatique n’est pas prise en charge ; les reçus de lot et le
journal en attente peuvent tous deux exiger une revue.

## CRL finale indicative

`INT_DIR=... bin/intm-publish-final-crl.sh` (ou `KIND=...`) prépare une CRL versionnée.
`FINAL_MODE=1` refuse l’opération lorsque l’index validé contient une ligne V dont l’expiration
est postérieure à l’heure UTC courante, sauf `ALLOW_REMAINING_LEAFS=1`. Les lignes V expirées ne
bloquent pas et ne sont pas réécrites par cette garde. Les lignes révoquées ne comptent pas.
`DRY_RUN=1` effectue cette validation et présente le plan sans créer de verrou, modifier les
statuts d’index ni générer d’artefacts.

« Finale » est indicatif : aucun marqueur de retrait ou de gel, aucune suppression de clé ni
interdiction d’émission n’est introduit. L’émission, le rollback et le renouvellement futur des
CRL conservent leurs règles normales. L’opérateur reste responsable du service de révocation
continu. `CRL_HOURS`, s’il est fourni, prévaut sur `CRL_DAYS` (90 par défaut).

Le PEM versionné n’est installé qu’après validation de l’émetteur, de la signature et des dates.
Les noms composés de l’horodatage et de l’identifiant de processus évitent les collisions
ordinaires dans une même seconde, et un nom existant est refusé. Le DER et les fichiers
d’empreinte sont préparés avant la mise à jour des alias latest. Une erreur de conversion,
d’installation ou d’alias est un échec, même si la CRL locale et son compteur ont déjà pu être
validés. Chaque remplacement d’alias est un renommage unique ; la paire d’alias PEM et DER n’est
pas transactionnelle.

## Empreintes et reçus de publication

Pour `ca-<version>.crl.pem` et `ca-<version>.crl`, les deux fichiers d’empreinte SHA-256 portent
sur l’**encodage DER exact de la CRL**, jamais sur le texte PEM :

| Fichier d’empreinte | Format exact |
| --- | --- |
| `.crl.pem.sha256` | 64 caractères hexadécimaux majuscules plus un LF |
| `.crl.sha256` | Base64 des 32 octets d’empreinte (44 caractères) plus un LF |

Cela préserve les formats prévus à l’origine tout en éliminant les libellés et deux-points
d’empreinte propres au backend. Tous les appels cryptographiques de conversion, d’empreinte et
de base64 utilisent `OPENSSL` ; la mise en forme hexadécimale utilise `od`/`tr`. Les anciens
fichiers d’empreinte mal formés comportant un libellé doivent être régénérés plutôt qu’acceptés
comme second format.

`PUBLISH_CMD` et `PUBLISH_FETCH_CMD` sont du code shell de confiance fourni par
l’administrateur, admis seulement avec `ALLOW_ADMIN_HOOKS=1`. `%FILE%` est remplacé par un nom de
fichier généré et protégé, et chaque commande s’exécute dans OUT_DIR. La commande de relecture ne
doit émettre sur stdout que les octets lus depuis la destination distante consultée par les
consommateurs. Les six artefacts (PEM, DER, deux fichiers d’empreinte, deux alias latest) doivent
être copiés puis relus avec une taille et un SHA-256 concordants. Un code de sortie nul de
l’envoi ne constitue jamais à lui seul un succès. Le premier échec arrête la séquence ; le reçu
enregistre `verified` (avec l’empreinte) ou `failed`, et les erreurs produisent un statut non nul.
`PUBLISH_TIMEOUT=60` est une échéance commune à tous les hooks d’envoi et de relecture, validée
entre 1 et 3600 secondes avant toute mutation de CRL. Les descendants ordinaires du groupe de
processus sont tués à l’expiration, à l’annulation et à la fin ; les adaptateurs ne doivent pas
se transformer en démons. L’annulation de l’utilitaire de publication par SIGTERM/SIGINT se
propage indépendamment du traitement des nouvelles tentatives sur erreur du système
d’exploitation. Pendant un envoi ou une relecture, elle arrête la séquence, signale l’artefact
courant comme échoué et se termine avec un code non nul après nettoyage du groupe de processus ;
cet artefact ne doit pas être ensuite signalé comme vérifié. Un signal reçu pendant le démarrage
d’un hook prend effet dès que son groupe de processus peut être arrêté. L’annulation n’annule pas les
écritures locales ou distantes déjà achevées. Le verrou de l’espace de travail reste détenu pour
stabiliser l’état local des CRL. Après le transfert, les empreintes locales et l’état de reprise
de la CRL sont recontrôlés. Une tentative expirée laisse la CRL locale validée et libère le
verrou après les barrières de durabilité normales ; l’état distant peut être partiel. Les deux
adaptateurs doivent être idempotents. L’adaptateur de relecture et l’authentification de la
destination restent des éléments de confiance fournis par l’opérateur ; un adaptateur malhonnête
peut fabriquer des preuves. La vérification est ponctuelle et ne garantit pas la disponibilité
ultérieure. Voir le [contrat de sécurité](guides/security-fr.md). Sans PUBLISH_CMD, le résultat
indique explicitement un état local uniquement, jamais un succès distant.

Pour reprendre la conversion, l’installation locale ou la publication distante sans générer de
nouvelle CRL ni consommer un autre numéro, fournir le même PEM versionné :

```sh
INT_DIR=intm-web-ca FINAL_CRL=crl/ca-<version>.crl.pem \
  ALLOW_ADMIN_HOOKS=1 PUBLISH_TIMEOUT=60 \
  PUBLISH_CMD='your-publisher %FILE%' \
  PUBLISH_FETCH_CMD='your-remote-reader %FILE%' bin/intm-publish-final-crl.sh
```

Réutiliser l’OUT_DIR d’origine s’il a été personnalisé. FINAL_CRL doit être un PEM versionné de ce
répertoire et passer la validation courante d’émetteur, de signature et de dates. Son fichier
local `.resume-state` doit correspondre à l’empreinte du PEM, aux lignes révoquées de l’index et
au prochain compteur de CRL (chapitre 03). Ce contrôle précède tout changement d’alias et toute
publication. Toute révocation ou avancée du compteur de CRL intervenue entre-temps, y compris
après une génération en échec, exige une nouvelle CRL finale. Un état absent, y compris pour
d’anciennes versions ou une interruption avant son installation, exige aussi une nouvelle
génération. Cette reprise contourne la garde des certificats finaux restants, car elle republie
des octets existants. L’envoi des six artefacts est tenté à nouveau ; les commandes de
publication doivent tolérer des copies répétées. Une nouvelle tentative admise peut sélectionner
cette même CRL comme latest ; elle ne peut pas revenir à un état antérieur de l’émetteur. Les CRL
expirées ne peuvent pas être reprises : générer une nouvelle CRL selon la politique normale. Les
mises à jour distantes ne sont ni atomiques ni annulées. Les tests n’utilisent aucune véritable
destination distante.
