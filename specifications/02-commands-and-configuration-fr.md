# 02 — Commandes et configuration

[English](02-commands-and-configuration.md)

## Opérations publiques

Exécuter Make depuis la racine du projet. La cible par défaut est `help`. Les variables sont des chaînes fournies par des affectations Make ou par l’environnement ; les recettes et les wrappers appliquent des valeurs par défaut supplémentaires. Une chaîne vide signifie souvent « utiliser la valeur par défaut », sauf mention explicite.

| Cible Make | Opération / implémentation |
| --- | --- |
| `help` | Affiche le résumé des commandes principales |
| `root` | `gen-root.sh` : initialise ou valide la racine |
| `intermediate` | `gen-intm.sh` : intermédiaire générique ; Make fixe par défaut le type à `web` et le CN à `Web Issuing CA` |
| `int-web`, `int-auth`, `int-code`, `int-smime`, `int-archive`, `int-generic` | Même générateur d’intermédiaire, avec des CN par défaut propres au type |
| `server` | `gen-server.sh` → `gen-leaf.sh`, action `server` |
| `user` | `gen-user.sh` → `gen-leaf.sh`, action `user` |
| `dev`, `code` | `gen-code.sh` → `gen-leaf.sh`, action `dev` |
| `email` | `gen-email.sh` → `gen-leaf.sh`, action `email` |
| `doc`, `archive` | `gen-archive.sh` → `gen-leaf.sh`, action `doc` |
| `generic` | `gen-generic.sh` → `gen-leaf.sh`, action `generic`, profil explicite obligatoire |
| `verify` | `verify.sh` : évaluation de la chaîne d’un certificat final et, en option, des CRL |
| `revoke` | `revoke-leaf.sh` : révocation d’un certificat final |
| `revoke-intermediate` | `revoke-intm.sh` : révocation dans la base de la racine et désactivation de l’émission |
| `revoke-intm-and-leafs` | Révoque l’intermédiaire et les lignes d’émission sélectionnées |
| `crl-root` | Génère la CRL racine avec la validité configurée |
| `crl`, `crl-show` | Génère ou inspecte la CRL de l’intermédiaire sélectionné |
| `crl-all` | Génère les CRL de chaque entrée `intm-*` contenant `openssl.cnf`, répertoires historiques compris |
| `verify-intermediate-revoked` | Exécute la vérification OpenSSL avec la CRL racine ; un certificat révoqué fait échouer la vérification |
| `show-intermediate-serial` | Affiche le numéro de série de l’intermédiaire en hexadécimal et en paires d’octets séparées par deux-points |
| `crl-root-revoked` | Affiche les entrées révoquées de la CRL racine en mettant en évidence le numéro de l’intermédiaire sélectionné |
| `rollover-<kind>` | `intm-rollover.sh` : conserve le répertoire actif et crée son remplaçant |
| `rollback-<kind>` | `intm-rollback-to-legacy.sh` : restaure le répertoire historique sélectionné ou le plus récent |
| `list-leafs-<kind>` | `list-leafs-by-issuer.sh` : exporte l’inventaire |
| `reissue-leafs-<kind>` | `intm-reissue-leafs.sh` : consomme l’inventaire |
| `ls-web`, `ls-auth`, `ls-code`, `ls-smime`, `ls-archive` | Liste le répertoire des certificats ; un échec du listage est ignoré |
| `tree` | Affiche les répertoires jusqu’à la profondeur trois |
| `test-smoke`, `test-stage0` … `test-stage14` | Exécute les tests d’intégration et de non-régression jetables |
| `clean` | Aperçu du nettoyage contrôlé de root/intm-*/out ; CLEAN_APPLY=1 l’applique explicitement |

`bin/intm-publish-final-crl.sh` et `bin/recovery.sh` sont des opérations directes par script, sans cible Make. `bin/gen-leaf.sh` peut aussi être utilisé directement. Voir les exemples dans [les guides](guides/README-fr.md).

## Routage et validité par défaut

| Action | Type | Jours (certificat final) | Profil par défaut | CN du raccourci d’intermédiaire |
| --- | --- | ---: | --- | --- |
| server | web | 397 | RSA : `server_cert` ; EC/EdDSA : `server_ec` | Web Issuing CA |
| user | auth | 825 | RSA : `client_cert` ; EC/EdDSA : `client_ec` | Auth Issuing CA |
| dev | code | 730 | `code_sign` | Code Signing Issuing CA |
| email | smime | 730 | `smime` | S/MIME Issuing CA |
| doc | archive | 3600 | `archive` | Archive Issuing CA |
| generic | generic | 397 | Obligatoire : PROFILE ou EXT_SECTION | Generic Issuing CA |

`make int-generic` crée l’intermédiaire générique (3650 jours par défaut).
`make generic` appelle `bin/gen-generic.sh` : CN et un PROFILE ou EXT_SECTION
explicite sont obligatoires, EXT_SECTION étant prioritaire. INT_DIR remplace le
sélecteur par défaut intm-generic-ca, mais l’autorité résolue doit être générique.
L’action n’ajoute aucun SAN implicite et délègue à gen-leaf les contrôles de clé,
d’identité, de validité, d’émission et de reprise. ACTION/TYPE fournis par l’appelant ne
peuvent pas remplacer l’action generic du wrapper. Un appel direct à gen-leaf avec
ACTION=generic exige aussi un profil explicite.

Valeurs par défaut de la racine : CN `Root CA`, 7300 jours. Des intermédiaires : 3650 jours. L’appel direct de `gen-intm.sh` utilise par défaut le CN `Example Intermediate CA` et, sans sélecteur, le répertoire `intermediate`. L’appel direct de `gen-leaf.sh` utilise par défaut le CN `example.com` ; sans action, il applique 397 jours et le profil serveur correspondant à la clé effective ; un sélecteur d’intermédiaire reste obligatoire.

## Sélection de l’intermédiaire

Pour une émission tenant compte de l’action, l’ordre de priorité est INT_DIR, puis
KIND, puis la correspondance de l’action. REQUIRE_STRICT_KIND=1 refuse en outre un
conflit de routage déductible ; la valeur par défaut 0 ne désactive pas la politique
d’émission propre à l’autorité décrite au chapitre 04.
ALLOW_KIND_FROM_DIR=1 permet de déduire le routage d’un répertoire conventionnel.
Un répertoire personnalisé n’a pas à coder un type dans son nom, mais doit l’enregistrer
dans ca.meta. Les autorités restreintes refusent les actions et les usages de profil
compilé incompatibles ; generic autorise explicitement plusieurs familles d’usages.
La sélection ordinaire des CRL applique CRL_INT_DIR > INT_DIR > KIND. Les raccourcis du
cycle de vie opèrent sur les noms de répertoires canoniques `intm-<kind>-ca`.

Les sélecteurs d’autorité acceptent un type, un répertoire relatif à l’espace de travail,
un chemin absolu situé dans l’espace de travail ou un alias symbolique interne. Les
autorités imbriquées sont prises en charge. `.` sélectionne le répertoire d’appel
d’origine. La résolution utilise les chemins physiques, et les artefacts de données
doivent rester dans l’autorité sélectionnée. Sont refusés les liens symboliques vers
l’extérieur, la remontée vers un répertoire parent, les caractères de contrôle et les
caractères de chemin interprétés par la configuration. L’ancre de confiance racine est
toujours `root/certs/ca.cert.pem` dans l’espace de travail, quelle que soit l’imbrication
de l’intermédiaire.

Avant utilisation, les configurations d’AC générées doivent lier `CA_default.dir` et tous
les chemins de stockage de l’AC à l’autorité sélectionnée. Les inclusions et les
redéfinitions de chemins non prises en charge sont refusées plutôt qu’évaluées. Les
réglages d’extensions et de politique de l’opérateur ne sont pas reconstruits à partir
des modèles. Le rollover et le rollback valident l’ancienne liaison, préparent la
réécriture des chemins, puis valident la nouvelle liaison. Les commandes ordinaires
refusent un espace de travail déplacé dont les liaisons absolues sont obsolètes. Après un
déplacement hors ligne, `RECOVERY_ACTION=relocate bin/recovery.sh` donne un aperçu de la
nouvelle liaison ; `RELOCATE_APPLY=1` applique un plan entièrement contrôlé au préalable
et pouvant être repris. La configuration racine détermine l’ancien préfixe. Les
répertoires réels de la racine et des autorités imbriquées ou historiques sont validés
par rapport à ce préfixe, et le texte des politiques personnalisées est conservé. Les
liens symboliques absolus internes sont redirigés ; les cibles externes ou absentes, le
stockage d’autorité passant par un alias, les inclusions de configuration et les états
incomplets sont refusés. Les empreintes de politique existantes de `ca.meta`/`meta` sont
mises à jour, sans réécrire les enregistrements historiques de politique d’émetteur.
Aucun fichier de PKI situé sous l’ancien préfixe n’est modifié. Les espaces source et
destination ne doivent pas être utilisés simultanément. Les opérations en attente doivent
d’abord être résolues. Ne pas rediriger une ancienne configuration historique vers une AC
active en service.

## FILE et CHAIN

La vérification et la révocation d’un certificat final exigent toujours `KIND` ou `INT_DIR`. `FILE` accepte :

- `certs/example.cert.pem` ou `newcerts/1000.pem`, relatifs à l’autorité ;
- `intm-web-ca/certs/example.cert.pem`, relatif à l’espace de travail, y compris par un
  alias interne d’autorité, uniquement si l’autorité résolue correspond au sélecteur ;
- un chemin absolu contenu dans l’autorité sélectionnée.

Les autres chemins relatifs simples restent relatifs à l’autorité. Un chemin relatif
comportant un préfixe d’intermédiaire avant `/certs/` ou `/newcerts/` est traité comme
relatif à l’espace de travail ; un préfixe qui ne correspond pas provoque un échec, sans
supposer un autre émetteur. Les contrôles de confinement et de liens symboliques
s’appliquent à toutes les formes. Exemples :

```sh
make verify KIND=web FILE=certs/example.cert.pem
make revoke KIND=web FILE=intm-web-ca/certs/example.cert.pem REASON=superseded
```

Un `CHAIN` non vide échoue désormais explicitement. Il n’existe aucune interface de
remplacement de chaîne : la vérification utilise la génération d’émetteur liée et l’ancre
de confiance racine de l’espace de travail. Make continue de transmettre CHAIN uniquement
pour que les usages existants non pris en charge reçoivent le même diagnostic au lieu
d’être ignorés silencieusement.

## Transport et validation des paramètres

Les paramètres publics de Make sont figés en valeurs littérales et exportés. Le code des
recettes lit des variables shell ; ni les fonctions Make contenues dans ces valeurs ni
les métacaractères shell ne sont évalués. Les noms de cibles à motif sont transportés de
la même manière. Les options de Make, les makefiles et les hooks explicites
ISSUE_CMD/PUBLISH_CMD restent du code d’opérateur de confiance, pas une API acceptant des
entrées non fiables.

La validation partagée s’exécute avant toute mutation de verrou ou d’arborescence. Les
options booléennes non vides acceptent 0/1 ; FORCE_NEW_KEY accepte aussi rotate. DAYS,
KEY_SIZE, DN_MAXLEN et les durées de CRL sont des entiers décimaux positifs (neuf
chiffres au plus) ; le délai de verrou, le seuil de renouvellement et un ROOT_PATHLEN non
vide admettent aussi zéro. Les valeurs vides conservent les valeurs par défaut
documentées, y compris le comportement particulier d’un ROOT_PATHLEN vide.

## Entrées partagées

| Entrée | Défaut | Signification |
| --- | --- | --- |
| `CN`, `C`, `O`, `OU` | CN de l’opération ; autres vides | Champs du sujet |
| `DN_MAXLEN` | 128 | Nombre maximal d’octets par champ CN/O/OU |
| `KEY_ALG` | ML-DSA-65 | ML-DSA-44/65/87, variantes SLH-DSA, RSA, EC, EdDSA, Ed25519, Ed448 ; casse et espaces normalisés |
| `KEY_SIZE` | 4096 | Taille du module RSA ; au moins 2048 bits pour la génération et la réutilisation |
| `KEY_CURVE` | prime256v1 | Courbe EC ; aussi secp384r1 ou secp521r1 |
| `KEY_EDDSA` | Ed25519 | Variante lorsque EdDSA générique est sélectionné |
| `DAYS` | selon l’opération | Durée de vie demandée du certificat |
| `ROOT_PATHLEN` | 1 | Contrainte de la racine ; explicitement vide, elle est omise ; 0 bloque l’émission d’intermédiaires et de certificats finaux |
| `ROOT_CNF` | root/openssl.cnf | Entrée du générateur racine, créée si elle manque et installée sous root/openssl.cnf, seule politique lue par les autres commandes. Un fichier invalide, ou différent d’une politique déjà installée, est refusé |
| `OPENSSL` | openssl | Exécutable du backend, transmis littéralement par l’environnement |
| `CERTNIFY_PROFILES_DIR` | workspace/profiles | Répertoire source des fragments |
| `QUIET_OPENSSL` | 1 pour l’émission et la révocation publiques | Masque les sorties normales du backend ; les messages du toolkit et la sortie d’erreur d’une commande en échec restent |
| `DEBUG` | 0 | Traces supplémentaires dans les scripts qui le prennent en charge |
| `LOCK_TIMEOUT` | 30 secondes | Attente du verrou partagé de l’espace de travail |

`ROOT_DIR` est affecté par la bibliothèque partagée à partir du parent physique de `bin` ; malgré certains commentaires, ce n’est pas un répertoire de données configurable.

## Contrôles d’émission

| Entrée | Défaut / comportement |
| --- | --- |
| `ACTION`, `TYPE` | `ACTION` l’emporte ; `TYPE` est un alias historique de l’action |
| `EXT_SECTION`, `PROFILE` | Priorité du wrapper : `EXT_SECTION` non vide > `PROFILE` > profil calculé ; le script cœur accepte les deux avec la même priorité de choix explicite |
| `SAN_DNS`, `SAN_IP`, `SAN_EMAIL`, `SAN_URI` | Listes vides, séparées par des virgules |
| `SAN` | Syntaxe combinée ; les défauts ne s’appliquent que si aucune liste SAN n’est fournie (chapitre 04) |
| `SMIME_MODE` | `combined` ; `legacy` sélectionne aussi smime ; `sign` / `encrypt` sélectionnent les profils spécialisés |
| `ARCHIVE_MODE` | `legacy` ; `seal`, `timestamp` / `timestamping` pris en charge |
| `FORCE_NEW_KEY` | `0` ; `1` sauvegarde une clé existante, conserve un jeu nommé par numéro de série et remplace la clé, la CSR, le certificat et la fullchain canoniques correspondants ; `rotate` préserve les artefacts canoniques. Avec `0`, une clé révoquée pour compromission est refusée (chapitre 05) |
| `ALLOW_DUPLICATE_CN` | 0 ; `1` contourne le refus d’un CN actif |
| `ALLOW_SIGN_WITH_REVOKED_INT` | 0 ; `1` contourne à la fois le contrôle de parent révoqué et celui du marqueur de désactivation |
| `AUTO_UPDATEDB` | 1 ; actualise les statuts d’expiration avant le contrôle des doublons |
| `REFRESH_CRL_BEFORE_ISSUE` | 0 ; génère en option la CRL de l’intermédiaire |
| `CRL_DAYS` | 7 pour la génération ordinaire de CRL |
| `REKEY_ON_ALG_CHANGE`, `REKEY_ON_REVOKE` | 1 pour la génération d’intermédiaire |
| `FORCE_REUSE_KEY`, `ROTATE_KEY`, `INTM_REVOKED`, `FORCE_REISSUE` | 0 ; contrôles d’intermédiaire |
| `REISSUE_IF_EXPIRES_BEFORE` | 2592000 secondes ; seuil de renouvellement d’un intermédiaire |

Les modes S/MIME et archive sont débarrassés des espaces superflus et mis en minuscules ; un mode invalide échoue même lorsqu’un profil explicite est fourni. Le rollover direct et Make utilisent tous deux ML-DSA-65 par défaut. Lorsque `KEY_ALG=EC` est demandé sans courbe, le rollover direct utilise secp384r1 tandis que Make fournit sa valeur globale par défaut prime256v1.

## Entrées de vérification, de révocation et de cycle de vie

La vérification utilise `FILE` ou `CN`, `VERIFY_CRL=0` et `VERIFY_MODE=normal|tolerate_revoked|info|strict`. Un `CHAIN` non vide est refusé ; la liaison de l’émetteur et la racine de l’espace de travail déterminent la confiance.

La révocation d’un certificat final utilise `FILE`, `SERIAL` ou `CN`. Celle d’un intermédiaire vise le certificat courant, ou un certificat précédent de la même autorité avec `SERIAL` (son numéro dans l’index racine) ; la révocation en masse refuse `SERIAL`. Toutes utilisent `REASON=cessationOfOperation`, `MAP_PRIV_WITHDRAWN_TO=cessationOfOperation` et `CRL_DAYS=7`. La révocation d’un certificat final utilise par défaut `CRL_UPDATE=1` ; les scripts directs d’intermédiaire et de révocation en masse utilisent `0`, tandis que Make fixe les trois à `1`. La sélection en masse utilise `LEAF_STATUSES=V` ; `V,E` inclut les lignes expirées. `DRY_RUN=1` est en lecture seule pour la révocation d’un certificat final, d’un intermédiaire ou en masse, la réémission par lot et la préparation de la CRL finale. Cette option ne donne pas de mode d’aperçu aux autres opérations.

Le cycle de vie utilise `INT_CN` pour le rollover (défaut Make `<TYPE EN MAJUSCULES> CA v2`), `LEGACY_DIR`, `ACTIVE_DIR`, `INPUT`, `OUT`, `INCLUDE_REVOKED=0`, `INCLUDE_EXPIRED=0`, `ISSUE_CMD`, `COL_SERIAL=1`, `COL_EXPIRES=2` et `COL_CN=3`. La publication de la CRL finale ajoute `CRL_DAYS=90`, `CRL_HOURS` facultatif, `OUT_DIR=crl`, `FINAL_MODE=1`, `ALLOW_REMAINING_LEAFS=0`, `PUBLISH_CMD` facultatif accompagné obligatoirement de `PUBLISH_FETCH_CMD`, `PUBLISH_TIMEOUT=60` (1 à 3600 secondes pour l’ensemble des hooks), `ALLOW_ADMIN_HOOKS=0` (1 pour admettre tout hook d’administrateur), `DRY_RUN=0` et `FINAL_CRL` pour reprendre une CRL versionnée existante. Le rapport de reprise utilise par défaut `RECOVERY_ACTION=report` ; l’acquittement exige `RECOVERY_ACTION=acknowledge`, le `RECOVERY_ID` exact et un `RECOVERY_NOTE` non vide (chapitre 08).

La plupart des interrupteurs ne s’activent que pour la chaîne littérale `1`. Une réimplémentation devrait valider des options typées plutôt qu’accepter silencieusement des valeurs arbitraires. L’interface shell ne garantit pas une validation uniforme de toutes les options.

## Options d’exploitation courante (étape 2)

- CLEAN_APPLY=0 (défaut) : clean est un aperçu en lecture seule. CLEAN_APPLY=1 revalide
  tous les candidats sous le verrou de l’espace de travail, puis supprime uniquement les
  répertoires listés. La racine et les autorités intm-* reconnues au premier niveau
  doivent passer les contrôles de configuration et d’état ; out est le répertoire fixe
  des sorties générées. Un candidat qui est un lien symbolique ou n’est pas un répertoire
  provoque un échec ; les répertoires intm-* sans openssl.cnf sont conservés. Les chemins
  d’autorité personnalisés ne sont pas découverts. DRY_RUN=1 est incompatible avec
  CLEAN_APPLY=1. La suppression est séquentielle, pas transactionnelle : une erreur du
  système de fichiers après une première suppression ne permet pas de restaurer ce
  répertoire. Les sauvegardes restent à la charge de l’opérateur.
- VERIFY_DNS, VERIFY_IP, VERIFY_EMAIL, VERIFY_URI ou VERIFY_SUBJECT : au plus une identité
  attendue littérale, indépendante du CN servant à sélectionner un certificat.
  VERIFY_PURPOSE sélectionne sslclient, sslserver, nssslserver, smimesign, smimeencrypt,
  crlsign, any, ocsphelper, timestampsign ou codesign (prise en charge par le backend
  requise).
- VERIFY_MODE=strict exige une identité et un usage autre que any. Il active la
  couverture CRL de toute la chaîne quel que soit VERIFY_CRL, exige le type d’identité
  dans le SAN (sauf VERIFY_SUBJECT RFC2253 explicite) et ajoute la validation X.509
  stricte et celle de l’autosignature de la racine.
- CRL_HISTORY=1 avec crl-all inclut la racine et tous les émetteurs courants ou conservés
  découverts, répertoires historiques compris. Avec crl, il inclut la racine et les
  générations de l’autorité sélectionnée. ISSUER_ID ne peut pas être combiné à cette
  option. CRL_DAYS (7 par défaut) s’applique à tout l’ensemble historique renouvelé,
  racine comprise.

Ces nouvelles valeurs Make utilisent le même transport littéral par l’environnement que
les autres entrées publiques. CLEAN_APPLY et CRL_HISTORY n’acceptent que 0/1. Les modes
ordinaires existants de CRL et de vérification conservent leur périmètre par défaut. Voir
les chapitres 05 et 06 pour les refus de validité, la vérification stricte et les limites
d’échec du renouvellement historique.

## Contrôles de maintenance

`RECOVERY_ACTION=report|resume|relocate|acknowledge` sélectionne le mode du script direct
de reprise. Report est le défaut et ne crée aucun verrou. Resume exige un plan
d’installation vérifié et complet, et prend le verrou de l’espace de travail. Relocate
affiche un aperçu par défaut ; `RELOCATE_APPLY=1` l’applique et est incompatible avec
`DRY_RUN=1`. `AUTO_RECOVER=1` autorise l’achèvement d’un plan vérifié avant la prochaine
commande verrouillée ; le défaut est 0. Il ne change jamais le caractère en lecture seule
de `DRY_RUN=1`. `RECOVERY_ID` et `RECOVERY_NOTE` restent obligatoires pour un acquittement
manuel.

VERIFY_ATTIME sélectionne un nombre canonique et non négatif de secondes Unix, jusqu’à
l’année 9999, pour la validité des certificats et des CRL. La correspondance d’URI est
exacte et sensible à la casse ; celle du sujet utilise la représentation RFC2253 complète
sans `subject=`.

## Dépendance de durabilité à l’exécution

Les commandes qui modifient la PKI exigent `python3` (3.8+) pour des barrières de
persistance contrôlées sous Linux et macOS. Aucune option ne permet de les désactiver ni
de les rendre facultatives. L’absence de Python ou une barrière initiale non prise en
charge provoque un échec avant d’admettre toute mutation ; un échec ultérieur de barrière
maintient l’opération bloquée pour revue. Une opération interrompue peut laisser
`.recovery/power-loss`, y compris lorsqu’aucun journal d’émission n’existe ; le rapport,
la reprise vérifiée et l’acquittement explicite conservent l’interface `RECOVERY_ACTION`
existante. Voir le chapitre 08 et les guides de reprise pour les limites d’admission et
de qualification.

## Maintenance des sources

`make version` affiche le VERSION du toolkit. `make version-bump LEVEL=patch|minor|major`
l’incrémente explicitement sans initialisation de PKI, OpenSSL ni Git. LEVEL n’a pas de
valeur par défaut ; une valeur vide ou non prise en charge échoue. Ce sont des commandes
de maintenance des sources, pas des opérations de PKI. Voir le
[chapitre 11](guides/versioning-fr.md) pour les contrats exacts de version, de changelog
et d’archive.

## Sélecteur d’espace de travail nommé

`PKI=certnify-<slug>` sélectionne un enfant direct nommé de la base d’installation pour
toutes les cibles Make opérationnelles et les scripts directs. La différence entre valeur
omise et valeur vide est significative. `make pki-name CN=...` calcule le nom initial sans
mutation ; `make pki-info PKI=...` résout en JSON les chemins faisant autorité et la
présence des gardes. Le moteur possède les deux interfaces ; les clients ne doivent pas
dupliquer les règles de nommage ou de chemin. Voir
[Espaces PKI nommés](guides/named-pki-fr.md) pour l’admission des dispositions
historiques et mixtes.
