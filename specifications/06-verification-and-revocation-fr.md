# 06 — Vérification, révocation et CRL ordinaires

[English](06-verification-and-revocation.md)

## Sélection et confiance

La vérification exige INT_DIR ou KIND, même avec FILE. Les règles de FILE figurent au
chapitre 02 ; CN utilise la sélection exacte dans l’index du chapitre 03 et les certificats
archivés par numéro de série, avec un repli sur le fichier nommé de même numéro uniquement
lorsque c’est approprié. Un CHAIN non vide échoue. La génération d’émetteur liée est un
élément de chaîne non fiable et la racine physique de l’espace de travail est l’ancre de
confiance, quelle que soit la profondeur du répertoire. Les noms d’émetteur ne suffisent pas
à établir l’appartenance. VERIFY_DNS, VERIFY_IP et VERIFY_EMAIL fournissent une identité
attendue explicite par les options verify_hostname, verify_ip ou verify_email d’OpenSSL.
VERIFY_PURPOSE fournit un usage applicatif explicite ; un usage non pris en charge par le
backend échoue. VERIFY_URI compare exactement un SAN URI complet, en respectant la casse et
sans normalisation. VERIFY_SUBJECT compare exactement le sujet RFC2253 complet (sans le
préfixe OpenSSL `subject=`), y compris pour les certificats sans SAN. Les cinq sélecteurs
d’identité s’excluent mutuellement. Une discordance d’URI ou de sujet est un échec du
contrôle préalable dans tous les modes. La comparaison du sujet n’est pas un épinglage de
certificat. VERIFY_ATTIME accepte un nombre canonique et non négatif de secondes Unix,
jusqu’à 253402300799 (année 9999). La validation des certificats et des CRL utilise ce même
instant de référence. Les CRL conservées doivent couvrir cet instant ; aucune CRL historique
n’est téléchargée ni reconstruite, et ni la date passée de signature ni la politique de
confiance passée ne sont établies.

## Vérification CRL stricte

`VERIFY_CRL=0` vérifie la chaîne de certificats sans contrôler la révocation.
`VERIFY_CRL=1` exige à la fois la CRL de la racine de l’espace de travail et celle de
l’émetteur du certificat final sélectionné. Après un remplacement de clé sur place, cette
dernière est la CRL de la génération historique. Il n’existe aucun repli implicite sur la
racine seule ou l’émetteur seul.

Chaque CRL requise doit être une unique CRL PEM, porter le nom d’émetteur attendu, être
vérifiable avec la clé publique de cet émetteur et satisfaire
`lastUpdate <= instant de référence < nextUpdate`. Sont refusées les CRL absentes, mal
formées, expirées, postdatées, d’un mauvais émetteur ou à signature invalide. Ce contrat
porte sur des fichiers locaux ; le toolkit ne télécharge pas d’URL de CRL. Les deux CRL
validées sont réunies dans un ensemble PEM temporaire, fourni une seule fois avec
`-CRLfile` et `-crl_check_all`. Cet ensemble est supprimé à la sortie.

La validation ordinaire de la chaîne utilise explicitement le niveau d’authentification 2
(contrôles de robustesse des clés compris) et s’exécute indépendamment avant la validation
CRL de la chaîne, afin qu’un diagnostic de révocation ne puisse pas masquer un autre échec
de chaîne. Le code de sortie du backend détermine le succès, indépendamment d’une
sous-chaîne `OK` ou d’un nom de fichier trompeur. Seuls des diagnostics OpenSSL ancrés
portant l’erreur numérique 23, sans autre erreur numérique de validation et avec une chaîne
par ailleurs valide, sont classés `REVOKED`. Tous les autres échecs du backend sont classés
`ERROR`. La commande affiche séparément le statut et le code de sortie du backend. Après une
vérification menée à terme, `VERIFY CHECKS` indique la couverture demandée, pas le résultat
de chaque contrôle : la vérification peut s’arrêter sur un échec antérieur. Elle liste
chain=required, revocation=not-requested/full-chain-crl, identity=not-requested ou le type
d’identité sélectionné, et purpose=not-requested ou l’usage demandé. Un résultat OK sans
révocation, identité ou usage précis comporte un rappel explicite de périmètre. L’usage
`any` n’est pas un usage applicatif précis. Ce compte rendu ne change ni les valeurs par
défaut, ni les statuts, ni les codes de sortie. CN et KIND restent des sélecteurs, jamais des
attentes applicatives déduites.

| Mode | OK | REVOKED | ERROR d’une vérification menée à terme par le backend |
| --- | --- | --- | --- |
| `normal` | succès | échec | échec |
| `strict` | succès | échec | échec |
| `tolerate_revoked` | succès | succès | échec |
| `info` | succès | succès | succès (compte rendu seulement) |

Le vérificateur direct renvoie 0 en cas de succès et 2 pour une vérification menée à terme
mais refusée par le mode. Un mode inconnu échoue à la validation des entrées. Make peut
envelopper un échec de script dans son propre code. Les échecs d’entrée et de contrôle
préalable restent non nuls dans **tous** les modes. En particulier, `info` ne dispense pas
des CRL requises absentes ou invalides, d’un certificat d’entrée mal formé, d’un historique
d’émetteur non résolu, d’options non prises en charge ou de sélecteurs invalides. Un succès
en simple compte rendu ne prouve pas la validité du certificat ; consulter `VERIFY STATUS`.

## Vérification applicative stricte

VERIFY_MODE=strict exige exactement une identité attendue et un usage précis (autre que
any). Il active toujours les CRL de toute la chaîne, même si VERIFY_CRL=0 a été transmis.
Sauf VERIFY_SUBJECT explicite, il exige la présence du type d’identité sélectionné dans le
SAN, de sorte qu’un repli sur le CN ne peut pas satisfaire la vérification stricte. Les
appels ordinaire et CRL au backend comportent tous deux les contrôles d’identité et d’usage,
-x509_strict et -check_ss_sig. Toute entrée manquante, erreur du backend, discordance
d’identité ou d’usage, ou révocation donne un résultat non nul. Les modes
normal/tolerate_revoked/info peuvent aussi demander des contrôles d’identité et d’usage,
avec leur sémantique de sortie existante ; info reste un simple compte rendu. La
correspondance des hôtes et la sémantique des caractères génériques viennent d’OpenSSL ; les
noms attendus ne peuvent pas eux-mêmes contenir de caractère générique.

## Installation de CRL validées

Toutes les écritures de CRL du toolkit utilisent la même fonction de génération et de
publication : CRL isolées de la racine, courantes ou historiques, actualisation avant
émission, actualisation après révocation d’un certificat final, d’un intermédiaire ou en
masse, et étape PEM de la publication de la CRL finale.

La génération écrit dans un fichier temporaire unique du répertoire de sortie. Un résultat
non nul du backend, une sortie invalide, une signature ou un émetteur incorrects, ou une
fenêtre de validité invalide empêchent l’installation. Une sortie réussie reçoit le mode
0444 et remplace le chemin installé par renommage. Les CRL existantes restent intactes en
cas d’échec de génération ou de validation, et la sortie temporaire est supprimée lors d’un
échec normal et des signaux traités. Un lien symbolique latest interne existant est
remplacé, sans écraser sa cible historique. Si le pendant DER ca.crl courant existe,
générer ses nouveaux octets avant d’installer l’un ou l’autre format et remplacer aussi son
entrée de répertoire. Les PEM, DER et empreintes archivés restent inchangés. Un échec de
conversion préserve les deux sorties courantes, même si le compteur de CRL peut avancer.
Les deux renommages finaux ne sont pas atomiques ensemble. Un répertoire n’est pas une
destination de CRL valide.

Un échec de `AUTO_UPDATEDB=1` et celui d’une actualisation de CRL demandée avant émission
interrompent explicitement l’émission du certificat final. Ils n’installent plus de CRL
vide et ne laissent plus l’opération continuer silencieusement. Ces opérations ne sont pas
des retours arrière de la base : OpenSSL peut mettre à jour sa base ou consommer un numéro de
CRL avant un échec ultérieur. Ne pas réinitialiser les compteurs pour masquer des trous. Un
renommage atomique n’est une promesse ni de durabilité en cas de coupure ni de transaction
sur plusieurs artefacts. La publication de la CRL finale est spécifiée au chapitre 07 et la
reprise au chapitre 08.

## Révocation et appels répétés

Les motifs pris en charge sont `unspecified`, `keyCompromise`, `CACompromise`,
`affiliationChanged`, `superseded`, `cessationOfOperation`, `certificateHold` et
`AACompromise`. `privilegeWithdrawn` correspond à `MAP_PRIV_WITHDRAWN_TO` (par défaut
`cessationOfOperation`) ; la valeur de correspondance est elle aussi validée.

Un `REASON=removeFromCRL` explicite, sur les cibles visant un seul certificat final ou un
seul intermédiaire, ne lève qu’une ligne R dont le motif exact est `certificateHold`, avec un
certificat conservé et des preuves d’émetteur concordants. Il exige `CRL_UPDATE=1`. L’index
préparé ne change que cette ligne en V (ou E si elle est expirée), vide son champ de
révocation et rétablit sa localisation conservée. Une CRL complète est générée à partir de
cet index préparé, en consommant le véritable compteur de CRL. L’installation de l’index et
de la CRL validés est scellée dans un plan pouvant être repris avant publication. La reprise
ne régénère jamais la CRL et n’abaisse jamais son compteur ; son expiration est recontrôlée
avant l’installation.

Selon la [section 5.3.1 de la RFC 5280](https://www.rfc-editor.org/rfc/rfc5280#section-5.3.1), les entrées `removeFromCRL` n’ont leur place que dans les delta CRL.
Certnify retire plutôt l’entrée suspendue de la prochaine CRL complète. Les autres lignes
révoquées restent inchangées. Une préparation en échec peut consommer un numéro de CRL, mais
laisse inchangés l’index et la CRL installés et exige une revue en l’absence de plan complet.
Sont refusées les révocations permanentes, les lignes V/E ordinaires, la conversion de
`privilegeWithdrawn` en levée et les levées en masse. Répéter une levée terminée signale que
le certificat n’est plus suspendu. Distribuer la nouvelle CRL ; d’anciennes CRL en cache
peuvent encore signaler la suspension jusqu’à leur actualisation. Un certificat expiré n’est
jamais ranimé.

La suspension d’un intermédiaire crée un marqueur `.disabled` lié au certificat lorsqu’il
n’en existe aucun. La levée ne retire que ce marqueur correspondant ; les marqueurs
indépendants ou historiques restent soumis à la revue de l’opérateur. Les journaux et
l’historique d’index existants restent dans les reçus privés d’achèvement. Toute ambiguïté de
sélection exige toujours FILE ou SERIAL.

La révocation d’un certificat final ou d’un intermédiaire valide l’enregistrement durable
sélectionné. Un enregistrement R n’est pas soumis à nouveau à OpenSSL ; les appels répétés ne
réécrivent ni son motif ni sa date de révocation. La politique est la même pour les commandes
de certificat final, d’intermédiaire et de masse : `CRL_UPDATE=1` demande l’actualisation de
la CRL même si la révocation était déjà terminée ; `CRL_UPDATE=0` l’omet. La sélection en
masse reste contrôlée par `LEAF_STATUSES` ; les lignes déjà R sont signalées lorsqu’elles sont
sélectionnées.

Une erreur de révocation du backend ne donne pas lieu à une nouvelle tentative pour en
inspecter le texte. La commande échoue et invite l’opérateur à inspecter l’index, car une
validation a pu déjà avoir lieu. Un échec ultérieur d’actualisation de la CRL renvoie aussi
un code non nul et indique explicitement que la révocation reste validée. La CRL installée
précédente est préservée ; elle peut donc être devenue obsolète. Un nouvel appel avec
CRL_UPDATE=1 peut achever l’actualisation sans répéter la révocation. Les échecs de lignes
d’une opération en masse reçoivent toujours des résultats individuels et un statut global non
nul ; les lignes réussies ne sont pas annulées.

## Aperçus en lecture seule

`DRY_RUN=1` est pris en charge par la révocation d’un certificat final, d’un intermédiaire et
en masse, la réémission par lot et la préparation de la CRL finale. Il valide les entrées et
la sélection et présente les actions prévues sans créer de verrou d’espace de travail,
modifier les index, consommer des compteurs, créer de marqueurs de désactivation ou de reçus,
ni installer de CRL. L’analyse peut utiliser des fichiers temporaires hors de l’espace de
travail, supprimés à la sortie.

L’aperçu est une lecture indicative, pas un instantané transactionnel : un autre processus
peut modifier l’état pendant sa lecture. Le mode d’application prend toujours le verrou
normal et revalide l’état courant. Un aperçu ne réserve aucun numéro de série et n’autorise
pas une application ultérieure. Les autres commandes n’acquièrent pas de mode d’aperçu du
seul fait que cette variable d’environnement est définie.

## Révocation d’un certificat final ou d’un intermédiaire

La priorité de sélection d’un certificat final est FILE > SERIAL > CN. Valider l’émetteur, le
certificat et l’enregistrement durable sélectionnés, puis révoquer avec la clé de la
génération liée et l’index partagé de l’autorité. Normaliser la localisation R à unknown en
conservant le PEM archivé. CRL_UPDATE=1 actualise la CRL de cette génération d’émetteur.

La révocation du seul intermédiaire vise le certificat intermédiaire canonique dans la base
racine et crée .disabled ; elle ne modifie pas les lignes des certificats finaux. SERIAL
désigne à la place un certificat précédent de la même autorité, identifié par sa génération
conservée ; un numéro inconnu ou appartenant à une autre autorité est refusé. La révocation
d’un seul certificat précédent laisse actifs le certificat courant et l’émission.
L’actualisation de la CRL racine est facultative. Un répertoire historique restauré conserve
son état révoqué ou désactivé. La génération d’un intermédiaire de remplacement peut retirer
le marqueur de désactivation, mais ne peut pas annuler la révocation d’un ancien certificat.

Une compromission concerne la clé. Avec keyCompromise, CACompromise ou AACompromise, la
révocation d’un intermédiaire ou en masse révoque aussi tous les autres certificats non
expirés de l’index racine qui portent la même clé publique. Si le certificat courant en fait
partie, l’émission est désactivée. DRY_RUN=1 les indique sous la forme
`[SAME-KEY] serial=… status=planned`. Répéter la commande sur une cible déjà révoquée
complète les révocations manquantes. Les certificats finaux ne sont sélectionnés que par la
commande en masse. Un certificat conservé illisible est signalé `unresolved` : les
certificats connus sont tout de même révoqués et la CRL demandée actualisée, puis la commande
échoue, car la réponse n’est pas prouvée complète. Un certificat suspendu de cette clé reste
suspendu et produit un avertissement : il ne doit pas être libéré. La révocation d’un
certificat final ne concerne toujours que le certificat sélectionné.

## Révocation en masse

La commande prend un instantané des lignes sélectionnées et contrôle les certificats et clés
historiques avant de révoquer le parent. Un contrôle préalable en échec indique les numéros
concernés et `skipped_required` pour les lignes sélectionnées ; aucune révocation n’est
tentée. Un échec sur le parent signale aussi les certificats finaux requis comme omis. Un
enregistrement R durable est considéré comme déjà terminé, sans nouvelle tentative OpenSSL
fondée sur un message d’erreur.

Après la révocation du parent, un résultat est indiqué pour chaque certificat final
sélectionné. Les échecs du backend sont comptés et le traitement des certificats restants
continue. La commande globale échoue si un certificat requis échoue ; les révocations
validées le restent. Un échec d’actualisation de la CRL ou d’un autre traitement ultérieur
renvoie aussi un code non nul et n’annule pas les révocations. Les nouvelles exécutions
consultent l’état durable de l’index, de sorte que les certificats déjà révoqués ne sont pas
soumis à nouveau. La sélection par défaut reste V ; utiliser `LEAF_STATUSES=V,R` pour inclure
les lignes déjà traitées dans le compte rendu. L’aperçu ne réécrit pas les index.

## Commandes CRL ordinaires

crl-root utilise la validité de CRL de la configuration racine (normalement sept jours). crl
utilise CRL_DAYS (sept par défaut) pour l’intermédiaire sélectionné. ISSUER_ID sélectionne un
signataire historique conservé et le chemin de CRL de sa génération. crl-all parcourt les
répertoires intm-* dotés d’une configuration, autorités historiques comprises, mais pas la
racine. crl-show affiche au plus les 120 premières lignes du texte décodé de la CRL.
L’affichage des entrées révoquées de la racine est informatif ; ce n’est pas une API
structurée d’appartenance. `crl-root-revoked` renvoie un code non nul lorsque la CRL racine ne
peut pas être lue ou décodée, même si le backend émet une sortie partielle. Une CRL valide
sans entrée révoquée donne un affichage réussi sans entrée. Seul le statut « aucune
correspondance » du filtre d’affichage est toléré ; les erreurs du backend et du filtre
restent des échecs.

verify-intermediate-revoked exécute la vérification avec la CRL racine : un intermédiaire
valide et non révoqué réussit, un intermédiaire révoqué échoue. Son nom n’inverse pas la
notion de succès. Les opérations CRL ordinaires ne publient rien à distance et n’ajoutent pas
d’extensions de découverte.

`crl-show`, `show-intermediate-serial`, `crl-root-revoked` et `verify-intermediate-revoked`
utilisent l’admission en lecture, y compris leurs équivalents par script direct. Elles
prennent le verrou de l’espace de travail et conservent les contrôles d’admission de reprise
et de durabilité, mais ne créent aucune nouvelle intention d’écriture et ne synchronisent pas
l’arborescence. Un fichier spécial sans rapport n’empêche pas ces inspections. La génération
de CRL (renouvellement historique compris) et le nettoyage appliqué conservent l’admission en
écriture ; l’aperçu du nettoyage conserve son comportement existant sans mutation.

## Renouvellement explicite de la couverture historique

`make crl-all CRL_HISTORY=1 CRL_DAYS=7` renouvelle les CRL de la racine, des émetteurs
canoniques et des générations non canoniques conservées. La découverte comprend les autorités
intm-* configurées au premier niveau et les répertoires historiques. Un candidat de découverte
qui est un lien symbolique échoue au lieu d’élargir silencieusement le périmètre.
`make crl INT_DIR=pki-data/custom CRL_HISTORY=1` inclut plutôt la racine et l’autorité
personnalisée sélectionnée ; les chemins personnalisés ne sont pas découverts récursivement.
Les doublons de la génération canonique sont omis, car le chemin de la CRL courante assure
leur couverture. Toutes les générations conservées sont incluses, même expirées ; il s’agit
d’une maintenance de publication, pas d’une autorisation d’émettre.

Le contrôle préalable porte sur toute la liste sélectionnée : configuration et index,
chemins, empreintes de génération, clés d’émetteur et liaisons durables des certificats
finaux. Un élément historique manquant provoque un échec avant toute génération de CRL. Chaque
sortie prévue est indiquée. CRL_DAYS s’applique à toutes les sorties sélectionnées, racine
comprise. ISSUER_ID et CRL_HISTORY ne peuvent pas être combinés. Chaque sortie utilise la
fonction existante de remplacement validé. Un échec ultérieur du backend ou de l’installation
renvoie un code non nul en conservant les CRL déjà renouvelées et les compteurs consommés. Il
n’existe ni retour arrière multifichier ni garantie de publication distante. Le comportement
par défaut de crl-all reste limité aux CRL des intermédiaires canoniques, sans la racine.
