# 04 — Cryptographie et profils

[English](04-cryptography-and-profiles.md)

## Backend et clés

L’initialisation partagée accepte les versions stables d’OpenSSL 1.1.1 (y compris leurs
lettres de correctif en minuscules), 3.x et 4.1.x, et refuse LibreSSL ainsi que les autres
familles de versions. Voir la
[politique d’admission sur bannière complète](09-compatibility-and-limitations-fr.md#admission-du-backend-openssl)
et les [preuves de prise en charge](09-compatibility-and-limitations-fr.md#prise-en-charge-dopenssl-et-preuves).
L’admission ne dit rien de la durée de support assurée par les éditeurs.

Par défaut, Certnify fournit une PKI **Quantum-Safe** utilisant **ML-DSA-65** (Module-Lattice Digital Signature Algorithm), NIST FIPS 204. Les autres algorithmes de cryptographie post-quantique (PQC) pris en charge comprennent ML-DSA-44, ML-DSA-87 et les signatures sans état fondées sur le hachage **SLH-DSA**, NIST FIPS 205 (variantes SHA2/SHAKE).

**ML-KEM**, NIST FIPS 203, est un mécanisme d’encapsulation de clé : il ne peut signer ni un certificat ni la CSR qu’exige chaque parcours d’émission. `KEY_ALG=ML-KEM-*` est donc refusé pour les racines, les intermédiaires et les certificats finaux avant toute modification d’un artefact d’autorité.

L’admission d’un backend n’implique pas la prise en charge du post-quantique. Avant de générer une nouvelle clé ML-DSA ou SLH-DSA, l’émission d’une racine, d’un intermédiaire ou d’un certificat final et le rollover créent une clé jetable et signent une CSR jetable avec le backend sélectionné. Un échec arrête la commande avant toute création de clé, de certificat ou de journal de reprise et avant tout déplacement d’autorité. Les clés réutilisées ne sont pas sondées, pas plus que les familles classiques, que tout backend admis fournit.

Pour la rétrocompatibilité avec les systèmes classiques, RSA (4096 bits par défaut, 2048 bits au minimum), EC (prime256v1, secp384r1, secp521r1) et EdDSA (Ed25519, Ed448) restent entièrement pris en charge lorsqu’ils sont demandés explicitement par `KEY_ALG`. L’émission et la vérification ordinaire de chaîne utilisent explicitement le niveau d’authentification 2 d’OpenSSL. Aucune phrase secrète n’est demandée et aucun chiffrement de clé n’est configuré.

SHA-256 est l’empreinte configurée pour les demandes et signatures RSA/EC. Le générateur de la racine omet l’option d’empreinte explicite lorsque la clé réellement réutilisée ou générée est EdDSA. Les autres parcours transmettent encore les options SHA-256 ; les combinaisons algorithme/backend exigent des tests d’interopérabilité explicites. L’algorithme de signature est déterminé par la clé de l’autorité signataire, pas par le type de clé publique du certificat final.

Une réimplémentation doit utiliser une bibliothèque ou un backend cryptographique maintenu pour la génération de clés, l’aléa, l’ASN.1, les signatures et la validation. Elle ne doit pas implémenter de primitives cryptographiques à partir de ces descriptions de parcours.

## Sujets

Le CN est obligatoire une fois les valeurs par défaut appliquées ; C, O et OU sont facultatifs. Supprimer les espaces en début et en fin ; refuser les caractères de contrôle et les espaces ASCII consécutifs dans CN/O/OU ; imposer `DN_MAXLEN` octets, 128 par défaut, par champ. C doit compter exactement deux lettres ASCII majuscules lorsqu’il est présent ; son appartenance à une liste réelle de pays n’est pas vérifiée.

La section de DN de la demande générée suit l’ordre C, O, OU, CN, en omettant les entrées facultatives vides. Les octets du sujet doivent être de l’UTF-8 valide (contrôlé avec iconv). Les demandes utilisent explicitement -utf8 ainsi qu’un masque de chaînes limité à UTF-8. La comparaison canonique rend CN, OU, O, C dans l’ordre RFC2253 en échappant barre oblique inverse, virgule, plus, guillemet, chevrons, point-virgule, dièse initial et espaces en bordure. Les signes égal restent littéraux dans les valeurs. Les comparaisons utilisent RFC2253 avec une sortie UTF-8 et sans échappement des octets de poids fort, des deux côtés. Aucune normalisation Unicode ni conversion de casse n’est appliquée.

`policy_strict` de la racine et `policy_loose` de l’intermédiaire exigent toutes deux commonName et traitent pays, état, localité, organisation et unité organisationnelle comme facultatifs. Le nom de la politique racine n’implique pas que l’organisation ou le pays doive correspondre à l’émetteur.

## Matrice exacte des extensions

Tous les profils finaux comportent `basicConstraints = CA:false` critique, `subjectKeyIdentifier = hash` non critique et `authorityKeyIdentifier = keyid,issuer` non critique. Leur usage de clé est critique. L’EKU est non critique sauf indication contraire. « Absent » signifie que l’extension est omise, pas qu’elle est vide.

| Profil | Usage de clé | Usage étendu de clé | Extensions supplémentaires |
| --- | --- | --- | --- |
| server_cert / server_rsa | digitalSignature, keyEncipherment | serverAuth | nsCertType=server; nsComment="OpenSSL Generated Server Certificate" |
| server_ec | digitalSignature | serverAuth | Aucune |
| client_cert / client_rsa / usr_cert | digitalSignature, keyEncipherment | clientAuth | Aucune |
| client_ec | digitalSignature | clientAuth | Aucune |
| code_sign | digitalSignature | codeSigning | Aucune |
| smime | digitalSignature, keyEncipherment | emailProtection | Aucune |
| smime_sign | digitalSignature | emailProtection | Aucune |
| smime_encrypt | keyEncipherment | emailProtection | Aucune |
| archive / archive_seal | digitalSignature | Absent | Aucune |
| timestamping | digitalSignature, nonRepudiation | **critique**, timeStamping uniquement | Aucune |

Racine `v3_ca` : SKI hash ; AKI `keyid:always,issuer` ; contraintes de base critiques CA=true avec longueur de chemin configurable ; usage critique keyCertSign+cRLSign. Intermédiaire `v3_intermediate_ca` : mêmes identifiants et usages, CA=true critique et pathlen=0. Aucun des deux profils d’AC ne définit d’EKU.

Le comportement SKI `hash` d’OpenSSL et le comportement conditionnel identifiant de clé/émetteur de l’AKI doivent être comparés au moyen des extensions décodées dans les tests entre backends. Les empreintes SPKI SHA-256 utilisées par les contrôles d’intégrité du toolkit sont distinctes de la génération du SKI.

Aucun profil fourni ne définit d’AIA, de points de distribution de CRL, de politiques de certificat, de contraintes de nom ou d’URL OCSP. La production locale de CRL ne permet pas aux clients distants de les découvrir automatiquement.

## Compatibilité des profils finaux

Les profils serveur/client par défaut dépendent de la clé réellement réutilisée ou
générée. RSA utilise server_cert/client_cert ; les algorithmes PQC (ML-DSA, SLH-DSA), EC et
les deux variantes EdDSA utilisent server_ec/client_ec. Les wrappers et l’appel direct de
gen-leaf partagent cette décision. Un appel direct sans ACTION utilise par défaut le
profil serveur et 397 jours ; il exige toujours un sélecteur d’autorité explicite. PROFILE
et EXT_SECTION sont des choix explicites, EXT_SECTION étant prioritaire.

Les profils demandés doivent décrire un certificat final (CA:false, sans usage de
signature d’AC). keyEncipherment/dataEncipherment exigent RSA parmi les clés prises en
charge ; RSA ne peut pas effectuer keyAgreement, et EdDSA/ML-DSA/SLH-DSA ne peuvent
effectuer ni chiffrement ni accord de clé. Par conséquent, smime_encrypt et le profil
historique combiné smime refusent les clés EC/EdDSA/ML-DSA/SLH-DSA ; utiliser un profil de
signature pour une clé réservée à la signature. En particulier, `make email` sans KEY_ALG
ni SMIME_MODE associe le défaut ML-DSA-65 au profil smime : la commande est refusée avant
toute mutation, en nommant KEY_ALG=RSA et SMIME_MODE=sign. Une clé EC réutilisée reste EC
lorsque KEY_ALG=RSA est demandé sans forcer une nouvelle clé. Le profil est sélectionné en
conséquence ; un profil explicitement incompatible échoue avant la signature.

## Catégories d’émission des autorités

L’émission impose la catégorie de l’autorité indépendamment des options de routage de
l’appelant. Le `ca.meta` de l’autorité résolue (ou, s’il est absent, l’ancien `meta`) fournit
`KIND` ; une valeur en double, vide, inconnue ou contradictoire provoque un refus. Les
répertoires canoniques `intm-{web,auth,code,smime,archive,generic}-ca` identifient aussi la
catégorie pour les anciennes métadonnées sans KIND. Un répertoire personnalisé sans KIND
enregistré exige une revue ou une restauration hors ligne explicite selon le chapitre 01.
Les métadonnées sont analysées comme des données, jamais sourcées. Les alias utilisent
l’autorité résolue. Les autorités existantes ne peuvent pas changer de catégorie par
gen-intm, rollover ou rollback. Les nouvelles autorités n’acceptent que les six
catégories ; un appel direct à gen-intm sans catégorie ni nom conventionnel enregistre
generic (la cible Make intermediate utilise web par défaut).

| Catégorie | EKU final autorisé |
| --- | --- |
| web | serverAuth uniquement |
| auth | clientAuth uniquement |
| code | codeSigning uniquement |
| smime | emailProtection uniquement |
| archive | timeStamping uniquement, ou absent pour archive/archive_seal |
| generic | Aucune restriction d’EKU propre à la catégorie |

Pour les catégories restreintes, une action explicite doit aussi correspondre à la
catégorie. PROFILE/EXT_SECTION et les options de routage ne peuvent pas contourner cette
politique. Les sections personnalisées restent prises en charge lorsque leur EKU compilé
correspond au tableau. Avant la maintenance de l’AC, la création de la clé ou la signature,
un certificat à clé jetable compile le profil installé ; les contrôles du DER décodé
refusent les EKU incorrects, absents, multiples ou sans restriction ainsi que les
extensions en double, y compris sous forme d’alias OID numériques. Le certificat final
signé est contrôlé à nouveau ; une discordance après signature bloque la publication et
conserve les preuves de reprise. La migration par lot avec préservation contrôle tous les
profils de destination avant de réserver la moindre ligne, y compris en aperçu, et
l’émission enfant effectue un nouveau contrôle sous son propre verrou. Un ISSUE_CMD
personnalisé reste du code d’opérateur privilégié, hors de ces garanties.

Il s’agit d’une politique d’émission imposée par Certnify, pas d’une frontière
cryptographique entre domaines de confiance. Les certificats d’AC n’ont toujours aucune
contrainte d’EKU ou de nom propre à leur catégorie. Les certificats existants ne sont ni
modifiés ni révoqués. generic est délibérément sans restriction ; archive/archive_seal
n’ont pas d’EKU, donc aucune isolation par usage côté client ne peut être déduite de ces
profils. L’usage d’une clé privée hors de Certnify et l’altération des métadonnées ou de la
configuration échappent à cette garde. Une isolation plus forte exige des clés protégées
séparément, des ancres de confiance convenablement contraintes et une qualification de la
validation propre à chaque client.

L’action générique dédiée exige un PROFILE/EXT_SECTION explicite et une autorité générique.
Elle utilise 397 jours par défaut et n’ajoute aucun SAN implicite tiré du CN. Elle applique
les mêmes contrôles de compatibilité de clé, de CA:false et d’extensions compilées et
signées ; elle n’introduit pas de nouveau profil final universel et n’affaiblit pas les
catégories spécialisées.

## Contrat SAN

Une liste SAN ou SAN_* explicite et non vide fait autorité : aucun SAN par défaut tiré du
CN n’est ajouté. En l’absence de SAN, server utilise par défaut DNS:CN ; user/email
utilisent email:CN lorsque le CN contient @. Les autres actions n’ont pas de nouveau SAN
par défaut.

SAN accepte des entrées DNS:, IP:, email: et URI: séparées par des virgules ; une valeur
sans préfixe signifie DNS. La reconnaissance du type est insensible à la casse. Les apports
de SAN et de SAN_* sont combinés et dédoublonnés dans l’ordre. Les types inconnus, entrées
vides, caractères de contrôle et valeurs mal formées échouent au lieu d’être ignorés
silencieusement. Les valeurs URI conservent leurs deux-points ; une adresse IPv6 est
fournie sans crochets comme valeur IP. Les valeurs SAN sont mises entre guillemets lors de
leur rendu dans la configuration OpenSSL.

Le sous-ensemble pris en charge est volontairement borné : labels DNS ASCII (punycode pour
les noms internationaux), point final facultatif et caractère générique complet le plus à
gauche ; octets IPv4 et groupes IPv6, y compris les formes compressées et mappées ; partie
locale d’adresse électronique simple et sans guillemets avec un domaine DNS ; schéma URI
ASCII suivi d’une valeur non vide sans espace, guillemet ni barre oblique inverse. Les
virgules délimitent les entrées et doivent être encodées dans les valeurs URI. Cela ne
prétend ni à une validation complète des adresses et URI selon les RFC, ni à une
autorisation des noms d’hôtes. La sémantique des extensions de certificat reste soumise au
profil installé sélectionné.

## Configurations complètes et versionnées

Les nouvelles configurations sont assemblées dans un fichier temporaire voisin de leur
destination, validées, puis renommées à leur place. L’absence d’un fragment requis ou un
basicConstraints/keyUsage natif invalide ne peut pas laisser un openssl.cnf partiel
installé. Les fichiers temporaires sont supprimés lors d’un échec normal. La validation
contrôle les sections requises, les références de politique CA/req, les liaisons de
chemins, les valeurs par défaut requises de l’AC et les contraintes des extensions
natives. Les définitions historiques répétées à l’identique sont acceptées ; les valeurs
contradictoires sont refusées. Les configurations existantes auxquelles manquent des
sections de politique requises sont refusées, au lieu d’être jugées valides du seul fait
qu’un fichier existe.

Les fichiers générés contiennent les commentaires `CERTNIFY_POLICY_SCHEMA=1` et
`CERTNIFY_INITIAL_POLICY_SHA256`. L’empreinte initiale porte sur les octets assemblés avant
l’ajout de ces commentaires. Les configurations natives existantes, complètes mais sans
version, restent utilisables. Les déclarations natives keyUsage inconnues ou indirectes
exigent une migration explicite plutôt qu’une supposition implicite de politique.

Modifier les fragments sources des profils n’affecte que les **nouvelles
configurations**. La génération ordinaire conserve octet pour octet la configuration
existante de l’opérateur. Aucun parcours contrôlé du toolkit ne gère les mises à jour de
politique. Ne pas modifier la configuration installée pendant les opérations. Pour une
maintenance hors ligne revue séparément, conserver la configuration précédente, relire les
sections modifiées et la sémantique des extensions, et qualifier d’abord le changement
dans une copie jetable. Le toolkit la valide à l’opération suivante et ne remplace pas
silencieusement les personnalisations par de nouveaux modèles. La validation structurelle
n’est ni une approbation de politique ni une validation exhaustive d’une syntaxe
d’extension OpenSSL arbitraire ; OpenSSL valide toujours l’opération réelle de CSR ou de
certificat demandée.

Chaque nouveau certificat final archive la configuration installée exacte sous
`policies/<sha256>.cnf` (0444). Une archive existante contradictoire provoque un refus.
`issuers/<serial>.policy` (0444) enregistre SCHEMA=1, POLICY_SHA256, EXT_SECTION et l’ALG
effectif. Ce sont des fichiers supplémentaires ; la liaison d’émetteur d’origine, sur deux
lignes, reste inchangée. Les copies historiques conservent leurs chemins d’origine et
constituent des preuves, pas des configurations à exécuter après un déplacement de
répertoire. Aucune version historique de politique n’est inventée pour les anciens
certificats finaux. Des reçus de politique ou de nom peuvent subsister après un échec
ultérieur ; le chapitre 08 définit la limite de reprise.

## Comportement des demandes et de la validité

Les valeurs DN/SAN sont mises entre guillemets comme données de configuration OpenSSL. Les
entrées d’extension SAN sont émises dans l’ordre DNS, IP, email, URI avec des indices
croissants. L’intermédiaire utilise copy_extensions=copy. Avant la maintenance de l’AC ou le
remplacement de la clé, la demande et toute déclaration SAN du profil sélectionné sont
compilées dans des CSR temporaires avec une clé EC jetable (jamais une clé d’autorité). Des
ensembles non vides contradictoires sont refusés. Un SAN présent seulement dans le profil
devient l’ensemble effectif lorsque la demande n’en contient aucun. Les ensembles
concordants sont admis, y compris les sections SAN indirectes d’un profil. Une syntaxe SAN
mal formée pour le backend échoue à ce stade préalable.

Les ensembles DNS/IP/email/URI décodés sont comparés sans tenir compte de l’ordre ni des
doublons ; la casse DNS est uniformisée et les graphies IP sont normalisées par OpenSSL.
Les valeurs URI et email conservent leur casse. Les types SAN de profil non pris en charge
provoquent un refus. Les sections internes certnify_request_san, certnify_request_names et
certnify_san_check sont réservées ; les sections alt_names/req_ext de l’opérateur ne
peuvent pas ajouter de noms à une demande explicite. Après la signature, l’ensemble SAN
décodé du certificat doit être égal à l’ensemble effectif avant l’installation du
certificat ou d’une clé de remplacement. Une discordance conserve pour revue le journal en
attente ainsi que l’index et l’historique validés ; elle ne réinitialise jamais le numéro
de série. Il n’y a ni preuve de contrôle du domaine, ni conversion IDNA, ni autorisation
applicative. Une durée demandée est refusée si elle dépasse la plus courte durée restante
de la chaîne d’émission. La validité courante de l’émetteur et ses contraintes de signature
sont contrôlées avant toute mutation ; des dates de signature explicites maintiennent le
notAfter émis dans cette limite. Aucune réduction silencieuse de durée n’est appliquée
(chapitre 05). Voir le chapitre 10 pour des tests sémantiques plutôt qu’une comparaison des
signatures octet par octet.
