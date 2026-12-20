# 03 — Persistance et artefacts

[English](03-persistence-and-artifacts.md)

En mode nommé, le `workspace/` opérationnel ci-dessous est l’espace sélectionné
`<installation>/certnify-<slug>/`. Les sources et les modèles de profils restent dans la
base d’installation. Les verrous, la reprise, les exports et toutes les données d’AC sont
propres à chaque espace de travail. Voir
[Espaces PKI nommés](guides/named-pki-fr.md). La disposition directe historique reste
disponible selon les règles d’admission documentées.

## Disposition de l’espace de travail

```text
workspace/
  profiles/                       modèles de profils, dont root/base.cnf
  .locks/root-ca.lock/pid         indication du propriétaire du verrou
  .recovery/power-loss            barrière durable de commande en cours (JSON)
  .recovery/power-loss-error      témoin d’erreur de persistance, si inscriptible
  .recovery/power-loss-reviewed-<id>  reçu de revue explicite
  .recovery/pending/              journal d’opération interrompue
  .recovery/reviewed-<id>/         enregistrement de reprise acquitté
  .recovery/completed-<id>/        reçu d’installation vérifiée (artefacts privés)
  root/
    openssl.cnf
    ca.meta
    index.txt
    index.txt.attr                 géré par OpenSSL le cas échéant
    serial
    crlnumber
    private/ca.key.pem
    certs/ca.cert.pem
    newcerts/<SERIAL>.pem          intermédiaires émis par la racine
    crl/ca.crl.pem
  intm-<kind>-ca/
    openssl.cnf
    ca.meta                       métadonnées effectives des artefacts
    serial.last                   numéro de série du certificat intermédiaire courant
    index.txt
    serial                        prochain numéro de certificat final
    crlnumber
    .disabled                     garde locale d’émission, facultative
    private/ca.key.pem
    csr/ca.csr.pem
    certs/ca.cert.pem
    certs/ca.chain.cert.pem
    certs/chain.cert.pem           lien symbolique vers ca.chain.cert.pem
    private/<basename>.key.pem
    csr/<basename>.csr.pem
    certs/<basename>.cert.pem
    certs/<basename>.fullchain.cert.pem
    newcerts/<SERIAL>.pem
    crl/ca.crl.pem
    generations/<id>/ca.cert.pem
    generations/<id>/ca.key.pem
    generations/<id>/ca.crl.pem    si une CRL historique a été générée
    issuers/<serial>              liaison du certificat final à son émetteur
    issuers/<serial>.policy       référence de la politique finale effective
    policies/<sha256>.cnf         copie exacte de la configuration d’émission
    names/<stem>.cn               CN normalisé exact
    reissues/<id>                 reçu de lot
  intm-<kind>-ca-legacy-<timestamp>/
  intm-<kind>-ca-pre-rollback-<timestamp>/
  out/<kind>-leafs[-<timestamp>].tsv
```

La fonction d’initialisation de la racine ne crée pas de répertoire de CSR. OpenSSL peut créer des fichiers de sauvegarde comme `index.txt.old`, `serial.old`, ou des fichiers d’attributs ; ils constituent un état du backend, pas des enregistrements de substitution faisant autorité.

## Encodage, ordre et permissions

Les clés sont des clés privées PEM non chiffrées ; les demandes sont au format PEM
PKCS#10 ; les certificats sont au format PEM X.509. Les consommateurs analysent les
certificats au lieu de comparer les octets du texte PEM. Les chaînes d’intermédiaire
contiennent l’intermédiaire puis la racine ; l’alias relatif de compatibilité
`certs/chain.cert.pem` pointe vers `ca.chain.cert.pem`. Les fullchains de certificats
finaux contiennent le certificat final puis l’intermédiaire émetteur, sans la racine. Les
clés et les CSR sont des fichiers distincts.

L’implémentation utilise umask 077. Les clés de la racine et des certificats finaux ont
normalement le mode 0600, celles des intermédiaires et des générations 0400 ; les
certificats, chaînes, métadonnées, CRL, copies de politique et enregistrements de noms et
de liaisons installés ont le mode 0444. Les sauvegardes de clés finales utilisent 0600.
Les permissions existantes ne sont pas réparées de façon exhaustive ; un mode en lecture
seule n’équivaut pas à l’immuabilité. Le comportement lors d’un remplacement ou d’une
interruption est spécifié au chapitre 08.

## Identité CN et nom de fichier d’artefact

Le CN est une identité de certificat, pas du code shell ni du contenu de configuration.
Make exporte les valeurs d’identité et de SAN comme des données au lieu de les interpoler
dans le code shell des recettes ; le rendu du DN met entre guillemets et échappe les
métacaractères de configuration OpenSSL. Les appelants doivent toujours protéger leurs
arguments dans leur propre shell.

Les noms ASCII courants qui commencent par une lettre ou un chiffre et contiennent des
lettres, chiffres, espaces, point, souligné, @, + ou - conservent leur nom de fichier,
sauf noms réservés. Les autres CN utilisent `cn-<SHA256 du CN UTF-8 normalisé>` comme
radical d’artefact. Les motifs réservés sont ca, ca.*, ca-*, chain, chain.*, cn-*, srl-*
et rot-*, ainsi que les noms se terminant par .fullchain ; ils utilisent eux aussi la
forme hachée (comparaison insensible à la casse). Cela empêche des CN comme ca ou chain de
remplacer des artefacts d’autorité et évite les collisions dues à des remplacements avec
perte, par exemple A/B et A_B.

`names/<stem>.cn` contient le CN normalisé exact et passe en lecture seule après sa
création. Une correspondance contradictoire est refusée, y compris les alias d’un même nom
de fichier sur un système insensible à la casse. Les certificats nommés existants sont
comparés à l’identité de l’index avant la première réservation de leur nom. Une clé
existante sans certificat ne contient aucun CN ; sa réutilisation reste une association
fournie par l’opérateur.

Un certificat ultérieur portant sur un radical occupé utilise `srl-<serial>-<stem>`. Un
rotate forcé utilise un espace de noms temporaire rot- et aboutit au même espace de noms
par numéro de série. Les destinations existantes par numéro de série ne sont pas écrasées.
FORCE_NEW_KEY=1 conserve aussi un jeu complet clé/CSR/certificat/fullchain nommé par
numéro de série, puis remplace les chemins conventionnels après vérification ; une clé
privée existante est sauvegardée. Les conventions de suffixe des clés, CSR et certificats
restent sinon inchangées. Aucune simple recherche ne renomme un artefact existant.

La vérification par CN utilise désormais une sélection exacte dans l’index (une seule
correspondance active, à défaut une seule correspondance historique sans ambiguïté), comme
le faisait déjà la révocation. Les certificats archivés par numéro de série prennent en
charge les anciens noms bruts, y compris ceux qui ne peuvent pas figurer sans risque dans
de nouveaux noms de fichiers. Les noms ambigus exigent une désignation explicite par
SERIAL ou FILE, selon le cas. Les règles de confinement de FILE restent inchangées. Les
espaces et @ des noms de fichiers historiques ordinaires sont conservés, pas convertis en
soulignés.

Les archives d’intermédiaire par numéro de série utilisent `certs/ca-<SERIAL>.cert.pem` et
`certs/ca-<SERIAL>.chain.cert.pem`. Les sauvegardes de clé remplacée utilisent
`private/ca.key.<YYYYMMDD-HHMMSS>.<pid>.bak` ; celles des clés finales forcées utilisent
`private/<stem>.key.<YYYYMMDDHHMMSS>.<pid>.bak.pem`. Les archives par identifiant de
génération fournissent l’association logique durable avec l’émetteur ; les noms des
sauvegardes ne suffisent pas à lier les certificats finaux. Les métadonnées sont
actualisées ; elles ne constituent pas un enregistrement d’audit immuable par génération.

## Contrat de la base OpenSSL

`index.txt` est un fichier délimité par des tabulations, sans en-tête. Conserver les champs vides.

| Position | Champ | Signification |
| --- | --- | --- |
| 1 | statut | V, R ou E |
| 2 | expiration | Texte de date ASN.1 d’OpenSSL, ordinairement YYMMDDHHMMSSZ |
| 3 | révocation | Vide jusqu’à la révocation ; horodatage du backend avec données de motif facultatives séparées par une virgule |
| 4 | numéro de série | Hexadécimal, propre à l’émetteur |
| 5 | nom de fichier | Chemin relatif du certificat ou littéral `unknown` |
| 6 | sujet | DN OpenSSL sous forme à barres obliques |

Par exemple, la notation suivante représente une ligne valide (le champ de révocation vide est significatif) :

```text
V<TAB>270919120000Z<TAB><TAB>1000<TAB>newcerts/1000.pem<TAB>/CN=app.example.test
```

Les lignes de la racine suivent les certificats intermédiaires ; celles d’un intermédiaire suivent les certificats finaux. Après l’émission, les fonctions auxiliaires remplacent `unknown` par `newcerts/<SERIAL>.pem` dans la nouvelle ligne `V`. Après une révocation, elles fixent à `unknown` le nom de fichier de la ligne `R` ; le PEM archivé reste disponible sous `newcerts`.

`serial` et `crlnumber` commencent par le texte `1000`, interprété en hexadécimal (4096), uniquement s’ils sont absents. `serial` est le prochain numéro d’émission, tandis que `serial.last` est le numéro, émis par la racine, du certificat intermédiaire actif. Ils ne doivent jamais être confondus. L’autosignature de la racine ne consomme pas de ligne normale d’émission `openssl ca`.

## Validation de l’index

Une ligne d’index comporte exactement six champs séparés par des tabulations, y compris le
champ de révocation vide des lignes V/E. Les lignes vides et celles commençant par `#`
sont ignorées. CRLF est accepté. Sont refusés les autres caractères de contrôle, les
champs mal formés, les statuts inconnus, les dates invalides, les numéros de série
numériquement en double, les localisations de certificat vides et les sujets ne comportant
pas exactement un CN non vide. La validation est achevée avant l’émission du moindre
enregistrement sélectionné. Les diagnostics indiquent l’entrée et la ligne.

Les sujets utilisent la représentation OpenSSL à barres obliques. Les échappements de
barre oblique, plus, égal et barre oblique inverse ainsi que les octets `\xHH` sont
décodés ; les virgules dans les valeurs de cette forme sont littérales. Les octets UTF-8
sont conservés sans normalisation Unicode ni conversion de casse. Les attributs CN
multiples, les échappements mal formés ou en fin de chaîne et les octets de contrôle
décodés sont refusés au lieu de deviner un sujet. Les noms RFC2253 ou à virgules ne sont
pas un autre format d’entrée de l’index.

Les horodatages d’expiration et de révocation acceptent UTCTime (`YYMMDDHHMMSSZ`, où 00–49
signifie 2000–2049 et 50–99 signifie 1950–1999) et GeneralizedTime (`YYYYMMDDHHMMSSZ`). La
validation du calendrier couvre les années bissextiles et les plages horaires.
L’expiration exportée est au format `YYYY-MM-DDTHH:MM:SSZ`. Actif signifie statut V **et**
expiration strictement postérieure à l’instant présent.

## Réparation du compteur de série

La plage de numéros contrôlée par le toolkit est l’hexadécimal non signé sur 64 bits,
conformément à la limite existante d’émission des certificats finaux. L’arithmétique
compare des chaînes et propage les retenues hexadécimales, de sorte que les valeurs
dépassant 64 bits signés ou la précision des nombres à virgule flottante restent exactes.
Des valeurs numériques supérieures et un historique épuisé échouent avant la mise à jour
du compteur. Aucune troncature ni suppression de caractères non hexadécimaux n’est
effectuée. Les zéros initiaux et la casse des lettres ne changent pas l’identité d’un
numéro.
Toute comparaison de numéros de série est textuelle. Des numéros distincts qui se lisent comme
le même nombre décimal, tels que `1000` et `10E2`, sélectionnent toujours des lignes d’index
distinctes.

L’absence d’index.txt, de serial ou de crlnumber dans une autorité existante provoque un
échec sans recréer l’état. Seul un répertoire d’autorité absent ou vide initialise les
compteurs à 1000. Une politique absente dans une autorité possédant une clé ou un
certificat exige une restauration explicite. Les collisions numériques avec des newcerts
conservés, des liaisons d’émetteur, des reçus de politique ou des certificats finaux
nommés par numéro de série échouent avant l’émission, y compris si elles ne diffèrent que
par la casse hexadécimale ou les zéros initiaux. Un compteur existant valide supérieur au
maximum de l’index est conservé, graphie comprise. Sinon, le compteur avance au maximum+1,
avec un nombre pair de chiffres hexadécimaux pour OpenSSL. Le remplacement est préparé à
côté du compteur. Les échecs de validation laissent l’index et le compteur inchangés.
L’historique et les certificats existants ne sont jamais réécrits, et un compteur
anormalement élevé n’est jamais abaissé automatiquement.

La génération d’un intermédiaire valide les historiques et compteurs de l’émetteur et de
l’autorité locale avant de remplacer la clé, et répare le compteur de la racine avant la
signature. L’émission d’un certificat final valide avant la maintenance des expirations et
la génération de la clé, et répare son compteur avant la signature. Le verrou de l’espace
de travail sérialise la validation des compteurs et la signature (chapitre 08).

## Sélection par CN et par numéro de série

La détection des doublons compare littéralement le CN décodé, au sein d’une seule
autorité, selon la définition d’actif ci-dessus. Les métacaractères d’expressions
régulières sont des données : `a.b` et `axb` sont des identités différentes.
ALLOW_DUPLICATE_CN conserve son contournement explicite.

La priorité de révocation reste FILE > SERIAL > CN. SERIAL compare les valeurs
hexadécimales, puis utilise la graphie d’origine de l’index pour localiser le PEM archivé.
Un SERIAL explicite non résolu échoue ; il ne se rabat jamais sur le CN.

Pour la sélection par CN, choisir exactement une correspondance exacte active. Plusieurs
correspondances actives échouent et listent les numéros candidats. Si aucune n’est active,
sélectionner uniquement lorsqu’il existe exactement une correspondance exacte historique ;
cela permet de désigner un unique certificat expiré ou de constater sans effet une
révocation déjà faite. Plusieurs correspondances historiques échouent en orientant vers le
numéro de série. Il n’existe aucun repli sur un nom de fichier CN canonique non vérifié.
Les artefacts indexés absents échouent en demandant de sélectionner FILE explicitement.

Utiliser FILE ou SERIAL explicitement, lorsqu’ils sont pris en charge, pour choisir entre
des générations de certificat ambiguës. La vérification accepte FILE ou CN ; la révocation
accepte aussi SERIAL. Un historique manquant n’autorise pas à sélectionner un autre
émetteur.

## Identité de génération et certificats finaux historiques

Un identifiant de génération est l’empreinte SHA-256 en minuscules du DER de son
certificat d’AC. `generations/<id>/ca.cert.pem` et `ca.key.pem` conservent le certificat
public et la clé privée correspondants, avec les modes 0444 et 0400. Traiter les
sauvegardes de génération comme du matériel privé d’AC. La création de l’archive vérifie
la correspondance entre clé et certificat.

`issuers/<leaf-serial>` contient deux valeurs terminées par un saut de ligne :
l’identifiant de génération de l’émetteur et l’empreinte SHA-256 du DER du certificat
final. Toute nouvelle émission enregistre cette liaison. Avant un renouvellement, un
remplacement de clé ou un déplacement du cycle de vie, les enregistrements d’index
existants doivent disposer de leurs certificats finaux archivés ; les certificats non liés
sont rapprochés cryptographiquement des certificats d’émetteur connus. Exactement un
certificat distinct doit convenir. Un historique manquant ou ambigu est refusé, y compris
pour des renouvellements à clé identique dont les certificats finaux non liés ne
permettent pas de distinguer les certificats d’émetteur. Les liaisons existantes sont
validées, pas réaffectées silencieusement.

La vérification utilise le certificat d’émetteur conservé et la racine de l’espace de
travail. La révocation utilise la clé correspondant à cette génération avec l’index
conservé de l’autorité et ses compteurs de numéros de série et de CRL, strictement
croissants. Les CRL historiques sont stockées dans `generations/<id>/ca.crl.pem` ; la
génération courante conserve `crl/ca.crl.pem`.
`ISSUER_ID=<id> bin/crl.sh generate` avec INT_DIR sélectionne un signataire de CRL
historique. L’absence de certificats historiques empêche la vérification ; celle des clés
historiques empêche la révocation et la signature de CRL. Restaurer un répertoire n’annule
pas une révocation par la racine et ne retire pas un marqueur de désactivation existant.
La couverture CRL stricte et le classement des résultats sont définis au chapitre 06.

## Métadonnées d’AC

`ca.meta` est un texte UTF-8 KEY=value. Le séparer au premier signe égal ; ne jamais le
sourcer ni l’exécuter. Il décrit les artefacts observés ; les certificats et les clés
continuent de faire autorité. Les champs d’émetteur de la racine égalent sa propre
identité. Les métadonnées sont actualisées après une génération réussie ou sans effet et
peuvent changer indépendamment des octets du certificat.

| Champ | Signification |
| --- | --- |
| CREATED_AT | Date d’écriture des métadonnées, UTC YYYY-MM-DDTHH:MM:SSZ |
| OPENSSL_VERSION | Version du backend configuré |
| DN, ISSUER_DN | Sujet et émetteur du certificat au format RFC2253 |
| ALG | Algorithme réel de la clé inspectée |
| KEY_SIZE, KEY_CURVE, KEY_EDDSA | Paramètres réels applicables de la clé |
| REQUESTED_DAYS | Durée demandée ; pas la durée mesurée du certificat |
| notBefore, notAfter | Validité réelle du certificat, texte de date OpenSSL |
| PATHLEN | Limite basicConstraints réelle du certificat ; absente sans contrainte |
| SERIAL, ISSUER_SERIAL | Numéros de série de certificat en hexadécimal majuscule |
| SPKI_SHA256 | SHA-256 en Base64 du SubjectPublicKeyInfo DER |
| POLICY_SHA256 | Empreinte de la configuration installée de l’autorité au moment de l’écriture |
| INT_DIR, KIND | Valeurs facultatives de répertoire et de routage d’un intermédiaire |

POLICY_SHA256 n’établit pas la politique historique ayant signé un certificat d’AC réutilisé. Les métadonnées historiques comportant DAYS ou des champs incomplets peuvent être importées à titre d’information ; retrouver les valeurs effectives dans la clé et le certificat. L’ancien fichier `meta` et les anciennes dispositions de chaîne en fichier ordinaire sont acceptés pendant la normalisation ; l’ancien fichier de métadonnées est conservé. Les déplacements du cycle de vie mettent à jour le répertoire dans les métadonnées et l’empreinte de la politique courante après validation de la nouvelle liaison.

## Compatibilité des inventaires

L’export reste composé de quatre colonnes sans en-tête : numéro de série, expiration UTC
ISO, CN et localisation du certificat dans l’index. Il valide l’index complet avant de
remplacer un fichier de sortie. Avec OUT=-, stdout ne contient que le TSV ; les
diagnostics vont sur stderr. Un listage réussi, vide ou portant sur un répertoire
explicite, renvoie zéro. Les fichiers de destination doivent être `out/<name>.tsv`,
directement dans le répertoire physique `out/` de l’espace de travail (la forme absolue est
aussi acceptée). Les chemins imbriqués, alias, liens symboliques, destinations à liens
physiques multiples et fichiers non réguliers sont refusés avant toute barrière
d’écriture ou publication. `out/` est réservé : l’admission des autorités refuse cette
sous-arborescence, et l’export refuse la présence antérieure de marqueurs d’autorité. Les
exports existants sont remplacés au moyen d’un fichier temporaire de mode 0600 dans le
même répertoire, puis d’un renommage, sous le verrou de l’espace de travail et la barrière
durable d’écriture. `OUT=-` est en lecture seule.

L’import par lot exige exactement quatre colonnes. COL_SERIAL, COL_EXPIRES et COL_CN
doivent être des positions distinctes de 1 à 4. Les champs sélectionnés doivent contenir
un numéro de série valide, un horodatage UTC ISO et un CN non vide. Les autres champs
peuvent être vides et conservent leur position d’origine. Les lignes vides sont ignorées ;
une ligne non vide mal formée fait échouer toute l’entrée **avant l’exécution de la moindre
commande du lot**. La sélection validée est conservée dans un instantané temporaire pour
l’itération, y compris une dernière ligne sans saut de ligne. Le TSV ne reçoit aucun
nouvel échappement ni changement de version ; les tabulations, sauts de ligne et octets de
contrôle dans les champs ne sont pas pris en charge et sont refusés.

La colonne de localisation conserve la graphie de l’index, y compris `unknown`. Quatre
colonnes ne codent pas la politique complète de sujet, SAN, profil et clé ; la sémantique
de migration par lot et les reçus sont définis au chapitre 07.

## Contrat des configurations générées

Les deux configurations définissent `[ca] default_ca=CA_default` et une section CA_default pointant vers les éléments certs, crl, database, newcerts, certificate, serial, crlnumber, clé privée et private/.rand de l’autorité. Les valeurs par défaut incluent SHA-256, sept jours de CRL, la valeur DAYS à la création, `preserve=no`, `unique_subject=no` et les options `ca_default` d’affichage des noms et certificats par le backend. L’intermédiaire ajoute `copy_extensions=copy` ; la racine ne le fait pas.

Les réglages de demande utilisent default_bits=4096, string_mask=utf8only, default_md=sha256, prompt=no et une section de DN de demande comportant des emplacements C/O/OU/CN remplaçables. x509_extensions pointe vers v3_ca pour la racine et v3_intermediate_ca pour les intermédiaires. Les sections de politique exigent le CN et admettent facultativement pays, état, localité, organisation et unité organisationnelle. L’injection actuelle du DN supprime les lignes C/O/OU vides ; elle n’expose pas d’entrées pour l’état ou la localité.

Le compositeur de la racine ajoute root/base.cnf et substitue son emplacement de contraintes de base. Celui des intermédiaires ajoute son fragment d’AC, puis les fragments serveur RSA/EC, client RSA/EC, signature de code, S/MIME legacy/sign/encrypt, archive legacy/seal et horodatage, et ajoute les alias spécifiés au chapitre 04. Une configuration entièrement importée peut contenir des sections personnalisées ; PROFILE/EXT_SECTION sélectionne une section par son nom et le backend la valide en dernier ressort.

## État de reprise de la CRL finale

Chaque PEM final nouvellement généré possède un fichier local
`<version>.crl.pem.resume-state`, installé en mode 0444. Il contient les champs `SCHEMA=1`,
`PEM_SHA256`, `REVOKED_SHA256` et `NEXT_CRL_NUMBER`, terminés par LF. La première empreinte
porte sur les octets du PEM ; la seconde porte sur les lignes R de l’index, dans l’ordre de
l’index, en ne retenant que les champs statut, expiration, données de révocation et numéro
de série séparés par des tabulations et suivis de LF. Le compteur est lu après la
génération. Cette garde locale de nouvelle tentative est distincte des fichiers
d’empreinte publics du DER et ne fait pas partie des six artefacts publiés à distance.
Elle ne résiste pas à une altération par un administrateur disposant d’un accès en
écriture. Un état manquant ou discordant exige une nouvelle génération de CRL ; ne jamais
le reconstruire pour autoriser une ancienne CRL.
