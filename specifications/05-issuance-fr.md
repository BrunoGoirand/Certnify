# 05 — Parcours d’émission

[English](05-issuance.md)

Toute émission utilise le verrou de l’espace de travail physique et la garde de reprise du
chapitre 08. Les règles de sujet, de SAN, de profil et de stockage sont définies aux
chapitres 03 et 04. Une fin réussie inclut la validation requise ; un résultat non nul après
signature n’implique pas de retour arrière. Aucun numéro de série ni enregistrement
d’émission validé n’est réinitialisé après un échec.

## Validité de l’émetteur et admission de la durée

Avant l’initialisation ou le remplacement de clé d’un intermédiaire, et avant la
maintenance ou le remplacement de clé d’un certificat final, valider la chaîne d’émission à
l’instant présent, l’autosignature de la racine, la robustesse cryptographique et les
contraintes d’AC et de signature. Contrôler la racine pour un intermédiaire, la racine et
l’intermédiaire pour un certificat final. Le rollover contrôle la racine avant de déplacer
son répertoire actif. Les contrôles existants d’émetteur désactivé ou révoqué restent en
vigueur.

DAYS doit tenir dans le plus proche notAfter de ces certificats. Un refus nomme le
certificat limitant, son expiration UTC et la valeur maximale de DAYS en jours entiers. La
commande ne plafonne pas la demande. Les instants UTC de début et de fin sont fixés lors du
contrôle préalable et transmis explicitement à OpenSSL, ce qui évite un dépassement dû au
délai de génération de clé ou de signature. La conversion de dates est en AWK portable,
avec gestion des années bissextiles grégoriennes ; elle n’utilise ni Python à l’exécution
ni analyse de dates propre à une plateforme.

Les certificats d’archive ont une durée par défaut de 3600 jours dans les wrappers,
l’émission directe ACTION=doc et la réémission par lot intégrée ; les intermédiaires
conservent leur défaut de 3650 jours. Cette marge ne garantit pas l’admission avec un
émetteur plus ancien ou de durée plus courte.

Cela change volontairement l’admission pour des usages existants : un certificat final de
3650 jours demandé après la création d’un intermédiaire de 3650 jours est trop long.
Choisir une valeur DAYS inférieure ou renouveler l’émetteur avec une validité appropriée.
Même une demande répétée d’intermédiaire doit passer ce contrôle avant la décision de ne
rien faire ou de remplacer la clé. L’autosignature de la racine n’est limitée par aucune
durée parente. Ces contrôles ne raccourcissent ni ne réécrivent aucun certificat existant.

## Racine

1. Résoudre les valeurs par défaut, valider le sujet UTF-8 et la politique de clé
   effective. N’initialiser l’arborescence et les compteurs que dans un répertoire
   d’autorité absent ou vide ; une autorité existante doit conserver sa base, ses compteurs
   et ses répertoires requis. Créer ou valider la configuration racine sélectionnée ;
   l’absence d’une politique déjà établie provoque un échec.
2. Si un certificat existe, exiger qu’il soit lisible, porte le DN RFC2253 demandé et
   dispose de sa clé privée d’origine correspondante. Une clé manquante échoue au lieu de
   générer un remplacement pour le certificat existant.
3. Sans certificat, démarrer un journal de reprise. Réutiliser une clé existante quels que
   soient les paramètres d’algorithme demandés, ou générer une clé par un fichier
   préparatoire. Inspecter la clé réelle, produire une demande temporaire et autosigner
   v3_ca.
4. Contrôler la paire clé/certificat préparée et son autovérification, puis installer le
   certificat par renommage du fichier préparé. L’autosignature de la racine ne consomme
   aucune ligne d’index d’AC.
5. Écrire les métadonnées effectives même lors d’un succès sans effet, vérifier la racine
   avec elle-même comme ancre de confiance et clore le journal s’il a été démarré.

Répéter le même DN ne renouvelle pas la validité et ne change pas la longueur de chemin. Un
ROOT_PATHLEN explicitement vide omet la contrainte lors de la composition d’une nouvelle
configuration ; la configuration installée n’est jamais reconstruite silencieusement à
partir d’une nouvelle demande. Une racine avec pathlen=0 reste valide isolément, avec un
avertissement, mais ne peut pas porter la hiérarchie racine -> intermédiaire -> certificat
final de Certnify. La création ou réémission d’intermédiaire, le rollover et l’émission de
certificats finaux refusent cette contrainte signée avant de signer ou de modifier des
artefacts d’autorité. Ce contrôle préalable lit le certificat racine réel, pas
ROOT_PATHLEN, la configuration ou les métadonnées ; changer la demande ne répare pas une
racine existante incompatible.

## Intermédiaire

1. Résoudre et valider la destination, le sujet et les configurations. Valider les
   historiques d’index et de compteurs de la racine et de l’autorité locale avant de
   remplacer la clé. Inspecter l’éventuel certificat canonique, sa signature par la racine et
   son statut de révocation dans l’index de la racine.
2. Archiver la paire d’émetteur courante concordante et compléter les liaisons non
   ambiguës des certificats finaux. Un historique de certificats manquant ou ambigu, ou un
   échec du lecteur d’index, provoque un échec avant le remplacement.
3. Comparer l’algorithme, la taille, la courbe et la variante EdDSA demandés et normalisés à
   la clé réelle. REKEY_ON_ALG_CHANGE et REKEY_ON_REVOKE valent 1 par défaut. ROTATE_KEY=1
   force le remplacement de clé ; INTM_REVOKED=1 fournit un signal explicite de révocation.
   FORCE_REUSE_KEY=1 empêche le remplacement de la clé mais n’efface pas la décision qu’un
   remplacement est nécessaire.
4. N’omettre l’émission que si la clé et le certificat existent, si FORCE_REISSUE et
   ROTATE_KEY ne valent pas 1, si le DN demandé correspond, si la validité restante dépasse
   le seuil de renouvellement, si aucun signal de révocation n’est présent et si aucun
   remplacement de clé n’est nécessaire. Contrôler la paire et la chaîne racine courante,
   normaliser la chaîne, l’alias et serial.last associés et actualiser les métadonnées
   réelles avant d’annoncer le succès.
5. Sinon, journaliser l’opération. Pour un remplacement de clé, conserver l’ancienne paire
   canonique et la clé archivée pendant la génération d’un remplacement préparatoire.
   Produire la CSR, relever si nécessaire le compteur de la racine, enregistrer le numéro
   attendu et la phase de signature incertaine, puis signer v3_intermediate_ca par la base de
   la racine.
6. Lire le numéro réel, normaliser la localisation de la ligne racine, enregistrer l’état
   validé et vérifier la nouvelle paire et la chaîne racine. Préserver le certificat et la
   chaîne précédents nommés par numéro de série, puis installer la clé et le certificat de
   remplacement ainsi que la chaîne intermédiaire+racine.
7. Conserver les copies nommées par numéro de série, préserver ou réparer vers le haut le
   compteur local de certificats finaux, écrire les métadonnées et serial.last, retirer un
   marqueur .disabled existant, vérifier le nouvel intermédiaire, puis normaliser et
   archiver sa génération avant de terminer.

Le renouvellement sur place conserve la base locale et les compteurs. Il ne révoque pas
l’intermédiaire précédent, ne réémet pas les anciens certificats finaux et n’actualise pas
automatiquement leurs CRL. Les certificats finaux historiques conservent leur liaison
cryptographique d’origine avec l’émetteur.
Plusieurs certificats non expirés peuvent donc partager une même clé d’intermédiaire ; le
chapitre 06 définit comment une compromission les révoque ensemble.

## Certificat final

1. Résoudre l’action et ses défauts, l’autorité, le sujet normalisé, les SAN typés et
   combinés et le radical d’artefact sûr. Valider la configuration de l’autorité et la paire
   de l’émetteur. Sauf ALLOW_SIGN_WITH_REVOKED_INT=1, refuser les intermédiaires désactivés
   ou révoqués par la racine. L’émission par lot contrôle aussi l’identité attendue de son
   émetteur, fixée à l’avance.
2. Inspecter une clé réutilisée avant de sélectionner son profil compatible, par défaut ou
   explicite. Valider la compatibilité de la correspondance de noms, l’état complet de
   l’autorité et les collisions de numéros conservés avant de remplacer la clé. Compiler la
   demande SAN effective et refuser les SAN de profil contradictoires avant la maintenance
   de l’AC. RSA doit compter au moins 2048 bits ; les clés réutilisées sont soumises à la même
   politique.
   Avec FORCE_NEW_KEY=0, refuser une clé existante lorsqu’un certificat de même CN et de même
   clé publique a été révoqué pour keyCompromise, CACompromise ou AACompromise. L’absence de
   la preuve conservée entraîne aussi un refus. FORCE_NEW_KEY=1 ou rotate émet avec une
   nouvelle clé ; les autres motifs conservent la réutilisation.
3. Exécuter la maintenance des expirations demandée et l’actualisation facultative de la
   CRL ; l’échec de l’une ou l’autre interrompt l’opération. Sauf ALLOW_DUPLICATE_CN=1,
   refuser les correspondances exactes de CN au statut V et non expirées, en indiquant leurs
   numéros et localisations. La rotation de clé ne contourne pas cette règle.
4. Démarrer le journal en attente et réserver la correspondance de nom. FORCE_NEW_KEY=0
   réutilise une clé existante. Avec 1, sauvegarder l’éventuelle clé existante et préparer la
   nouvelle clé et la CSR, en conservant les artefacts canoniques jusqu’à la vérification du
   remplacement. Avec rotate, préparer de nouveaux artefacts dans l’espace de noms rot- sans
   remplacer les artefacts canoniques.
5. Inspecter à nouveau la clé réelle, valider son profil, conserver la copie exacte de la
   politique et créer la CSR à partir de la configuration DN/SAN UTF-8 contrôlée au
   préalable.
6. Relever le prochain numéro pour éviter les collisions avec l’historique et exiger 1 à 16
   chiffres hexadécimaux. Journaliser le numéro attendu et la sortie temporaire, puis signer
   par la base de l’intermédiaire. Lire le numéro du certificat obtenu et normaliser sa
   localisation newcerts. Un échec du backend à ce stade laisse un résultat de reprise
   incertain.
7. Comparer l’ensemble SAN décodé du certificat émis à l’ensemble effectif contrôlé au
   préalable ; une discordance laisse l’historique validé et un journal en attente, sans
   installation. Enregistrer durablement la liaison à l’émetteur et la référence de
   politique. Choisir une destination de certificat libre, canonique ou
   `srl-<serial>-<stem>` ; ne jamais écraser une destination occupée par numéro de série.
   Contrôler la paire émise, l’égalité avec la preuve conservée dans newcerts et la chaîne
   jusqu’à la racine de l’espace de travail avant de publier les fichiers de déploiement.
8. Construire la fullchain certificat final+intermédiaire et un plan d’installation scellé.
   Pour rotate ou FORCE_NEW_KEY=1, conserver la clé, la CSR et le certificat dans l’espace de
   noms par numéro de série. Pour FORCE_NEW_KEY=1, remplacer aussi les quatre chemins
   conventionnels à partir des mêmes octets vérifiés, y compris lors de la première émission.
   Ne supprimer les fichiers temporaires de clé et de CSR qu’après l’installation de leurs
   remplacements. Le plan enregistre les empreintes source et destination, les gardes
   d’émetteur, d’index et de numéro de série, ainsi que l’échéance de validité du certificat.
   Les plans achevés sont conservés comme reçus privés. Une installation interrompue mais
   entièrement préparée peut être reprise explicitement ou par AUTO_RECOVER=1, sans nouvelle
   signature. Une interruption avant le scellement exige toujours une revue manuelle. Les
   remplacements individuels ne forment pas une transaction multifichier et n’annulent
   jamais des émissions validées.

## Résultats pour une autre implémentation

L’interface shell renvoie un code de sortie et des chemins et statuts lisibles par un
humain. Une implémentation native devrait renvoyer l’opération, l’autorité et la
génération, le numéro de série, la réutilisation ou le remplacement de la clé, les chemins
d’artefacts, la certitude de la validation et le résultat de vérification. Distinguer le
refus préalable, l’émission vérifiée, le résultat incertain du backend et l’émission validée
dont les artefacts restent à réconcilier. Ne jamais réémettre aveuglément parce qu’un appel
précédent n’a pas renvoyé son message final de succès.
