# 10 — Acceptation et traçabilité de l’implémentation

[English](10-acceptance-and-traceability.md)

L’acceptation compare les champs décodés et les résultats de confiance et de révocation, pas les octets PEM.
Utiliser des espaces de travail jetables ne contenant que les sources et des clés nouvellement générées.
Relever l’heure courante autour de l’émission pour les contrôles de durée. Python 3.8+ est aussi une
dépendance à l’exécution de l’utilitaire de durabilité. Voir [test/README.md](../test/README.md) pour
l’exécution et la mise en paquet.

## Validation du versionnement et des paquets sources (2026-10-30)

La suite distincte `make test-versioning` couvre le contrat de maintenance des sources du
[chapitre 11](guides/versioning-fr.md). Ses sept méthodes sur environnements jetables contrôlent la parité
de version entre Make et les scripts directs, les règles d’incrément et de remise à zéro, le format strict de
VERSION, les valeurs LEVEL littérales et refusées, la préservation de l’état et des modes des sources, les
verrous existants, le nettoyage après un remplacement en échec, la composition exacte des archives,
l’extraction d’une archive sans Git, les manifestes et liens symboliques invalides, les destinations exclusives
et le nettoyage après un échec d’écriture d’archive. Aucune PKI opérationnelle n’est utilisée.

`make test-versioning` a réussi 7/7 méthodes et `OPENSSL=/usr/local/bin/openssl make test-stage0` 5/5 méthodes
sous macOS, Python 3.15.2, GNU Make 3.81, Bash 3.2.57 et OpenSSL 4.1.0.
`OPENSSL=/usr/local/bin/openssl make test-smoke` a également réussi dans des PKI jetables. `make help`,
`make version`, les cibles des liens de documentation locaux, l’analyse grammaticale Python 3.8 des trois
fichiers Python concernés et `git diff --check` ont aussi réussi. L’analyse grammaticale Python 3.8 n’est pas
une exécution sous Python 3.8. Ces preuves ciblées ne réexécutent pas et n’étendent pas la qualification
historique complète de plateforme des stages 0 à 14.

## Tranche 4 de qualification OpenSSL 4.1 (2026-10-28)

La qualification de version utilise la base source `8615d544a467dcec094a38bdf450df320a62bcf0` et les mises à
jour de documentation de cette tranche. Le comportement d’exécution et de test est inchangé par rapport à cette
base. Les environnements de test sont copiés uniquement d’après le manifeste et utilisent des clés générées ;
aucune autorité opérationnelle ni aucun système de publication distant n’intervient.

Environnement : macOS 26.7.1 x86_64, Bash 3.2.57, GNU Make 3.81, Python 3.15.2 (Clang 21.0.0). La compatibilité
Python 3.8 est un contrôle grammatical, pas un test d’exécution. Jusqu’à trois commandes de validation
indépendantes s’exécutent simultanément ; chacune utilise un backend explicite et un environnement épuré.
L’orchestration conserve le statut, la durée, les décomptes unittest et les noms des méthodes en échec ; les
sorties brutes capturées du backend, les clés privées et les journaux de reprise ne sont pas conservés dans les
rapports. Les suites numérotées conservent leur propre isolation d’espaces jetables et leurs délais de commande.

Identités réelles des exécutables (liens symboliques résolus) :

| Version | Exécutable | SHA-256 |
| --- | --- | --- |
| OpenSSL 4.1.0 | `/usr/local/Cellar/openssl@4/4.1.0/bin/openssl` | `ba60e673f9c8487e653afa4f6690d52baeab61c2443c708bc9f11f8a72628561` |
| OpenSSL 3.5.9 | `/usr/local/Cellar/openssl@3/3.5.9/bin/openssl` | `dc503bb34895694f86043c7818209176c5d5279a3202e288f979da06df03ec32` |
| OpenSSL 1.1.1w | `/private/tmp/certnify-r3-openssl.sSpJ2u/install/bin/openssl` | `bb588a405d45288442d01780a67a51b4548e2063e6b22c12b9255493f2b9a6f4` |
| LibreSSL 3.3.6 | `/usr/bin/openssl` | `70c98d6d2b34f05383fc983d042193aa3bba908c13d30879a9f18866b02eeb5d` |

`version -a` indique `darwin64-x86_64-cc` et des bignums 64 bits pour les trois compilations d’OpenSSL. OpenSSL
4.1.0 a été compilé le 2026-10-23 à 12:16:44 UTC avec clang, `-O3`, `-fPIC` et `-arch x86_64` ; son OPENSSLDIR est
`/usr/local/etc/openssl@4` et son MODULESDIR `/usr/local/Cellar/openssl@4/4.1.0/lib/ossl-modules`. OpenSSL 3.5.9 a
été compilé le 2026-09-29 à 14:05 UTC avec les mêmes réglages d’architecture et d’optimisation ; sa configuration
et ses modules sont sous `/usr/local/etc/openssl@3` et `/usr/local/Cellar/openssl@3/3.5.9/lib/ossl-modules`.
L’installation temporaire complète existante de 1.1.1w a été compilée le 2026-10-27 à 16:18:06 UTC ; son répertoire
de configuration est `/tmp/certnify-r3-openssl.sSpJ2u/install/ssl`. La provenance de son archive source et de sa
compilation est consignée dans la section antérieure sur la matrice de backends. Ces exécutions ne qualifient aucun
fournisseur FIPS ni aucune configuration de fournisseur non standard.

Les commandes sont exécutées depuis la racine du dépôt. L’acceptation complète 4.1.0 utilise
`OPENSSL=/usr/local/bin/openssl make test-stageN` séparément pour chaque N de 0 à 14, suivi dans le calendrier de
validation par `OPENSSL=/usr/local/bin/openssl make test-smoke`. La compatibilité utilise :

```sh
python3 -B test/openssl-matrix.py \
  --backend /usr/local/opt/openssl@3/bin/openssl \
  --backend /tmp/certnify-r3-openssl.sSpJ2u/install/bin/openssl \
  --reject-backend /usr/bin/openssl --jobs 1
```

Résultats d’acceptation complète OpenSSL 4.1.0 :

| Commande | Méthodes réussies | Secondes écoulées |
| --- | --- | --- |
| `make test-stage0` | 5/5 | 8.881 |
| `make test-stage1` | 10/10 | 109.265 |
| `make test-stage2` | 17/17 | 526.467 |
| `make test-stage3` | 8/8 | 382.990 |
| `make test-stage4` | 11/11 | 606.649 |
| `make test-stage5` | 10/10 | 575.398 |
| `make test-stage6` | 16/16 | 676.453 |
| `make test-stage7` | 13/13 | 562.135 |
| `make test-stage8` | 14/14 | 743.626 |
| `make test-stage9` | 8/8 | 403.631 |
| `make test-stage10` | 11/11 | 560.099 |
| `make test-stage11` | 15/15 | 244.045 |
| `make test-stage12` | 8/8 | 586.370 |
| `make test-stage13` | 7/7 | 90.049 |
| `make test-stage14` | 9/9 | 333.088 |

Total : **162/162 méthodes des suites numérotées réussies**. `make test-smoke` a aussi réussi (code zéro,
308.690 secondes). Toutes les commandes ont sélectionné `OPENSSL=/usr/local/bin/openssl`. Aucune correction
d’exécution ou de test ni aucun échec de contrôle fonctionnel n’est survenu dans cette tranche.

La commande de non-régression plus large des fonctions partagées
`OPENSSL=/usr/local/opt/openssl@3/bin/openssl make test-stage2` a aussi réussi **17/17** en 3.5.9 (547.037 secondes).
Elle a démarré après la libération d’un emplacement par les suites numérotées précédentes ; la limite de trois
commandes simultanées a été maintenue. C’est une exécution complète de stage 2, pas une acceptation complète 3.x.

La validation statique a réussi : `make help`, `bash -n` sur les 35 fichiers shell du manifeste, analyse
grammaticale Python 3.8 des 23 fichiers Python du manifeste, liens et ancres Markdown locaux et
`git diff --check`. Les exigences et guides shell anglais et français sont alignés. L’acceptation grammaticale
n’établit pas la compatibilité d’exécution avec Python 3.8.

Après les mises à jour de documentation,
`OPENSSL=/usr/local/bin/openssl python3 -B test/stage0.py StageZero.test_current_acceptance_map_matches_executable_gates`
a de nouveau réussi ; ces changements limités à la documentation n’exigeaient pas de réexécuter les suites
fonctionnelles.

Résultats ciblés de compatibilité de cette tranche :

| Backend | Résultat |
| --- | --- |
| OpenSSL 3.5.9 | Admission et 7/7 méthodes de la matrice réussies, migration avec préservation comprise |
| OpenSSL 1.1.1w | Admission et 6/6 méthodes communes de la matrice réussies ; migration avec préservation explicitement non applicable |
| LibreSSL 3.3.6 | Les deux refus attendus, par Make et en direct, ont réussi avec des instantanés inchangés |

La commande de matrice s’est terminée avec le code zéro. Ses méthodes recoupent les suites numérotées et ne doivent
pas être ajoutées au décompte complet comme des scénarios distincts.

Les résultats de suites complètes, la compatibilité ciblée et les preuves antérieures de transition sont des formes
de preuves distinctes. Ces tests ne qualifient ni Linux, ni d’autres architectures de processeur, ni Python 3.8 à
l’exécution, ni le stockage réseau, ni une coupure réelle, ni des politiques de production arbitraires, ni une
véritable publication distante.

## Tranche 1 d’admission OpenSSL 4.1 (2026-10-27)

Cette section consigne l’état à la fin de la tranche 1. La
[tranche d’outillage](#tranche-2-doutillage-openssl-41-2026-10-27) suivante lève ses restrictions d’outils limités à
3.x.

Le contrôle de version partagé admet désormais les versions stables 1.1.1, 3.x et 4.1.x selon la
[politique de bannière complète](09-compatibility-and-limitations-fr.md#admission-du-backend-openssl). Les autres
familles, versions préliminaires, identifiants à suffixe d’éditeur, réponses mal formées et discordances entre versions
de l’exécutable et de la bibliothèque sont refusés. Une commande de version en échec ne peut pas être acceptée, même si
elle affiche une bannière prise en charge ou si l’appelant neutralise l’errexit implicite du shell. Ce changement ne
modifie pas la politique cryptographique et ne contourne pas l’admission des transactions et de la reprise.

Cinq nouvelles méthodes `BackendAdmission` de `test/stage2.py` couvrent les bannières stables, les bannières non prises
en charge ou mal formées, les commandes en échec ou absentes, l’initialisation réelle et la création directe d’une
racine, ainsi que les gardes réelles de verrou, de journal et de barrière. Les bannières simulées ne testent que la
politique de version ; les tests avec un backend réel utilisent des environnements jetables limités au manifeste. Les
refus par Make et par scripts directs vérifient des instantanés inchangés ; le cas de racine réelle contrôle la
préservation des sources, l’index initial vide, le numéro de série, le certificat, les permissions de la clé et le
nettoyage final. Stage 0 couvre la génération réelle d’une racine par Make.

Exécuté sous macOS 26.7.1 x86_64, Bash 3.2.57, GNU Make 3.81 et Python 3.15.2 :

| Exécutable / version réelle | Commande depuis la racine du dépôt | Résultat |
| --- | --- | --- |
| `/usr/local/bin/openssl` / 4.1.0 | `OPENSSL=/usr/local/bin/openssl python3 -B test/stage2.py BackendAdmission` | 5/5 réussis |
| `/usr/local/bin/openssl` / 4.1.0 | `OPENSSL=/usr/local/bin/openssl make test-stage0` | 5/5 réussis |
| `/usr/local/bin/openssl` / 4.1.0 | `OPENSSL=/usr/local/bin/openssl make test-stage2` | 17/17 réussis |
| `/usr/local/opt/openssl@3/bin/openssl` / 3.5.9 | `OPENSSL=/usr/local/opt/openssl@3/bin/openssl python3 -B test/stage2.py BackendAdmission ShellContext` | 8/8 réussis |
| `/tmp/certnify-r3-openssl.sSpJ2u/install/bin/openssl` / 1.1.1w | `OPENSSL=/tmp/certnify-r3-openssl.sSpJ2u/install/bin/openssl python3 -B test/stage2.py BackendAdmission` | 5/5 réussis |
| `/usr/bin/openssl` / LibreSSL 3.3.6 | `python3 -B test/openssl-matrix.py --reject-backend /usr/bin/openssl` | Code 0 ; les deux refus attendus, par Make et en direct, ont réussi avec des instantanés inchangés |

L’installation temporaire 1.1.1w est l’installation complète décrite dans les preuves antérieures de la matrice ; son
chemin est éphémère. Le contrôle de syntaxe `bash -n bin/pki-env.sh`, l’analyse grammaticale Python 3.8 du fichier de
test modifié, les cibles des liens de documentation locaux et `git diff --check` ont réussi.

L’exécution initiale de cinq méthodes en 4.1.0 est incluse dans l’exécution complète ultérieure de stage 2 ; il ne s’agit
pas de cinq scénarios distincts supplémentaires. Les stages 0 et 2 ont été exécutés en entier en 4.1.0 ; l’ensemble des
suites numérotées et smoke ne l’ont pas été. Le cycle de vie avec plusieurs backends, les autres plateformes, la coupure
réelle et la qualification de publication distante restent hors de cette tranche. Le sélecteur de migration de la
matrice de backends et le benchmark de durabilité restent inchangés et limités à 3.x en attendant la tranche 2.
L’admission ne doit pas être présentée comme une qualification fonctionnelle 4.1.x achevée.

## Tranche 2 d’outillage OpenSSL 4.1 (2026-10-27)

`test/backend_support.py` fournit désormais à la matrice et au benchmark le sélecteur partagé de fonctionnalités
postérieur à l’admission. Les backends 3.x/4.1.x admis sélectionnent la migration avec préservation ; 1.1.1 ne le fait
pas. L’admission à l’exécution continue de faire autorité : la matrice la contrôlait déjà, et le benchmark la contrôle
maintenant dans un paquet source jetable limité au manifeste en vérifiant un instantané inchangé avant de créer toute
PKI. Le benchmark refuse toujours les paramètres d’échantillon invalides. Le compte rendu d’identité de la matrice, la
gestion des alias, les délais par méthode, le nettoyage des groupes de processus et le statut d’échec sont inchangés.
Aucun test n’est omis silencieusement pour faire réussir un backend de migration pris en charge.

Le contrôle préalable de migration copie toujours réellement subjectAltName du certificat vers la CSR. Son diagnostic
d’échec nomme désormais cette capacité requise au lieu d’affirmer que seule la version 3 peut la fournir. Un échec
`-x509toreq` injecté dans le scénario de refus existant de stage 9 vérifie le message et la PKI inchangée.

La validation utilise macOS 26.7.1 x86_64, Bash 3.2.57, GNU Make 3.81, Python 3.15.2 et le véritable
`/usr/local/bin/openssl`, résolu en `/usr/local/Cellar/openssl@4/4.1.0/bin/openssl` (OpenSSL 4.1.0).

Contrôles ciblés exécutés :

- `python3 -B test/stage9.py BackendTools -v` : 3/3 réussis. Ces tests simulent le backend et l’exécution des tests pour
  contrôler sept méthodes sélectionnées en 3.x/4.1.x, six plus une entrée explicite non applicable en 1.1.1, le statut 1
  de la matrice pour un échec de migration injecté, le refus d’admission et de fonctionnalité du benchmark, la
  propagation d’un échec d’échantillon et les arguments invalides. Ce sont des non-régressions d’orchestration, pas une
  qualification cryptographique.
- `OPENSSL=/usr/local/bin/openssl make test-stage0` : 5/5 réussis, y compris l’entrée explicite du nouvel utilitaire au
  manifeste et le décompte mis à jour des méthodes de stage 9.
- `OPENSSL=/usr/local/bin/openssl python3 -B test/stage9.py Migration.test_missing_metadata_stale_inventory_and_policy_drift_fail_without_mutation -v` :
  réussi, y compris la nouvelle injection d’échec de la capacité de copie.
- `OPENSSL=/tmp/certnify-r3-openssl.sSpJ2u/install/bin/openssl python3 -B test/benchmark-durability.py --rows 1 --history-files 0 --repeat 1` :
  statut 2 attendu avec le véritable 1.1.1w, avant tout échantillon. Cette installation temporaire est l’installation
  complète décrite dans la matrice historique de backends.
- `python3 -B test/openssl-matrix.py --backend /usr/local/bin/openssl > /tmp/certnify-openssl4-slice2-matrix.jsonl` :
  code 0, initialisation sans mutation admise, les sept
  [méthodes sélectionnées](../test/README.md#openssl-backend-matrix) réussies, dont
  `Migration.test_complete_subject_sans_curve_fresh_key_dry_run_and_retry`. Le rapport JSONL contient sept
  enregistrements de test, aucun enregistrement `not_applicable` et un résumé réussi sans échec. SHA-256 de
  l’exécutable : `ba60e673f9c8487e653afa4f6690d52baeab61c2443c708bc9f11f8a72628561`.
- Après la réussite de cette matrice fonctionnelle,
  `OPENSSL=/usr/local/bin/openssl python3 -B test/benchmark-durability.py --rows 1 --history-files 0 --repeat 1 > /tmp/certnify-openssl4-slice2-benchmark.jsonl` :
  code 0, un échantillon achevé. Le benchmark a vérifié les reçus achevés, le nombre d’émissions de destination,
  l’absence d’état de reprise bloquant et la chaîne finale. Le lot chronométré a pris 15.13 secondes avec 14 parcours
  d’arborescence, 1673 appels de synchronisation et 23 appels de barrière complète. Cet unique échantillon instrumenté à
  cache chaud vérifie que l’outil fonctionne en 4.1.0 ; il ne qualifie ni un débit ni la résistance aux coupures. Les
  deux fichiers JSONL de `/tmp` sont des preuves locales éphémères, pas des artefacts sources.

La syntaxe shell (`bash -n bin/pki-migration.sh`), la grammaire Python 3.8 des outils et de l’utilitaire de test
modifiés, les cibles de documentation locales et `git diff --check` ont réussi.

La première tentative du test d’orchestration a échoué parce qu’une simulation de sous-processus interceptait aussi la
sonde de plateforme de Python. Isoler cette sonde de métadonnées a corrigé le banc de test ; les trois méthodes finales
ont réussi. Il ne s’agissait pas d’un échec d’un backend réel.

La couverture complète de stage 9, le cycle de vie avec plusieurs backends et la qualification complète de plateforme
restent à traiter dans des tranches ultérieures. Aucune autorité réelle, coupure réelle ni publication distante n’a été
exercée.

## Tranche 3 de transitions OpenSSL 4.1 (2026-10-28)

Le test facultatif `test/backend-transition.py` exige des chemins explicites 3.x et 4.1.x, contrôle les familles réelles
de versions, enregistre les identités et empreintes résolues et échoue si un exécutable requis est absent ou inadapté.
Il figure au manifeste source et reste distinct des suites numérotées à backend unique.

Son scénario de cycle de vie crée des racines, émetteurs, certificats finaux RSA/EC et CRL en 3.x, puis utilise 4.1.x
pour des contrôles stricts en lecture seule, une émission, un renouvellement de CRL, une suspension et sa levée, une
révocation permanente, un rollover et une réémission avec préservation. Les deux backends contrôlent les résultats
valides et révoqués et des instantanés de lecture seule inchangés. Les assertions couvrent l’attribution des numéros par
émetteur, les liaisons de génération, les empreintes des anciens certificats et clés, l’historique conservé, la
préservation des sujets et SAN, la rotation des clés, l’immuabilité des aperçus et les nouvelles tentatives
idempotentes. Enfin, 3.x émet et révoque de nouveau après les transitions 4.1.x.

Le second scénario injecte un échec ordinaire d’installation après signature et reprend le plan scellé avec l’autre
backend, dans les deux sens. Le travail en attente bloque toute nouvelle émission sans mutation. La reprise conserve les
compteurs, l’index, l’historique et les liaisons des certificats, et un wrapper refuse `ca`, `req` et `genpkey` pendant
la reprise. Aucun verrou obsolète n’est retiré et aucune preuve de reprise n’est réécrite. Cela qualifie le parcours
ordinaire d’échec et de reprise testé, pas la mort brutale d’un processus, une coupure ni des journaux arbitrairement
endommagés lors d’un changement de backend.

Environnement sélectionné : macOS 26.7.1 x86_64, Bash 3.2.57, GNU Make 3.81 et Python 3.15.2. Exécutables résolus :

| Backend | Chemin résolu | SHA-256 du binaire |
| --- | --- | --- |
| OpenSSL 3.5.9 | `/usr/local/Cellar/openssl@3/3.5.9/bin/openssl` | `dc503bb34895694f86043c7818209176c5d5279a3202e288f979da06df03ec32` |
| OpenSSL 4.1.0 | `/usr/local/Cellar/openssl@4/4.1.0/bin/openssl` | `ba60e673f9c8487e653afa4f6690d52baeab61c2443c708bc9f11f8a72628561` |

La première tentative du test de transition omettait le `VERIFY_PURPOSE=sslserver` obligatoire de la vérification
stricte. Les trois parcours exercés ont échoué sur cette erreur d’appel du test (y compris la vérification finale de
chaque reprise), pas sur une incompatibilité observée du backend. L’appel a été corrigé sans modifier la politique
d’exécution. L’exécution suivante a réussi les deux sens de reprise, mais le test de cycle de vie supposait un nom de
fichier canonique après une réémission avec préservation. Ce mode installe délibérément des artefacts préfixés par le
numéro de série. Le test compare désormais les entrées `newcerts` validées et les clés publiques, et sa méthode de cycle
de vie est réexécutée séparément. Aucune de ces corrections de test n’a exigé de changer l’analyse, la vérification ou
la persistance à l’exécution.

Exécuté depuis la racine du dépôt :

- `OPENSSL=/usr/local/bin/openssl make test-stage9` : suite complète, 8/8 réussis (cinq méthodes réelles de migration et
  trois d’orchestration d’outils). Elle couvre les variantes de profils RSA/EdDSA, les sujets UTF-8 et étendus, les SAN
  critiques ou absents, les échecs de la capacité de copie, les métadonnées absentes, l’inventaire obsolète, la dérive de
  politique, les aperçus immuables et les nouvelles tentatives.
- `python3 -B test/openssl-matrix.py --backend /usr/local/bin/openssl > /tmp/certnify-openssl4-slice3-matrix.jsonl` :
  code 0, les sept méthodes sélectionnées réussies, aucun enregistrement `not_applicable` et aucun échec au résumé. Sa
  méthode de migration recoupe stage 9 et n’est pas un scénario distinct supplémentaire. La méthode CRL portable couvre
  aussi les signatures corrompues, les mauvais émetteurs, les CRL invalides ou absentes et les limites de validité, sans
  mutation.
- `OPENSSL=/usr/local/bin/openssl make test-stage0` : 5/5 réussis, y compris la mise en paquet du nouveau test facultatif
  et l’exclusion des données opérationnelles.
- `python3 -B test/backend-transition.py --openssl3 /usr/local/opt/openssl@3/bin/openssl --openssl41 /usr/local/bin/openssl > /tmp/certnify-openssl4-slice3-transition.log 2>&1` :
  après la correction de l’usage strict, `test_verified_resume_across_backend_change_both_directions` a réussi dans les
  deux sens. Cette exécution a renvoyé 1 à cause de l’hypothèse de nom de fichier du test de cycle de vie décrite
  ci-dessus ; elle n’est pas présentée comme une réussite de suite complète.
- `python3 -B test/backend-transition.py --openssl3 /usr/local/opt/openssl@3/bin/openssl --openssl41 /usr/local/bin/openssl --test test_upgrade_lifecycle_and_switch_back > /tmp/certnify-openssl4-slice3-lifecycle.log 2>&1` :
  code 0 après la correction de la sélection d’artefacts. Le cycle de vie complet, y compris une nouvelle émission et une
  révocation après le retour à 3.5.9, a réussi. Les deux méthodes distinctes de transition ont donc un résultat final
  réussi issu d’une validation incrémentale ; la méthode de reprise, inchangée, n’a pas été réexécutée après la
  correction limitée au cycle de vie. Les journaux de `/tmp` sont des preuves locales éphémères.
- Fournir `/usr/local/bin/openssl` à la fois à `--openssl3` et à `--openssl41` : code 2 attendu pour famille de version
  incorrecte, avant toute création de PKI.
- Grammaire Python 3.8, cibles de documentation locales et `git diff --check` : réussis.

Aucune PKI de production ni aucun service externe de publication n’a été utilisé. Les preuves se limitent à la paire
sélectionnée et à des politiques jetables ; admettre une famille de versions ne qualifie pas chaque correctif ou
compilation. La migration avec préservation en OpenSSL 1.1.1 reste exclue. L’ensemble des stages 0 à 14, smoke et
l’acceptation plus large de plateforme restent l’objet de la tranche 4. Ces contrôles achevés n’ont démontré aucune autre
incompatibilité d’analyse ou de vérification à l’exécution ; cette tranche ajoute donc une couverture de non-régression
et de qualification sans affaiblir ni modifier la politique cryptographique.

## Contrôles exécutables

L’exigence d’écrivain exclusif du chapitre 01 nécessite aussi une acceptation du déploiement : vérifier que les comptes
étrangers au toolkit ne peuvent pas écrire l’état opérationnel, qu’aucun agent de synchronisation ou de restauration
n’écrit dans l’espace de travail en service et que les hooks de publication se bornent à exporter des artefacts. Ces
contrôles n’établissent pas de protection contre des utilisateurs privilégiés ou des processus arbitraires exécutés sous
le compte du toolkit. Ce sont des critères de déploiement, pas l’affirmation que les suites existantes imposent une
isolation par le système d’exploitation.

Le protocole de durabilité implémenté au chapitre 08 dispose d’un contrôle stage-11 dédié pour l’ordre de persistance,
les échecs de barrière et l’admission des commandes interrompues. Le comportement réel lors d’une coupure exige une
qualification distincte sur chaque pile de stockage ; l’arrêt de processus et les barrières simulées ne la satisfont pas.

| Commande | Scénarios | Couverture principale |
| --- | ---: | --- |
| make test-stage0 | 6 | Manifeste source, exclusions, initialisation de la racine, instantanés, cohérence de la carte de tests courante |
| make test-stage1 | 11 | Analyse stricte des enregistrements, arithmétique des numéros de série, comparaison textuelle des numéros avec chaque AWK installé (awk, gawk, mawk), sélection par CN, inventaires |
| make test-stage2 | 21 | Admission du backend et chemins d’exécutable avec espaces, configuration racine personnalisée, contrôles de configuration sans errexit, échecs d’écriture du propriétaire de verrou, chemins canoniques, générations, concurrence, rollover/rollback, initialisation achevée et contrats de propriété et de traps dans le même shell |
| make test-stage3 | 9 | Adaptateurs de commande réels, isolation de l’entrée des lots, résultats et reçus de lots, FILE/CHAIN |
| make test-stage4 | 20 | Erreurs de confiance et de CRL, révocation idempotente, numéros de série d’apparence décimale identique, réponse à une compromission de clé, aperçus en lecture seule, actualisation en échec, erreurs d’affichage de la CRL racine et listes vides ou révoquées |
| make test-stage5 | 16 | Matrice effective des clés classiques, parcours par défaut ML-DSA-65, algorithmes post-quantiques facultatifs, refus de ML-KEM, refus de l’appel email minimal, SAN, noms, complétude de la configuration |
| make test-stage6 | 19 | Signalement des erreurs du backend en mode silencieux, Validations et lectures d’index interrompues, capacité de signature post-quantique absente, émetteur tué, remplacements préservés, reprise de publication, propriété du générateur de rollover et transmission du nettoyage |
| make test-stage7 | 13 | Audit A01–A06, perte d’état, transport Make, robustesse des clés, égalité des SAN et UTF-8 |
| make test-stage8 | 14 | Nettoyage contrôlé, admission de la durée de chaîne, vérification DNS/IP/email/URI/sujet et à un instant de référence, lot limité au CN et CRL historiques |
| make test-stage9 | 10 | Migration par lot avec préservation, lots mixtes classiques et post-quantiques, paramètres de nouvelles clés, numéros de série d’apparence décimale identique, admission des sources et profils et mode de compatibilité explicite |
| make test-stage10 | 11 | Levée de suspension, reprise d’installation vérifiée et déplacement de l’espace de travail |
| make test-stage11 | 17 | Ordre et erreurs de persistance, signaux pendant l’admission, admission des chemins exclus, points de reprise durables, backend tué, reprise sûre et admission CRL en lecture et en écriture |
| make test-stage12 | 8 | Catégories d’autorités, EKU compilés, profils et chemins personnalisés, catégorie immuable, admission de lot, barrière après signature et commande générique explicite |
| make test-stage13 | 9 | Autorisation explicite des hooks d’administrateur, périmètre de persistance, échéances et annulation de publication, y compris au démarrage d’un hook, validation par relecture distante, fichiers temporaires sous TMPDIR |
| make test-stage14 | 10 | Inventaires de certificats finaux, sélection par statut, sortie stdout et fichier, sélecteurs d’autorité et résolution historique, y compris avec un tri défaillant |
| make test-smoke | Parcours d’intégration | Types, profils, SAN, émission, révocation, remplacement de clé, exemples en ligne de commande et statut de vérification d’un intermédiaire avant et après révocation |

Les nombres ci-dessus recensent les méthodes `test_*` actuelles, pas des résultats d’exécution ni des décomptes de
sous-tests. Stage 0 les compare au manifeste source, aux cibles Make et aux commandes de lancement documentées. Les
résultats historiques ci-dessous conservent leur périmètre et leurs nombres d’origine.

Les noms de commandes numérotés par stage sont des identifiants stables de suites de tests, pas un plan d’implémentation
en cours. La qualification comportementale complète historique du 2026-09-19 a réussi les 55 scénarios de non-régression
et smoke sur la plateforme indiquée au chapitre 09. Cela consigne un périmètre de test, pas une garantie pour des
systèmes non testés ou pour chaque point de défaillance.

## Mesure de l’historique conservé (2026-10-27)

Le risque R1 concerne la persistance répétée de tout l’espace de travail, pas une perte de durabilité établie.
`test/benchmark-durability.py` fournit désormais une mesure facultative avec de véritables lots avec préservation et des
fichiers réguliers conservés synthétiques ; voir la
[méthode et la commande](../test/README.md#retained-history-performance-measurement). Le benchmark vérifie la réussite de
l’émission, les reçus achevés par élément, l’absence d’état de reprise bloquant, la validité des chaînes obtenues et la
persistance de chaque fichier historique synthétique à chaque parcours d’arborescence. Il ne modifie que l’utilitaire
copié dans chaque environnement de test, délègue chaque barrière réelle et exporte des données agrégées.

La mesure utilise macOS 26.7.1 x86_64, Bash 3.2.57, GNU Make 3.81, Python 3.15.2 et OpenSSL 3.5.9 sélectionné par
`OPENSSL=/usr/local/opt/openssl@3/bin/openssl`. L’exécutable par défaut annonce actuellement OpenSSL 4.1.0 et a été
correctement refusé par le contrôle de backend ; une première exécution de stage 0 a donc réussi quatre tests et échoué
à l’initialisation de la racine. Avec le backend 3.x explicite, stage0 (5 tests) et stage11 (15 tests) complets ont
réussi. Le benchmark refuse aussi un nombre de répétitions non positif et OpenSSL 4.x avant de créer un environnement de
test. La grammaire Python 3.8 et les cibles des liens de documentation locaux ont été contrôlées ; ce n’est pas une
exécution sous Python 3.8. Aucune réexécution de suite complète ou de smoke n’est revendiquée pour ce changement
d’outillage de test.

Le parcours observé avec préservation effectue une paire initiale d’admission et d’achèvement, puis trois transactions
par ligne (réservation, émission, achèvement du reçu). L’émission vide aussi cinq phases de reprise et scelle un point de
reprise. Les cas mesurés effectuent donc `2 + 12 * rows` parcours complets d’arborescence : 14 pour une ligne et 38 pour
trois. Un historique supplémentaire de H fichiers entraîne H synchronisations par parcours (respectivement 14,000 et
38,000 synchronisations de fichiers supplémentaires pour H=1,000). Les nombres d’appels de l’utilitaire sont de 4/10
`begin`, 4/10 `finish`, 5/15 `flush` et 1/3 `seal` pour une ou trois lignes. Ils décrivent des premières tentatives
réussies dans ce parcours, pas toutes les opérations ni tous les modes de nouvelle tentative.

Commande exécutée (18 échantillons réussis, 36 certificats finaux réémis) :

```sh
OPENSSL=/usr/local/opt/openssl@3/bin/openssl python3 -B test/benchmark-durability.py \
  --rows 1 3 --history-files 0 100 1000 --repeat 3 \
  > /tmp/certnify-r1-benchmark.jsonl
```

Ces mesures ont précédé l’atténuation du couplage au contexte shell ci-dessous ; la matrice de performance n’a pas été
réexécutée après ce changement. Chaque fichier ajouté contient 4,096 octets. Le tableau n’utilise que les répétitions 2
et 3, exécutées sans suites de tests concurrentes. La répétition 1 a chevauché stage0/stage11 et est exclue des
comparaisons de durée ; ses assertions d’exactitude et de décompte ont aussi réussi. Les valeurs sont des médianes, avec
minimum et maximum observés entre parenthèses, en secondes. Deux répétitions conservées constituent une petite
observation locale, pas un intervalle de confiance ni un engagement de débit.

| Lignes du lot | Fichiers d’historique ajoutés | Parcours complets | Secondes du lot entier | Secondes de parcours d’arborescence, appels de synchronisation compris |
| ---: | ---: | ---: | --- | --- |
| 1 | 0 | 14 | 15.313 (14.970–15.655) | 0.289 (0.287–0.290) |
| 1 | 100 | 14 | 15.696 (15.068–16.324) | 0.472 (0.448–0.496) |
| 1 | 1,000 | 14 | 17.335 (16.525–18.146) | 2.047 (1.999–2.095) |
| 3 | 0 | 38 | 40.804 (40.750–40.858) | 1.070 (1.065–1.074) |
| 3 | 100 | 38 | 41.341 (41.169–41.513) | 1.550 (1.549–1.551) |
| 3 | 1,000 | 38 | 45.526 (45.403–45.650) | 5.712 (5.693–5.730) |

Pour trois lignes, l’ajout de 1,000 fichiers augmente d’environ 4.64 secondes le temps de parcours et de 4.72 secondes le
temps total du lot, en comparant ces médianes. Cela confirme un coût mesurable dépendant de l’historique et son
amplification par les parcours répétés. R1 est désormais reproductible et quantifié pour cet environnement de test ; le
coût croissant reste une limite de conception connue. Aucun seuil de performance ni volume de déploiement cible n’ayant
été fourni, cette observation n’établit pas de limite de capacité et ne justifie pas à elle seule un nouveau protocole de
persistance.

Le protocole et le périmètre de synchronisation sont inchangés. L’inspection des CRL utilise déjà l’admission en lecture
dans cette révision et ne subit donc pas ces barrières d’écriture. Les autorités historiques et les journaux de reprise
achevés doivent rester couverts ; les exclure, ou mémoriser une décision de fichier inchangé sans protocole durable de
suivi des écritures, exigerait une conception et une qualification des échecs distinctes. Utiliser des mesures à la taille
d’historique et sur le stockage prévus pour estimer la durée des lots opérationnels. L’historique synthétique, les petits
lots EC, les caches chauds et le surcoût des sondes limitent l’extrapolation ; ces résultats ne qualifient ni de grands
déploiements réels, ni un stockage à froid, ni une coupure, ni des services distants, ni des systèmes de fichiers réseau.

## Atténuation du couplage au contexte shell (2026-10-27)

Le risque R2 est borné par le
[contrat explicite d’initialisation et de propriété](08-architecture-and-reliability-fr.md#contrat-dinitialisation-et-de-propriété-du-shell)
et une nouvelle couverture de non-régression. L’initialisation reconnaît désormais un marqueur final de disponibilité en
lecture seule et non exporté, au lieu de considérer l’existence de `pki_begin` comme la preuve du chargement de toutes les
fonctions auxiliaires et de l’initialisation de la propriété.

`ShellContext.test_bootstrap_does_not_trust_function_presence_or_inherited_state` échoue avec l’ancien fichier de HEAD dans
un environnement jetable copié d’après le manifeste et réussit avec le nouveau. Il couvre une fonction préexistante ou
exportée, des valeurs héritées de marqueur et de propriété et l’initialisation dans un nouveau Bash enfant. Il retire
aussi un fichier auxiliaire dans une copie jetable et exige une sortie non nulle sans marqueur de disponibilité. Ce cas
supplémentaire a révélé que Bash 3.2 signale zéro à un trap EXIT lorsque `source` ne peut pas ouvrir un fichier ; le
chargeur ordonné contrôle maintenant explicitement la présence et la lisibilité des fichiers auxiliaires avant de les
sourcer. Deux autres méthodes ShellContext couvrent un nouveau source avec une propriété active et des traps
personnalisés, l’admission et la journalisation imbriquées, le nettoyage normal, une erreur ordinaire, SIGTERM/SIGINT et
une nouvelle tentative bloquée sans changement d’état.
`Recovery.test_rollover_handoff_keeps_one_owner_and_generator_cleanup` contrôle la véritable transmission dans le même
shell, le nettoyage EXIT du générateur en cas de succès et d’échec de signature, l’historique d’émetteur conservé et le
refus d’une nouvelle tentative aveugle.

L’architecture à état global demeure. Le changement rend explicite l’achèvement de l’initialisation et fournit des limites
exécutables autour de la propriété et des traps ; il n’introduit ni API de générateur avec retour ni verrous distribués.
Toute l’instrumentation et tout le matériel PKI généré appartiennent à des environnements jetables.

La validation a utilisé macOS, Bash 3.2.57, GNU Make 3.81, Python 3.15.2 et OpenSSL 3.5.9, sélectionné par
`OPENSSL=/usr/local/opt/openssl@3/bin/openssl` :

| Contrôle exécuté | Résultat |
| --- | --- |
| `make test-stage0` | 5/5 réussis |
| `make test-stage2` | 12/12 réussis |
| `make test-stage3` | 8/8 réussis |
| `make test-stage6` | 16/16 réussis |
| `make test-stage11` | 15/15 réussis |

C’est une validation incrémentale de 56 méthodes distinctes, pas de la suite complète. Le contrôle préalable de fichier
auxiliaire absent a été ajouté alors que stage2 était déjà en cours ; stage0 et les trois méthodes ShellContext ont été
réexécutés avec succès avec le chargeur final. Les stages 3, 6 et 11 se sont ensuite exécutés avec ce chargeur, y compris
le test réel de transmission du rollover. Les réexécutions ciblées ne sont pas comptées comme des méthodes
supplémentaires. `bash -n` a réussi pour les cinq fichiers shell modifiés ; les deux fichiers de test Python modifiés
s’analysent avec la grammaire Python 3.8. Les cibles des liens de documentation locaux et `git diff --check` ont réussi.
Smoke et les autres suites n’ont pas été réexécutés ; aucune qualification réelle de coupure, de système de fichiers réseau
ou de publication distante n’est sous-entendue.

## Matrice de backends OpenSSL (2026-10-27)

Cette exécution historique précède le [changement d’admission 4.1](#tranche-1-dadmission-openssl-41-2026-10-27). Ses
résultats de refus de 4.1.0 décrivent l’ancien contrôle.

Le risque R3 dispose désormais d’un contrôle de compatibilité exécutable et facultatif, `test/openssl-matrix.py`, avec six
méthodes comportementales communes et une méthode supplémentaire de migration avec préservation en OpenSSL 3.x. Le
[contrat de sélection et d’exécution](../test/README.md#openssl-backend-matrix) couvre les extensions ASN.1, les
métadonnées de clés, l’analyse de l’émetteur, de la signature et des dates des CRL, la vérification stricte et
l’interprétation des échecs. Une nouvelle méthode CRL portable contrôle les limites lastUpdate incluse et nextUpdate
exclue, les signatures corrompues, les mauvais émetteurs et les entrées mal formées ou absentes, sans changement d’état.

La matrice enregistre les chemins, versions et empreintes réels des exécutables. Sur cet hôte,
`/usr/local/opt/openssl@3.2` à `openssl@3.6` mènent tous à l’exécutable installé 3.5.9 ; l’argument supplémentaire
`--backend .../openssl@3.2/bin/openssl` a été signalé comme un alias, pas comme une autre version testée. Des attentes
contradictoires d’acceptation et de refus pour ces alias renvoient le statut 2 avant tout environnement de test. Attendre
volontairement l’acceptation de LibreSSL produit un enregistrement d’admission en échec et le statut 1 de la matrice ; une
sonde en échec n’est pas omise silencieusement.

Environnement : macOS 26.7.1 x86_64, Bash 3.2.57, GNU Make 3.81, Python 3.15.2. OpenSSL 3.5.9 et 4.1.0 provenaient de
l’installation locale existante ; LibreSSL 3.3.6 était `/usr/bin/openssl`. OpenSSL 1.1.1w a été compilé à partir de
l’[archive officielle de la version](https://mta.openssl.org/pipermail/openssl-announce/2023-September/000274.html), dont le
SHA-256 a été vérifié comme étant `cf3098950cb4d853ad95c0841f1f9c6d3dc102dccfcacd521d93925208b76ac8`. Il a été configuré avec
`darwin64-x86_64-cc no-shared no-tests`, compilé avec `make -j4` et installé avec `make install_sw install_ssldirs`
exclusivement sous `/tmp/certnify-r3-openssl.sSpJ2u/install`. Aucun OpenSSL du système n’a été remplacé. La suite de tests
propre au projet OpenSSL n’a pas été exécutée ; il s’agit de tests Certnify.

La première exécution 1.1.1w utilisait l’exécutable de l’arborescence de compilation avant l’installation de son
`openssl.cnf` par défaut. Trois méthodes ont échoué à l’inspection des demandes SAN parce que cette configuration manquait.
Le préfixe a ensuite été complété et les six méthodes communes réexécutées avec son exécutable installé. Ces échecs
exploratoires relèvent de la préparation de l’environnement, pas d’un défaut d’analyse de Certnify. La précision apportée
aux limites des CRL a été réexécutée séparément sur les deux backends acceptés.

Résultats finaux observés (méthodes ciblées, pas des suites complètes) :

| Backend réel | Contrôles comportementaux | Preuve d’admission |
| --- | --- | --- |
| OpenSSL 1.1.1w, installation temporaire complète | 6/6 méthodes communes réussies | Initialisation acceptée ; migration avec préservation 3.x non applicable |
| OpenSSL 3.5.9, installation existante | 7/7 méthodes réussies | Initialisation acceptée |
| OpenSSL 4.1.0, installation existante | Sans objet | Génération de racine par Make et en direct refusée ; environnement de test inchangé |
| LibreSSL 3.3.6, exécutable système | Sans objet | Génération de racine par Make et en direct refusée ; environnement de test inchangé |

Commandes exécutées depuis la racine du dépôt :

```sh
python3 -B test/openssl-matrix.py \
  --backend /usr/local/opt/openssl@3/bin/openssl \
  --backend /usr/local/opt/openssl@3.2/bin/openssl \
  --backend /tmp/certnify-r3-openssl.sSpJ2u/openssl-1.1.1w/apps/openssl \
  --reject-backend /usr/local/bin/openssl --reject-backend /usr/bin/openssl \
  --jobs 2 > /tmp/certnify-r3-matrix.jsonl
# After completing the temporary 1.1.1w installation:
python3 -B test/openssl-matrix.py \
  --backend /tmp/certnify-r3-openssl.sSpJ2u/install/bin/openssl \
  > /tmp/certnify-r3-111-complete.jsonl
```

La première commande a renvoyé 1 pour les trois échecs de préparation ci-dessus ; ses méthodes 3.5.9 et ses quatre sondes de
refus ont réussi. La seconde a renvoyé 0. La méthode finale des limites de CRL a ensuite été réexécutée directement sur les
deux backends (deux réussites). Ces chemins temporaires consignent cette exécution ; leur substituer des installations
complètes pour la reproduire ailleurs. Les empreintes des binaires et les identités résolues restent dans le JSONL. On
compte 13 combinaisons finales réussies de backend et de méthode, couvrant sept méthodes distinctes ; les réexécutions
ciblées et les sondes négatives volontaires de la ligne de commande ne sont pas des méthodes supplémentaires.

`OPENSSL=/usr/local/opt/openssl@3/bin/openssl make test-stage0` a réussi 5/5 méthodes, y compris la mise en paquet source des
deux nouveaux outils de test. La grammaire Python 3.8, les cibles des liens de documentation locaux et `git diff --check` ont
réussi. Aucune réexécution de suite complète ou de smoke n’est revendiquée pour ce changement d’outillage de matrice. Aucun
changement d’analyseur à l’exécution n’a été nécessaire pour les installations de backend complètes.

Cette matrice ciblée étend les preuves aux deux familles de backends acceptées. Elle ne remplace pas la qualification
complète historique, ne prouve pas la compatibilité de chaque correctif 1.1.1 ou version 3.x et ne qualifie ni Linux, ni
Python 3.8, ni d’autres architectures, ni une coupure du stockage, ni des systèmes de publication distants. La migration avec
préservation reste limitée à 3.x. Le filtre existant de versions acceptées et les analyseurs à l’exécution sont inchangés.

## Scénarios d’acceptation

| ID | Niveau | Scénario et résultat attendu |
| --- | --- | --- |
| A01 | Requis | Nouvelle racine : certificat CA=true analysable, pathlen attendu, clé correspondante, autovérification, métadonnées, permissions de clé restreintes |
| A02 | Requis | Répéter la racine avec un DN identique : clé, certificat et numéro inchangés ; un DN différent échoue |
| A03 | Requis | Clé racine présente mais certificat absent : réutiliser la clé réelle, y compris Ed25519 avec un appel demandant RSA par défaut ; les métadonnées indiquent la clé réelle |
| A04 | Requis | ROOT_PATHLEN explicitement vide : aucune contrainte de longueur de chemin dans l’extension racine |
| A05 | Requis | Chaque type : intermédiaire CA=true/pathlen=0 signé par la racine, keyCertSign+cRLSign, chaîne intermédiaire+racine |
| A06 | Requis | Même intermédiaire sain au-delà du seuil : aucune émission ; un DN différent, une expiration proche, une réémission forcée, une révocation ou un remplacement de clé demandé produit un nouveau certificat selon le cas |
| A07 | Requis | FORCE_REUSE_KEY conserve la clé ; ROTATE_KEY ou le traitement par défaut d’une révocation ou d’un changement d’algorithme l’archive et la remplace, sauf réutilisation forcée |
| A08 | Requis | Chaque profil et alias : comparer au document 04 les contraintes de base décodées, les usages, la criticité de l’EKU, SKI/AKI et les extensions serveur historiques |
| A09 | Requis | RSA, chaque courbe EC prise en charge, Ed25519, Ed448 : la clé générée est analysable et le certificat correspondant est vérifié pour les combinaisons de backend et de signature prises en charge |
| A10 | Requis | Entrées SAN typées et historiques : suppression des espaces, dédoublonnage, ordre par type, deux-points des URI, défauts server/email et contenu SAN décodé obtenu |
| A11 | Requis | Un CN actif en double échoue avant le remplacement de la clé finale ; ALLOW_DUPLICATE_CN le contourne ; les enregistrements révoqués ou expirés ne bloquent pas un renouvellement valide |
| A12 | Requis | FORCE_NEW_KEY=0 réutilise la clé ; =1 sauvegarde une clé existante, conserve les artefacts nommés par numéro de série et remplace la clé, la CSR, le certificat et la fullchain canoniques correspondants ; rotate conserve les artefacts canoniques et utilise des artefacts srl-serial-stem |
| A13 | Requis | La fullchain finale contient uniquement certificat final+intermédiaire ; la chaîne d’AC contient intermédiaire+racine ; les permissions des fichiers respectent le contrat de stockage |
| A14 | Requis | Un intermédiaire désactivé ou révoqué bloque l’émission sauf contournement explicite ; son remplacement retire le marqueur de désactivation |
| A15 | Requis | Les modes de vérification implémentent la table de sortie OK/REVOKED/ERROR ; les erreurs de précondition échouent même en mode info |
| A16 | Requis | Sélection finale par FILE/SERIAL/CN, absence d’effet sur un état déjà R, correspondance des motifs, normalisation du nom de fichier dans l’index, mise à jour facultative de la CRL |
| A17 | Requis | La révocation du seul intermédiaire modifie l’enregistrement racine et le marqueur sans changer le statut des certificats finaux ; l’opération en masse sélectionne V ou V,E selon la demande |
| A18 | Requis | Signatures de CRL et liaison à l’émetteur, numéro de CRL croissant, entrées de motif et de numéro de série, et intervalle nextUpdate demandé |
| A19 | Requis | Le rollover préserve l’ancienne génération ; une CRL ou révocation historique ultérieure ne modifie que l’état historique, jamais l’état actif |
| A20 | Requis | Le rollback préserve la génération courante, restaure la génération sélectionnée, valide les liaisons et conserve tout statut révoqué ou désactivé |
| A21 | Requis | L’inventaire exporte les sources active, historique la plus récente et explicite avec des statuts corrects, une analyse robuste des DN et dates, sans en-tête, et une sortie réussie après écriture |
| A22 | Requis | Un lot de réémission non vide traite toutes les lignes, l’aperçu n’en exécute aucune, une entrée vide réussit, l’absence d’entrée du dernier rollover échoue, les échecs apparaissent dans le statut global |
| A23 | Requis | La migration préservant la politique conserve les exigences de sujet, SAN et profil ou signale explicitement le mode avec perte limité au CN |
| A24 | Requis | La CRL finale refuse les lignes V non expirées sauf contournement ; CRL_HOURS est prioritaire ; PEM/DER représentent la même CRL ; les liens latest pointent vers les sorties versionnées |
| A25 | Requis | Un échec de publication est propre à chaque artefact et peut être repris ; les fichiers d’empreinte suivent l’encodage stable déclaré ; aucun faux succès de publication distante |
| A26 | Requis | Deux émetteurs concurrents ne dupliquent jamais de numéros ; émission, révocation, CRL et rollover partagent un verrouillage cohérent |
| A27 | Requis | Échecs représentatifs aux limites de validation : clés et historique antérieurs préservés ; numéro validé jamais réutilisé ; le redémarrage signale les artefacts partiels et exige la reprise d’un plan vérifié ou une réconciliation explicite |
| A28 | Requis | Les métacaractères d’expressions régulières, barres obliques, guillemets et caractères Unicode du CN, ainsi que les métacaractères shell des SAN/TSV, restent des données et ne peuvent ni sortir du stockage ni exécuter du code |
| A29 | Requis | Les entrées de répertoire par lien symbolique, alias, chemin imbriqué ou absolu se résolvent de manière cohérente et ne peuvent contourner ni confinement ni verrouillage |
| A30 | Requis | Un champ TSV de révocation vide et des numéros grands ou à zéros initiaux sont correctement analysés ; la réparation du compteur choisit max+1 sans troncature |
| A31 | Requis | Des CRL absentes, obsolètes ou d’un mauvais émetteur ne peuvent pas satisfaire silencieusement une vérification stricte de révocation |
| A32 | Requis | Tous les aperçus laissent inchangés clés, index, compteurs, marqueurs, répertoires et CRL |
| A33 | Requis | Importer les dispositions normales et de rollover, les générations d’émetteur archivées, les chemins de configuration obsolètes et les signalements d’artefacts manquants sans réinitialiser l’historique |
| A34 | Requis | La mise en paquet depuis une extraction propre inclut le profil racine et exclut toutes les données sensibles d’autorité générées |
| A35 | Requis | Ne lever que certificateHold sur un certificat final ou un intermédiaire ; conserver les révocations permanentes, le statut expiré, les marqueurs de désactivation sans rapport et les CRL archivées ; publier des PEM/DER courants concordants et refuser la réutilisation d’une CRL finale obsolète |
| A36 | Requis | Reprendre une installation scellée après interruption de l’index, de la clé ou du certificat sans signer ni avancer les compteurs ; refuser les sources modifiées ou absentes, la dérive de cible d’un alias de clé, une validité expirée et les plans non scellés |
| A37 | Requis | Prévisualiser et appliquer la nouvelle liaison hors ligne d’un espace de travail, autorités imbriquées et historiques et alias absolus internes compris ; préserver l’état, refuser les configurations dangereuses, reprendre une installation partielle de configurations et d’alias |
| A38 | Requis | Imposer les catégories d’émission propres aux autorités sur les profils compilés et les certificats finaux signés ; refuser les changements de catégorie et les lots de préservation incompatibles avant toute mutation ; conserver un journal bloquant après un usage signé inattendu |
| A39 | Requis | Après une révocation pour compromission, refuser la réutilisation silencieuse de la clé du certificat final ; révoquer tous les certificats intermédiaires non expirés de la clé, désigner un intermédiaire précédent par son numéro de série, et échouer si la réponse n’est pas prouvée complète |

## Limites des preuves

A01–A14 sont couverts par les tests de racine et d’initialisation, de clés et de profils et par smoke ; ce n’est pas une
matrice exhaustive de backends et d’extensions. A15–A18 et A31–A32 utilisent des chaînes réelles, les deux CRL requises, la
révocation, des entrées mal formées et des instantanés de l’espace de travail. A19–A20 et A26 utilisent de véritables
transitions de répertoires, des émetteurs historiques et des processus concurrents du toolkit. A21–A23 couvrent les
inventaires stricts, la migration avec préservation, le mode explicite avec perte limité au CN et les lots partiels. Stage 9
contrôle en outre les preuves sources, le DER complet du sujet, l’égalité des extensions, les paramètres de clés, les
instantanés d’aperçu et les reçus de nouvelle tentative. A24–A25 utilisent un système de publication local factice, les
octets exacts d’empreinte et une publication interrompue des alias et du DER. A27 injecte des échecs représentatifs de
backend, d’installation, de déplacement et de contrôle ultérieur ainsi que SIGKILL ; ce n’est pas un test exhaustif d’arrêt
brutal à chaque instruction ni de coupure. A28–A30 exercent les métacaractères d’entrée, le confinement et les limites
exactes des numéros de série. A33 refuse les liaisons obsolètes et l’historique manquant et importe les anciennes dispositions
prises en charge ; stage 10 exerce en outre la nouvelle liaison explicite hors ligne de tout l’espace de travail et la reprise
de plans interrompus. Cela ne qualifie ni une migration en service ni une réparation arbitraire après arrêt brutal. A34
contrôle la mise en paquet des sources, pas la divulgation historique de secrets. Ces tests n’utilisent ni AC opérationnelle
ni véritable système de publication distant.

## Traçabilité des sources

| Source | Couverture de la spécification |
| --- | --- |
| Makefile | 02 surface des opérations et défauts ; 06 utilitaires CRL ; 07 branchement du cycle de vie ; 09 limites de compatibilité |
| bin/pki-env.sh | 02 sélection et validation ; 03 disposition, index et métadonnées ; 04 clés et configuration ; 08 verrous |
| bin/gen-root.sh | 05 parcours racine ; 03 métadonnées racine ; 04 empreinte et longueur de chemin racine |
| bin/gen-intm.sh | 05 renouvellement et remplacement de clé d’intermédiaire ; 03 archives et alias |
| bin/gen-leaf.sh | 05 parcours final ; 04 traitement des SAN ; 03 noms, sélection des doublons et numéros de série |
| bin/pki-policy.sh | 04 compatibilité effective clé/profil, résolution de la catégorie d’autorité et admission des usages compilés et signés |
| bin/gen-server.sh, bin/gen-user.sh | 02 défauts et priorité des profils ; 04 sélection de profil selon la clé |
| bin/gen-code.sh | 02 routage et défauts dev/code |
| bin/gen-email.sh, bin/gen-archive.sh | 02 analyse des modes ; 04 profils spécialisés |
| bin/verify.sh | 06 résolution, confiance, modes CRL et statut |
| bin/revoke-leaf.sh | 06 sélection, motif, idempotence et actualisation de CRL |
| bin/revoke-intm.sh | 06 révocation côté racine et marqueur |
| bin/revoke-intm-and-leafs.sh | 06 statuts en masse, échec partiel, limites de l’aperçu |
| bin/intm-rollover.sh | 07 préservation de génération et disposition commune |
| bin/intm-rollback-to-legacy.sh | 07 comportement de restauration et de sauvegarde |
| bin/list-leafs-by-issuer.sh | 03 TSV ; 07 sélection et export |
| bin/intm-reissue-leafs.sh | 07 contrôle préalable des sources, répartition par l’environnement, reçus et résultats globaux |
| bin/pki-migration.sh | 07 liaison des sources, admission des profils et clés, CSR avec préservation et comparaison du sujet et des extensions |
| bin/intm-publish-final-crl.sh | 07 formats de CRL finale, gardes, publication par commande |
| profiles/root/base.cnf | 04 politique complète de la racine et des intermédiaires côté racine |
| profiles/intermediate/base.cnf | 04 contraintes d’intermédiaire |
| profiles/leaf/*.cnf | 04 matrice exacte des extensions finales |
| test/smoke.sh | Couverture d’intégration à l’exécution décrite ci-dessus |
| README.md, specifications/guides/ | Documentation utilisateur secondaire, contrôlée par rapport à l’implémentation |
| .gitignore | 09 exclusions de paquet et d’état généré |

Le matériel de PKI d’un espace de travail opérationnel n’est jamais un environnement de test ni une source normative de
politique. Le profil racine et tous les fichiers de spécification et de guide sont des entrées explicites du manifeste source.

Les fichiers auxiliaires partagés pki-state.sh, pki-records.awk, pki-policy.sh, pki-input.sh, pki-san.awk, pki-san-output.awk,
pki-crl.sh, pki-crl-history.sh, pki-clean.sh, pki-compromise.sh, pki-validity.sh, pki-time.awk et pki-recovery.sh implémentent les contrats
communs aux scripts. `bin/recovery.sh` implémente l’interface de rapport et d’acquittement du chapitre 08.

## Acceptation des corrections d’audit (2026-09-20)

La suite de corrections A01–A06 ajoute des contrôles sémantiques et de limites d’échec aux 55 scénarios d’origine. En
particulier, les refus préalables comparent des instantanés d’autorité, tandis qu’une discordance de SAN après signature doit
conserver l’historique émis et le journal en attente sans installer le certificat nommé. Les tests n’utilisent aucune PKI en
service. Les résultats d’exécution datés et les limites de qualification sont consignés dans ce chapitre.

La suite d’exploitation courante contrôle en outre l’aperçu et l’application du nettoyage, l’admission de la durée de la chaîne
d’émission avant mutation, l’identité et l’usage applicatifs explicites, les CRL strictes de toute la chaîne, la réémission par
lot de noms de personnes et le renouvellement des CRL pour les clés conservées et les rollovers de répertoires. Ses
instantanés ne concernent que des environnements jetables. Les résultats ciblés de correction ci-dessous sont distincts d’une
qualification par suite complète.

## Validation de la correction de quatre défauts (2026-09-21)

Dix scénarios ciblés ont réussi dans l’environnement local macOS/OpenSSL 3.6.4 :

- Stage 6 (sept) : `test_resume_refuses_new_revocations_and_newer_crls`,
  `test_refresh_preserves_final_archives_and_updates_both_formats`,
  `test_leaf_rekey_failure_preserves_old_pair`,
  `test_digest_encodings_backend_and_publication_retry`,
  `test_failed_der_and_alias_preserve_latest_and_resume`,
  `test_resume_requires_unchanged_record_and_refresh_failure_preserves_aliases`,
  `test_forced_first_key_has_matching_canonical_and_serial_artifacts`.
- Stage 8 (trois) : `test_archive_defaults_fit_issuer_and_explicit_duration_is_not_capped`,
  `test_chain_duration_limit_before_mutation`,
  `test_historical_crls_cover_old_and_active_leafs`.

Ils couvrent le refus de CRL obsolètes sans publication ni changement d’état, la préservation des archives et la cohérence
PEM/DER courante, le remplacement cohérent des artefacts finaux canoniques et nommés par numéro de série, la reprise après
échec de publication ou de conversion, et les durées d’archive par défaut de 3600 jours par les deux alias Make, l’émission
directe et l’émission par lot. Une validité explicite excessive échoue toujours avant toute mutation d’autorité. La syntaxe
Bash et `git diff --check` ont réussi. Les suites complètes et smoke n’ont pas été réexécutées ; la publication distante
réelle, la coupure et les autres plateformes restent non qualifiées.

## Validation de la migration avec préservation (2026-09-21)

40 scénarios distincts ont réussi sous macOS local avec OpenSSL 3.6.4, sur des PKI temporaires générées ne contenant que les
sources :

- Suites complètes des stages 0, 1, 3 et 5 : 29 scénarios.
- Les cinq scénarios de migration de stage 9 : sujets UTF-8 complets et SAN mixtes, paramètres de clés RSA/EC/Ed25519/Ed448 et
  nouvelles clés, variantes S/MIME, profils personnalisés, sujets étendus, SAN critiques ou absents, immuabilité de l’aperçu,
  nouvelles tentatives, preuves manquantes, profils modifiés et échec de décodage du backend.
- Stage 4 : `test_dry_runs_leave_no_lock_or_state`.
- Stage 7 : `test_profile_san_conflicts_fail_before_signing`,
  `test_empty_request_and_profile_only_sans`,
  `test_post_sign_san_mismatch_is_not_installed`.
- Stage 8 : `test_batch_user_without_email_and_cn_only_warning`,
  `test_archive_defaults_fit_issuer_and_explicit_duration_is_not_capped`.

La syntaxe Bash/Python et `git diff --check` ont aussi réussi. Aucun certificat opérationnel n’a été migré. C’est une
qualification ciblée, pas une réexécution de toutes les suites et de smoke, un nouvel audit PKI exhaustif ni une qualification
d’autres versions d’OpenSSL.

## Validation de la maintenance (2026-09-21)

Les changements relatifs à la levée de suspension, à la reprise d’installation vérifiée et à la nouvelle liaison hors ligne de
l’espace de travail ont réussi **101 méthodes de test distinctes sur les stages 0 à 10**, avec des réexécutions ciblées après
ajustements. Nombres par suite : 4, 9, 6, 8, 9, 8, 15, 13, 13, 5 et 11. Les dernières réexécutions ciblées couvrent le contenu
des alias de clés en reprise, l’interruption répétée de la nouvelle liaison des configurations et alias de répertoires, les
autorités imbriquées et historiques, la préservation des archives de CRL et le refus de réutilisation obsolète après levée, la
neutralisation de la reprise automatique en aperçu et le refus de reprendre des résultats incertains du backend.

Stage 10 utilise de véritables PKI jetables générées par OpenSSL. Il vérifie la levée de suspension d’un certificat final et
d’un intermédiaire, le statut expiré, le refus des révocations permanentes, les marqueurs de désactivation indépendants, les CRL
historiques, la concordance PEM/DER courante et les aperçus en lecture seule. Des injections de fautes interrompent l’opération
après validation de l’index et entre les installations de clé et certificat ou de configuration et alias. La reprise préserve les
compteurs de numéros de série et de CRL, refuse les preuves modifiées, les plans corrompus ou non scellés et les artefacts
expirés, et ne signe jamais à nouveau. Le déplacement contrôle les clés, l’historique et les compteurs inchangés, les espaces
dans le nouveau chemin, les configurations d’AC imbriquées et historiques, les alias absolus de fichiers et de répertoires et les
opérations postérieures à la nouvelle liaison.

Environnement exécuté : macOS, Bash 3.2.57, OpenSSL 3.6.4 et Python 3.14.7. Tous les scripts Bash ont passé les contrôles de
syntaxe ; les fichiers de test Python s’analysent correctement. Le manifeste source, les liens relatifs de documentation et
`git diff --check` ont réussi. Smoke n’a pas été réexécuté. Ce sont des preuves locales de non-régression, pas une qualification de
coupure, de systèmes de fichiers réseau, d’autres versions d’OpenSSL ou plateformes, de migration en service, de réparation
arbitraire après arrêt brutal ou d’une PKI de production. Les journaux privés d’achèvement conservent des artefacts préparatoires
et sont délibérément exclus des paquets sources et des cibles de nettoyage.

## Validation de la durabilité (2026-09-21)

La barrière durable, les barrières de persistance contrôlées et l’admission par point de reprise sont implémentées, et non une
extension proposée. `make test-stage11` a réussi ses **13 méthodes** sous macOS avec Python 3.14.7 et OpenSSL 3.6.4. La couverture
comprend l’intention avant l’exécution du backend, les données avant le retrait de la barrière, les barrières de fichiers et de
répertoires, le refus sans repli d’un vidage complet macOS, la mémorisation des erreurs, la revue manuelle répétable après une
erreur de barrière, l’échec de retrait, le refus des fichiers spéciaux et celui des chemins opérationnels situés dans les
exclusions de persistance.

Des environnements d’intégration jetables exercent aussi un backend tué avec un index volontairement tronqué et sans journal
d’émission, une installation finale scellée tuée, la reprise explicite et automatique sans double signature, une seconde
interruption pendant la reprise d’un échec ordonné, et les échecs des barrières initiale et finale. Une barrière ne peut pas être
contournée par une variable de propriété héritée. Le parcours ordinaire et historique d’acquittement du journal est retesté
séparément par stage 6 après l’ajout de l’intention de revue durable.

Ce sont des tests du protocole logiciel et des appels système locaux. Ils n’émulent pas les caches d’écriture matériels et
n’établissent pas la durabilité lors d’une coupure réelle. Aucune PKI en service n’a été modifiée ; Linux, le stockage réseau ou
synchronisé, les coupures matérielles, la défaillance du support et la durabilité du système de publication distant restent non
qualifiés. La mise en paquet des sources, la syntaxe Python/Bash, les liens relatifs de documentation et `git diff --check` ont
aussi été contrôlés.

Les stages 0 à 10 complets et les 13 méthodes de stage 11 ont réussi : **115 méthodes de test distinctes**, avec des réexécutions
ciblées après les derniers ajustements d’admission des chemins, d’acquittement et de reprise répétée. `make test-smoke` a aussi
réussi. Smoke s’est exécuté avant ces dernières précisions d’admission et de revue ; les tests ciblés correspondants ont réussi
après elles. Ce sont des preuves incrémentales de non-régression, pas l’affirmation que chaque suite a été réexécutée sur une même
révision finale figée. Les derniers contrôles de syntaxe, de manifeste source, de liens locaux et de diff ont réussi. Aucune coupure
matérielle ni exécution Linux n’a été testée.

## Validation des catégories d’émission (2026-09-22)

**29 méthodes de test distinctes ont réussi**, sur des PKI jetables ne contenant que les sources, sous macOS, Bash 3.2.57, GNU Make
3.81, OpenSSL 3.6.4 et Python 3.14.7 :

- Stage 2 : les 6 méthodes, dont les écrivains concurrents, le remplacement de clé, rollover/rollback et la normalisation des
  métadonnées historiques.
- Stage 5 : les 8 méthodes par la suite et des réexécutions ciblées des 3 environnements de test mis à jour pour utiliser des
  autorités code/S/MIME au lieu d’une émission web hors catégorie.
- Stage 7 : les 2 méthodes mises à jour sur l’absence de SAN et les SAN de profil et sur l’identité UTF-8 et l’idempotence.
- Stage 8 : les 2 méthodes mises à jour sur le repli email/CN et sur URI, sujet et instant de référence.
- Stage 9 : les 5 méthodes de migration avec préservation, variantes RSA et EdDSA comprises.
- Stage 12 : les 6 méthodes par la suite et des réexécutions ciblées après les corrections d’environnement de test et la garde de
  rollback. Elles comprennent le refus des alias OID compilés, le refus de changer un état immuable, l’admission du lot entier et le
  traitement des discordances après signature.

Le test postérieur à la signature conserve le journal en attente signing-outcome-uncertain, ne publie aucun certificat nommé et
bloque la commande suivante. Un échec ordonné peut retirer le marqueur de coupure tout en conservant ce journal bloquant,
conformément au chapitre 08. Aucune réparation automatique ni nouvelle signature n’a été introduite.

Ce sont des preuves incrémentales de non-régression, pas une exécution de suite complète sur une révision finale figée. Smoke et les
autres suites n’ont pas été réexécutés. La syntaxe Bash/Python, le manifeste source de 93 fichiers, les cibles des liens relatifs de
documentation et git diff --check ont réussi. Aucune autorité opérationnelle n’a été modifiée. L’usage direct des clés, l’isolation
des domaines de confiance côté client et d’autres combinaisons d’OpenSSL et de plateformes restent hors de cette validation ; les
certificats d’AC n’ont pas acquis de contraintes propres à leur catégorie.

### Suite : commande générique dédiée (2026-09-22)

Les deux méthodes ajoutées à stage 12 ont réussi avec une véritable émission jetable par make generic et bin/gen-generic.sh, couvrant
la création par int-generic, Ed25519/codeSigning, serverAuth et un SAN DNS explicite, la priorité d’EXT_SECTION, un chemin d’autorité
personnalisé, les entrées requises, les profils invalides ou d’AC et le refus d’autorités spécialisées sans changement d’état.
L’environnement est celui de la validation des catégories ci-dessus. Ces deux méthodes s’ajoutent à ses 29 méthodes distinctes ; les
autres suites et smoke n’ont pas été réexécutés pour cette suite. Make help, la syntaxe Bash/Python, le manifeste source mis à jour de
94 fichiers et les contrôles de diff ont réussi. Aucune PKI opérationnelle n’a été modifiée.

## Suite : annulation de publication (2026-10-27)

Sous macOS avec Python 3.15.2 et OpenSSL 3.5.9 sélectionné explicitement par `OPENSSL=/usr/local/opt/openssl@3/bin/openssl`,
`make test-stage0 test-stage13` a réussi respectivement ses 5 et 7 méthodes. La méthode ciblée d’échéance commune et d’annulation a
aussi réussi séparément. Ses quatre cas d’annulation couvrent SIGTERM et SIGINT pendant l’envoi et la relecture, en exigeant un statut
d’échec, aucun compte rendu d’artefact vérifié ou suivant, et aucune écriture différée d’un descendant. L’annulation utilise une
exception étrangère à `OSError`, afin que le traitement des erreurs système à l’exécution ne puisse pas l’absorber.

La première tentative de suite a sélectionné `/usr/local/bin/openssl`, désormais OpenSSL 4.1.0 : stage 0 a refusé ce backend non pris
en charge et stage 13 n’a pas démarré. Pour la validation, cela a été résolu en sélectionnant l’exécutable OpenSSL 3 installé, pas en
modifiant le contrôle de backend. Les contrôles grammaticaux Python 3.8 des fichiers Python modifiés et `git diff --check` ont réussi.
Aucune autre suite ni smoke n’a été réexécutée ; ces tests utilisent des fichiers et PKI jetables et des hooks locaux, pas une
publication distante, une coupure ni une qualification d’autres versions de Python ou plateformes.
