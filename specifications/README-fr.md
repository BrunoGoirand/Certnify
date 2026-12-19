# Spécifications de Certnify

[English](README.md)

Ces spécifications définissent le comportement fonctionnel actuel, les formats de stockage, les
politiques cryptographiques et les limites d’échec de Certnify. Elles fournissent une base de
réimplémentation indépendante du langage. Chaque sujet possède un unique chapitre de référence,
maintenu en anglais et en français ; les guides expliquent l’utilisation de l’implémentation
Bash/Make. Aucun plan de correction distinct ni audit historique n’est nécessaire pour interpréter
les règles.

## Ordre de lecture

| Document | Contrat |
| --- | --- |
| [01 — Périmètre et domaine](01-scope-and-domain-fr.md) | Acteurs, identités, états et capacités prises en charge |
| [02 — Commandes et configuration](02-commands-and-configuration-fr.md) | Opérations, défauts, priorités, sélecteurs et règles de FILE |
| [03 — Persistance et artefacts](03-persistence-and-artifacts-fr.md) | Disposition, index, numéros de série, métadonnées, nommage et liaisons d’émetteur |
| [04 — Cryptographie et profils](04-cryptography-and-profiles-fr.md) | Clés, sujets, SAN, extensions exactes et politique effective |
| [05 — Émission](05-issuance-fr.md) | Parcours racine, intermédiaire et certificat final |
| [06 — Vérification et révocation](06-verification-and-revocation-fr.md) | Résultats de confiance, couverture CRL et révocation unitaire ou en masse |
| [07 — Cycle de vie et migration](07-lifecycle-and-migration-fr.md) | Transitions de répertoires, inventaires, lots et publication de la CRL finale |
| [08 — Architecture et fiabilité](08-architecture-and-reliability-fr.md) | Limites des composants, verrouillage, validations et reprise |
| [09 — Compatibilité et limites](09-compatibility-and-limitations-fr.md) | Exigences d’import, restrictions délibérées et limites de qualification |
| [10 — Acceptation et traçabilité](10-acceptance-and-traceability-fr.md) | Scénarios d’acceptation, tests exécutables et correspondance avec l’implémentation |
| [11 — Versionnement et releases](guides/versioning-fr.md) | Version du toolkit, changelog manuel et archives sources limitées au manifeste |
| [12 — Espaces PKI nommés](guides/named-pki-fr.md) | Sources partagées et état d’autorité isolé |
| [Guides](guides/README-fr.md) | Procédures d’utilisation et de reprise en anglais et en français |

## Comment utiliser cette spécification

Préserver les parcours réussis observables, la sémantique des certificats, l’identité de l’émetteur,
l’unicité des numéros de série, l’historique de révocation conservé et les résultats d’échec
explicites. Les chemins et fichiers texte OpenSSL décrivent le format d’interopérabilité pris en
charge ; une nouvelle implémentation peut utiliser un autre stockage interne avec une correspondance
explicite d’import et d’export. Les commandes Bash sont des adaptateurs, pas un langage
d’implémentation imposé. Les interfaces internes suggérées sont désignées comme telles ; ce ne sont
pas des API publiques.

Les limites font partie du contrat : une barrière durable de commande et des barrières de persistance
contrôlées permettent la reprise vérifiée ou la réconciliation manuelle après un arrêt brutal. Ne sont
promis ni réparation automatique, ni verrouillage distribué, ni garantie de résistance aux coupures
indépendante du matériel ; le comportement réel du stockage lors d’une coupure reste à qualifier. Les
résultats de validation ne qualifient que la plateforme et les scénarios listés au chapitre 10. Une
future implémentation ne doit pas transformer un échec partiel en nouvelle tentative implicite ni
supposer garanti un comportement non testé. Les fragments de profils de `../profiles/` et les
environnements de non-régression fournissent une politique exécutable et des preuves d’acceptation.
