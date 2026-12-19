# Contrat de sécurité de l’opérateur

[English](security-en.md)

Mis à jour le 2026-09-22 pour RIS-02, RIS-03 et RIS-04. RIS-01 (chiffrement des clés privées)
reste délibérément inchangé à la demande de l’opérateur. Ces changements ne réécrivent ni ne
suppriment les clés, archives et copies de reprise existantes.

## Compte et limite d’exécution (RIS-02)

Certnify est un toolkit d’administrateur local. Le compte, les options Make, l’environnement de
démarrage du shell, les exécutables du PATH, OpenSSL, les fichiers sources, les profils et la
configuration installée doivent être de confiance. Son verrou coopératif n’exclut pas d’autres
programmes utilisant le même compte. Les empreintes de fichiers et les modes en lecture seule sont
des contrôles de cohérence, pas des preuves opposables à un attaquant contrôlant ce compte.

Utiliser un compte dédié dont l’accès est réservé aux opérateurs de la PKI. Garder les versions
sources et les exécutables sous le contrôle de l’administrateur ; n’autoriser aucun éditeur, client
de synchronisation, outil de sauvegarde ou autre écrivain externe concurrent à modifier l’état
opérationnel. Les sauvegardes doivent provenir d’un état cohérent et au repos, et être conservées
hors de l’espace de travail en service. Aucun parcours de mise à jour de politique en service n’est
fourni : ne pas modifier la configuration installée pendant les opérations du toolkit. Comparer une
politique proposée aux politiques d’émission archivées et la qualifier dans une copie jetable avant
toute maintenance contrôlée séparément.

`ISSUE_CMD`, `PUBLISH_CMD` et `PUBLISH_FETCH_CMD` sont refusés avant tout appel au backend ou toute
mutation, sauf `ALLOW_ADMIN_HOOKS=1`. Cette autorisation explicite évite l’exécution accidentelle d’un
hook ; ce n’est pas un bac à sable et elle ne peut pas contraindre un appelant compromis. Ne
transmettre que du code shell relu et détenu par l’administrateur. Les valeurs de lignes destinées à
l’émission restent des données d’environnement et doivent être protégées par l’adaptateur. Ni un hook
ni des redéfinitions arbitraires de Make ou de l’environnement ne doivent être exposés comme
paramètres d’un service non fiable. Un tel service exige sa propre liste fixe de commandes et de
paramètres autorisés et sa propre politique d’accès ; Certnify ne fournit pas cette interface.

## Périmètre de persistance et admission (RIS-03)

L’espace de travail physique reste le périmètre opérationnel prudent : il comprend les autorités
personnalisées ou imbriquées, chaque génération conservée, les copies et reçus de reprise, les
exports et les fichiers opérationnels temporaires. Les exclusions sont `.git`, `.locks`, les fichiers
exacts du manifeste de distribution et les arborescences annexes réservées `notes`, `draft`, `image`,
`.vscode`. Conserver le contenu sans rapport dans ces arborescences annexes ou hors de l’espace de
travail. Leurs fichiers réguliers ou spéciaux ne sont jamais ouverts ni synchronisés. Le parcours
inspecte toutefois les noms et répertoires pour refuser les anciens marqueurs d’autorité connus ;
c’est une garde de migration, pas une découverte arbitraire de fichiers secrets. Les répertoires
annexes montés sont refusés et les alias ne sont pas suivis. La validation des chemins de données
interdit d’y placer des données d’autorité, directement ou par alias. Déplacer toute autorité
ancienne qui s’y trouve par une maintenance hors ligne relue avant la mise à niveau ; ne pas se
contenter de retirer ses marqueurs.

Avant d’admettre une écriture, l’utilitaire de persistance exerce le périmètre de stockage existant et
la barrière du périphérique. Les entrées opérationnelles non prises en charge et les erreurs d’E/S
refusent la commande avant sa barrière ou toute mutation d’autorité. Les échecs ultérieurs conservent
le comportement de reprise prudent existant. Aucune barrière de persistance n’est retirée. Cela détecte
les défaillances existantes, pas les défaillances futures ni un écrivain concurrent malveillant. La
coupure matérielle, le stockage réseau et Linux restent non qualifiés ici.

Le nombre de fichiers annexes n’augmente plus les appels de synchronisation de fichiers. L’inspection
des répertoires et des noms prend toujours du temps, et l’historique conservé de la PKI continue
d’augmenter le coût des barrières sur toute l’arborescence. Le contrôle préalable ajoute un passage. Il
n’existe ni garantie de débit ni conservation ou suppression automatique : réduire le coût de
l’historique opérationnel exige une conception de persistance et de conservation qualifiée séparément.
Stage 13 teste la couverture du périmètre avec 100 fichiers annexes et un état imbriqué conservé, ainsi
qu’une FIFO et une erreur EIO injectée.

Une mesure locale dans un répertoire temporaire macOS le 2026-09-22, avec un seul `Store.flush()` et des
fichiers d’historique synthétiques de 1 KiB, a pris 0.021 s pour 0 fichier, 0.031 s pour 100 fichiers et
0.142 s pour 1000 fichiers. C’est une observation unique du coût de périmètre pendant des tests
concurrents, pas un benchmark d’émission ni une limite de capacité.

## Adaptateur de publication vérifiée (RIS-04)

Configurer à la fois un programme d’envoi idempotent et un lecteur de la destination utilisée par les
consommateurs. Le lecteur n’écrit que les octets du fichier récupéré sur stdout, les diagnostics sur
stderr, et échoue en cas d’erreur distante ou de transport. Il doit authentifier la destination réelle ;
ne pas le faire pointer vers la source locale. `%FILE%` désigne un nom de fichier généré, protégé par
l’exécuteur. Les deux hooks s’exécutent dans `OUT_DIR` avec stdin fermé.

```sh
INT_DIR=intm-web-ca ALLOW_ADMIN_HOOKS=1 PUBLISH_TIMEOUT=60 \
  PUBLISH_CMD='your-publisher %FILE%' \
  PUBLISH_FETCH_CMD='your-remote-reader %FILE%' \
  bin/intm-publish-final-crl.sh
```

Ces noms d’adaptateurs sont à remplacer par votre intégration relue. `PUBLISH_TIMEOUT` est un budget
commun de 1 à 3600 secondes (60 par défaut) pour les six paires d’envoi et de relecture, sous le verrou
de l’espace de travail. Un code de sortie nul de l’envoi est insuffisant : le lecteur doit aussi se
terminer avec zéro et renvoyer exactement la taille et le SHA-256 attendus. Le premier échec arrête la
publication, l’enregistre et renvoie un code non nul. Une relecture plus volumineuse que prévu est
arrêtée sans mettre toute la réponse en mémoire. Les descendants ordinaires du groupe de processus du
hook sont tués à la fin, à l’expiration ou à l’annulation. Les adaptateurs ne doivent ni se détacher ni
se transformer en démons ; ce n’est ni une isolation de processus contre du code malveillant ni une
limite imposée aux E/S ininterruptibles du noyau ou du système de fichiers.

Le reçu enregistre des lignes de statut générées et les empreintes vérifiées des artefacts ; la sortie
libre du programme d’envoi et les diagnostics de l’exécuteur vont sur stderr, pas dans le reçu. Les six
doivent réussir, et les artefacts locaux et l’état de reprise doivent toujours concorder avant d’annoncer
une publication complète. Après un échec partiel, relancer avec les mêmes `FINAL_CRL`, `OUT_DIR` et
adaptateurs ; le numéro local de CRL n’est pas incrémenté. L’écrasement lors d’une nouvelle tentative doit
être sans danger pour la destination. Ne pas déduire d’une tentative échouée que rien n’a été transféré.

La relecture établit ce que le lecteur configuré a observé à cet instant. Elle ne peut ni prouver qu’un
adaptateur malhonnête a contacté un système distant, ni assurer la disponibilité ultérieure, ni rendre
atomiques les six écritures distantes. Les non-régressions avec adaptateurs locaux ne qualifient pas un
service distant de production.
