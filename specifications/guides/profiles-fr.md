# Choisir un profil de certificat

[English](profiles-en.md)

La [spécification cryptographique](../04-cryptography-and-profiles-fr.md)
définit les extensions exactes, les alias, la compatibilité des clés et les SAN.
Ce guide décrit leur utilisation, sans dupliquer la politique normative.

Créer d’abord la racine et les intermédiaires nécessaires, puis par exemple :

```sh
# Émission Quantum-Safe par défaut (ML-DSA-65)
make server CN=app.example.test SAN_DNS=app.example.test,api.example.test
make user CN=user@example.test
make code CN="Signing Key"
make email CN=user@example.test SMIME_MODE=sign
make archive CN="Document Seal" ARCHIVE_MODE=seal DAYS=3600
make archive CN="Timestamp Signer" ARCHIVE_MODE=timestamp DAYS=3600

# Algorithmes classiques pour rétrocompatibilité
make server CN=legacy.example.test KEY_ALG=EC KEY_CURVE=secp384r1
make email CN=encrypt@example.test SMIME_MODE=encrypt KEY_ALG=RSA
```

Les profils serveur/client suivent la clé réellement utilisée, y compris une clé
réutilisée. Le chiffrement et le profil S/MIME combiné exigent RSA : `make email` demande `KEY_ALG=RSA`
ou `SMIME_MODE=sign`, car le défaut est ML-DSA-65. `code`/`dev`
et `archive`/`doc` sont des alias. PROFILE choisit une section installée explicite ;
EXT_SECTION est prioritaire. Une combinaison incompatible est refusée. Une liste
SAN ou SAN_* explicite supprime l’ajout implicite du CN. Protéger les arguments
dans le shell : le CN reste une donnée, pas du code à évaluer.

Le profil doit aussi respecter la catégorie enregistrée de l’autorité. Changer
PROFILE, EXT_SECTION ou KIND à l’émission ne permet pas à une autorité `web`
d’émettre du `codeSigning`. Les sections personnalisées sont contrôlées sur leurs
extensions compilées. Une autorité polyvalente doit être créée avec `KIND=generic` ;
ce choix ne constitue pas une séparation cryptographique des usages.

Les fragments de `profiles/` servent uniquement aux nouvelles configurations.
Pour modifier une autorité existante, conserver sa configuration, examiner les
extensions souhaitées puis modifier explicitement son openssl.cnf installé.
Ne pas remplacer les personnalisations par un nouveau modèle sans examen.
La validation structurelle suivante ne constitue pas une approbation de politique.
Les instantanés par certificat conservent la configuration réellement utilisée.
