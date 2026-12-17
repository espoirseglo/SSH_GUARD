# Thème 8 — SSH Guard

Les travaux de développement A et B sont rangés dans deux dossiers séparés pour faciliter le partage et la répartition des responsabilités.

## Dossiers

| Dossier | Responsabilité | Contenu principal |
|---|---|---|
| `travail-a-analyseur-logs/` | A — analyser `auth.log` | Analyseur PHP CLI, extraction des événements, détection par fenêtre glissante, calcul du score, rapports HTML/CSV et aperçu de commandes de blocage commentées. |
| `travail-b-tableau-de-bord/` | B — présenter les résultats | Tableau de bord PHP/MySQL, graphique horaire local, classement, liste blanche et export CSV. |
| `CONTRAT-INTEGRATION.md` | Coordination A ↔ B | Correspondance des champs et points restant à raccorder. |

## Tests

Pour A, ouvrir un terminal dans `travail-a-analyseur-logs/` et lancer :

```bash
bash test.sh
```

Pour B, ouvrir un terminal dans `travail-b-tableau-de-bord/` et lancer :

```bash
php tests/test_contract.php
```

Le tableau de bord B nécessite PHP avec PDO MySQL et une base MySQL initialisée par `schema.sql`. Son installation est détaillée dans le README de B.

## Limite d’intégration connue

A et B sont séparés et peuvent être testés indépendamment. Le branchement automatique n’est pas encore fourni : A génère un rapport et un CSV, alors que B lit les événements et les détections depuis MySQL. Le contrat et la conversion des statuts sont précisés dans `CONTRAT-INTEGRATION.md`.

Les tests et exemples utilisent des événements synthétiques. N’effectuez des essais de connexion que sur des machines virtuelles et des réseaux de laboratoire autorisés. Aucune commande de pare-feu n’est exécutée automatiquement.
