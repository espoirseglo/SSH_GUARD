# Contrat d’intégration entre A et B

## Responsabilités

Le module A lit le fichier `auth.log` et produit notamment le journal `auth_test.log` envoyé par la VM. Le module B importe ce journal, extrait les événements SSH pris en charge et calcule les détections avant d’alimenter MySQL. Le tableau de bord et ses exports lisent ensuite les tables MySQL.

Les résultats sont stockés dans `logs_ssh`, `attaques_detectees` et `whitelist`; les adresses de la liste blanche sont exclues du classement et des exports de menaces.

## Conversion des événements

Le CSV actuel de A contient les colonnes `timestamp`, `ip`, `user`, `status`, `method` et `invalid_user`. Les quatre premières se mappent ainsi dans `logs_ssh` :

| CSV de A | Colonne B (`logs_ssh`) | Conversion |
|---|---|---|
| `timestamp` | `date_heure` | Date/heure au format SQL `Y-m-d H:i:s`. |
| `ip` | `ip_source` | Adresse IP validée. |
| `user` | `utilisateur` | Nom de compte extrait du message SSH. |
| `status` | `statut` | `failure` devient `FAILED`; `success` devient `ACCEPTED`. |

Les champs `method` et `invalid_user` peuvent être conservés pour audit, mais le schéma B actuel ne les stocke pas.

## Données de détection

Le tableau B attend une ligne par adresse dans `attaques_detectees`. Il faut y écrire les champs `nb_echecs`, `nb_succes`, `root_vise`, `nb_comptes_distincts`, `score_danger`, `niveau_gravite`, `premiere_tentative` et `derniere_tentative`.

Le module A calcule déjà les échecs, utilisateurs distincts, cible `root`, succès après échec, score, état de détection et première fenêtre qualifiante. Toutefois, son export CSV courant contient seulement les événements; les détections ne sont pas encore exportées dans un format structuré ni insérées en base. Pour relier réellement A et B, il faut ajouter un importeur ou une sortie machine lisible pour les résultats d’analyse, puis écrire les deux tables avec des requêtes PDO préparées.

## Importeur A→MySQL (liaison temps réel)

L’importeur est `b/includes/auth_import.php` (fonctions `syncConfiguredAuthLog` et `syncAuthLog`). Il analyse le journal reçu de la VM et écrit `logs_ssh` et `attaques_detectees` avec des requêtes PDO préparées.

- `index.php` appelle `syncConfiguredAuthLog` à chaque chargement : par défaut, le journal reçu de la VM dans `../a/examples/auth_test.log` est importé; si son empreinte (mtime + taille) change, les tables sont reconstruites. La page se rafraîchit toutes les 5 secondes.
- `sync.php` permet la même synchronisation en ligne de commande : `php sync.php [chemin_auth_log]`.
- Les chemins sont configurables par les variables d’environnement `AUTH_LOG` et `WHITELIST_FILE`.
- Le fichier `whitelist.txt` est importé dans la table `whitelist` (INSERT IGNORE), ce qui masque ces IP du classement et de l’export.
- `export_html.php` synchronise le même journal avant d’afficher un rapport HTML consultable dans le navigateur; `export_csv.php` conserve l’export CSV.
- Le graphique 24 h est calé sur la dernière activité analysée, pour que les données d’un test de la veille restent visibles.

Les scores suivent `regles_score.txt` : 2 pts/échec (max 40), 4 pts/compte distinct (max 20), root visé +20, réussite après échec +20 ; niveaux Faible (0-30), Suspect (31-69), Critique (70-100). Force brute : au moins 5 échecs en 5 minutes pour une même IP.
