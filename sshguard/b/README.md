# SSH Guard — Partie B (tableau de bord et export)

Application PHP 8+ / MySQL pour XAMPP ou WAMP, conçue pour fonctionner hors ligne. Le tableau de bord et le CSV utilisent le schéma SQL français fourni par le groupe, sans CDN. La répartition des dossiers et le contrat avec A sont décrits dans `../README.md` et `../CONTRAT-INTEGRATION.md`.

## Installation

1. Copier le dossier `travail-b-tableau-de-bord` dans `C:/xampp/htdocs/` (ou le répertoire web WAMP).
2. Démarrer Apache et MySQL.
3. Importer `schema.sql` avec phpMyAdmin ou `mysql -u root < schema.sql`.
4. Vérifier les identifiants dans `config/db.php` (par défaut XAMPP : `root`, mot de passe vide).
5. Ouvrir `http://localhost/travail-b-tableau-de-bord/`.

Si une ancienne base de test existe avec d’autres colonnes, sauvegardez-la puis recréez ses tables avant l’import. `CREATE TABLE IF NOT EXISTS` ne modifie pas automatiquement une table déjà créée.

## Modèle de données retenu

Le fichier `schema.sql` reprend les trois tables données par le groupe :

- `logs_ssh` : `date_heure`, `ip_source`, `utilisateur`, `statut` (`FAILED` ou `ACCEPTED`). Sert aux indicateurs et au graphique horaire.
- `attaques_detectees` : une ligne par IP (clé primaire `ip_source`) avec `nb_echecs`, `nb_succes`, `root_vise`, `nb_comptes_distincts`, `score_danger`, `niveau_gravite`, `premiere_tentative` et `derniere_tentative`.
- `whitelist` : IP autorisée (clé primaire `ip`) et `description`. Les IP de cette table sont exclues du classement et de l’export.

Le tableau affiche les scores et niveaux de gravité enregistrés par l’analyseur. `raison` et `success_after_failures` ne figurent pas dans ce schéma; ils ne sont donc pas lus. La colonne Succès affiche le nombre `nb_succes`.

## Contrat d’intégration avec le rôle A

L’analyseur `parser.php` doit insérer chaque événement dans `logs_ssh`, en mappant les résultats aux champs `date_heure`, `ip_source`, `utilisateur` et au statut exactement `FAILED` ou `ACCEPTED`. Pour les détections, il insère ou met à jour la ligne de l’IP dans `attaques_detectees` avec les colonnes définies ci-dessus. La clé primaire par IP permet par exemple `INSERT ... ON DUPLICATE KEY UPDATE ...`.

Le score enregistré doit être une valeur comprise entre 0 et 100, avec le niveau (`Faible`, `Suspect`, `Critique`) calculé selon les seuils définis et expliqués par le groupe. B affiche ces valeurs mais ne recalcule pas le score.

Le branchement A→B est assuré par `includes/auth_import.php` : `index.php` relit automatiquement le journal `../travail-a-analyseur-logs/examples/auth_test.log` (ou la variable d’environnement `AUTH_LOG`) dès qu’il change, remplit `logs_ssh` et `attaques_detectees` selon `regles_score.txt`, importe `whitelist.txt` dans la table `whitelist` et rafraîchit la page toutes les 5 secondes. En ligne de commande : `php sync.php [chemin_auth_log]`. Voir `../CONTRAT-INTEGRATION.md`. Le tableau B peut aussi être vérifié séparément avec les données fictives plus bas.

## Plan détaillé de conception

### Besoins et périmètre
- Résumer le volume d’événements, les échecs, les réussites et le nombre d’IP suspectes hors whitelist.
- Afficher les IP par score décroissant, avec échecs, comptes distincts, cible root et niveau de gravité.
- Visualiser les événements FAILED/ACCEPTED des dernières 24 heures.
- Permettre l’ajout/retrait d’IP de confiance et le téléchargement du rapport CSV.
- Hors périmètre de B : analyse des journaux, calcul du score métier et exécution de commandes pare-feu.

### Parcours
1. L’opérateur consulte les indicateurs et le graphique.
2. Il examine le classement et repère les scores/gravités élevés.
3. Il met l’IP du laboratoire en whitelist si nécessaire.
4. Il exporte le classement non autorisé en CSV.

### Architecture des fichiers
- `index.php` : synchronisation du journal, requêtes de lecture, traitement POST de la whitelist, affichage HTML.
- `includes/auth_import.php` : import A→MySQL (parseur auth.log, score, détection force brute).
- `sync.php` : synchronisation manuelle en ligne de commande.
- `config/db.php` : connexion PDO à MySQL.
- `includes/common.php` : échappement HTML, validation IP, jetons CSRF.
- `assets/style.css` : mise en page responsive.
- `assets/chart.js` : graphique canvas local sans CDN.
- `export_csv.php` : export du classement en CSV, en excluant la whitelist.
- `schema.sql` : schéma fourni par le groupe, avec index sur les dates de journaux.

### Sécurité
- Validation d’adresse IP côté serveur et requêtes préparées pour les formulaires.
- Jeton CSRF sur les actions d’ajout et de retrait.
- Échappement HTML et neutralisation des formules potentielles dans le CSV.
- Aucun `ufw`/`iptables` n’est lancé par le tableau de bord.
- Usage prévu sur le réseau isolé du labo; ajouter une authentification avant tout usage réel.

### Tests de recette
- Base vide : affichage sans données et compteurs à zéro.
- Insérer des logs `FAILED` et `ACCEPTED` : vérifier les compteurs et les barres horaires.
- Insérer des détections de scores différents : vérifier l’ordre, les champs et la gravité.
- Ajouter une IP détectée à `whitelist` : elle disparaît du tableau et du CSV; la retirer la fait réapparaître.
- Tester IP invalide et jeton CSRF altéré : la modification doit être rejetée.
- Ouvrir le CSV dans un tableur : vérifier les colonnes, les accents et les valeurs neutralisées.

## Données fictives pour tester

À exécuter dans phpMyAdmin après import du schéma :

```sql
INSERT INTO logs_ssh (date_heure, ip_source, utilisateur, statut) VALUES
(NOW() - INTERVAL 2 HOUR, '192.168.56.20', 'admin', 'FAILED'),
(NOW() - INTERVAL 1 HOUR, '192.168.56.20', 'root', 'FAILED'),
(NOW() - INTERVAL 30 MINUTE, '192.168.56.20', 'root', 'ACCEPTED'),
(NOW() - INTERVAL 20 MINUTE, '192.168.56.30', 'user1', 'FAILED');

INSERT INTO attaques_detectees
(ip_source, nb_echecs, nb_succes, root_vise, nb_comptes_distincts, score_danger,
 niveau_gravite, premiere_tentative, derniere_tentative) VALUES
('192.168.56.20', 12, 1, 1, 4, 85, 'Critique', NOW() - INTERVAL 2 HOUR, NOW() - INTERVAL 30 MINUTE),
('192.168.56.30', 2, 0, 0, 1, 25, 'Faible', NOW() - INTERVAL 20 MINUTE, NOW() - INTERVAL 20 MINUTE)
ON DUPLICATE KEY UPDATE nb_echecs=VALUES(nb_echecs), nb_succes=VALUES(nb_succes),
root_vise=VALUES(root_vise), nb_comptes_distincts=VALUES(nb_comptes_distincts),
score_danger=VALUES(score_danger), niveau_gravite=VALUES(niveau_gravite),
premiere_tentative=VALUES(premiere_tentative), derniere_tentative=VALUES(derniere_tentative);
```

Ces adresses sont fictives. N’effectuez les essais d’attaque qu’au sein des VM autorisées du groupe.
