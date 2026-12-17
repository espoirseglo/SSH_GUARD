# Analyseur SSH — version PHP

Cette version PHP CLI réalise le MVP demandé : parsing d’`auth.log`, détection par fenêtre glissante et classement des IP avec un score expliqué critère par critère. Elle ajoute l’export CSV, un tableau de bord HTML en lecture seule avec Chart.js local, et un aperçu commenté des commandes de blocage.

## Prérequis

- PHP 8.1 ou plus récent avec l’interface CLI (`php`).
- Aucune dépendance PHP tierce.
- Chart.js 4.6.3 est fourni dans `assets/` avec sa licence ; le rapport n’utilise aucun CDN.
- MySQL n’est pas requis : l’outil lit le fichier auth.log et produit des rapports sans conserver de base de données.

Vérifiez l’installation avec :

```bash
php -v
```

## Démonstration

Dans le dossier décompressé :

```bash
php auth_analyzer.php examples/auth.log --year 2026 \
  --html examples/rapport.html \
  --csv examples/tentatives.csv \
  --block-commands examples/apercu_blocage.sh
```

Le journal d’exemple contient 85 lignes : 78 événements SSH reconnus et 7 messages hors périmètre. Le rapport doit montrer `203.0.113.50` à 100/100, `203.0.113.99` à 51/100 et deux IP détectées en force brute. Le programme copie `chart.umd.min.js` à côté du rapport HTML pour que le graphique fonctionne hors ligne.

Ouvrez `examples/rapport.html` dans un navigateur. Gardez `examples/chart.umd.min.js` dans le même dossier que le rapport.

## Analyser un journal réel

```bash
php auth_analyzer.php /var/log/auth.log --year 2026 \
  --threshold 5 --window-minutes 10 \
  --html rapport.html --csv tentatives.csv \
  --block-commands apercu_blocage.sh \
  --whitelist ip_admin.txt
```

Les valeurs `--threshold 5` et `--window-minutes 5` sont les paramètres par défaut (règle du groupe : au moins 5 échecs en 5 minutes). Le fichier `ip_admin.txt` contient une adresse IP par ligne ; les commentaires commençant par `#` sont acceptés. Si PHP ne peut pas lire `/var/log/auth.log`, fournissez-lui une copie accessible du journal.

Les résultats par défaut sont `report.html`, `attempts.csv` et `block_commands.sh` dans le dossier courant. `--help` affiche toutes les options.

## Règles du score

Le tableau détaille les quatre contributions définies dans `regles_score.txt` : échecs, 2 points par échec plafonnés à 40 points ; présence de `root` parmi les échecs, 20 points ; utilisateurs distincts, 4 points par compte plafonnés à 20 points ; réussite ultérieure de la même IP après des échecs, 20 points. Le total est plafonné à 100. Niveaux : 0 à 30 = Faible, 31 à 69 = Suspect, 70 à 100 = Critique.

Une IP est détectée si elle a au moins le seuil configuré d’échecs dans une fenêtre glissante. La réussite après échec signifie qu’au moins une réussite de cette IP est postérieure à un échec dans le journal. Le score sert à trier les événements ; ce n’est ni une probabilité ni une preuve de compromission.

## Sécurité

Le programme n’exécute aucune commande de pare-feu. Les propositions `ufw`, `iptables` et `ip6tables` dans `block_commands.sh` sont commentées. Elles sont générées uniquement pour les IP détectées ayant un score d’au moins 50, sauf si elles figurent dans la liste blanche. Ajoutez toujours l’IP d’administration du laboratoire à `ip_admin.txt`, puis examinez le fichier avant toute action manuelle.

Les données du journal restent locales. Elles peuvent contenir des adresses IP et des noms d’utilisateurs ; ne partagez pas les exports sans les examiner.

## Démonstration en laboratoire

Utilisez deux machines virtuelles reliées à un réseau privé isolé : une VM Linux cible avec SSH, puis une VM de test. Prenez un instantané avant les essais et générez uniquement du trafic vers la cible du laboratoire. N’effectuez pas de tentatives sur le réseau de l’établissement ni sur des machines tierces sans autorisation écrite.

Après la simulation, lancez l’analyseur sur le `auth.log` de la VM cible. Vérifiez l’IP du générateur, le seuil temporel, les quatre contributions du score et la liste blanche. N’exécutez pas les commandes de blocage pendant la démonstration ; elles restent un aperçu à valider par l’administrateur.

## Répartition du travail à trois

| Rôle | Responsabilités |
|---|---|
| A — Développement | Parser `auth.log`, extraire les champs, implémenter la fenêtre glissante et tester le détecteur. |
| B — Développement | Rapport HTML en lecture seule, tableau de bord, graphique Chart.js local, export CSV et tests d’intégration. |
| C — Sécurité | Préparer le laboratoire isolé, créer les journaux de test, justifier les poids du score, vérifier la liste blanche et rédiger les consignes de blocage. |

## Tester le paquet

```bash
bash test.sh
```

Le test vérifie la syntaxe PHP, la création des livrables, les scores de démonstration, la présence de Chart.js local et le caractère commenté des commandes de pare-feu.

## Limites

Le parseur couvre les échecs `Failed password` et les réussites `Accepted password` ou `Accepted publickey`. Il accepte les journaux syslog classiques et les lignes ISO 8601 (ex. `auth_test.log` de la VM : `2026-12-16T08:51:13.537563+00:00 srv01 sshd[...]`). Il ne traite pas les échecs par clé publique ni les journaux rotatés. Comme les journaux syslog ne donnent pas l’année, fournissez l’année de départ avec `--year`. Un passage de décembre à janvier est détecté si l’ordre des lignes le montre. Le suivi en temps réel est assuré côté tableau de bord B par `sync.php` / `includes/auth_import.php`.
