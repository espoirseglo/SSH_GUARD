<?php
declare(strict_types=1);
require __DIR__ . '/includes/common.php';
require __DIR__ . '/config/db.php';
require __DIR__ . '/includes/auth_import.php';

// Liaison A → B en temps réel : le journal est relu et injecté dans MySQL dès qu'il change.
$syncError = '';
try {
    syncConfiguredAuthLog($pdo);
} catch (Throwable $error) {
    $syncError = $error->getMessage();
}

if (session_status() !== PHP_SESSION_ACTIVE) session_start();
$message = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    requireCsrf();
    $ip = trim((string)($_POST['ip'] ?? ''));
    $action = $_POST['action'] ?? '';
    if (!validIp($ip)) {
        $message = 'Adresse IP invalide.';
    } elseif ($action === 'add') {
        $stmt = $pdo->prepare("INSERT INTO whitelist (ip, description) VALUES (:ip, 'IP ajoutée depuis le tableau de bord') ON DUPLICATE KEY UPDATE ip = VALUES(ip)");
        $stmt->execute(['ip' => $ip]);
        $message = 'IP ajoutée à la liste blanche.';
    } elseif ($action === 'delete') {
        $stmt = $pdo->prepare('DELETE FROM whitelist WHERE ip = :ip');
        $stmt->execute(['ip' => $ip]);
        $message = 'IP retirée de la liste blanche.';
    }
}

$whitelisted = $pdo->query('SELECT ip FROM whitelist ORDER BY ip')->fetchAll(PDO::FETCH_COLUMN);
$counts = $pdo->query("SELECT COUNT(*) AS total, SUM(statut = 'FAILED') AS failures, SUM(statut = 'ACCEPTED') AS successes FROM logs_ssh")->fetch();
$lastAnalyzed = $pdo->query('SELECT MAX(date_heure) FROM logs_ssh')->fetchColumn();

// Retenir le dernier score calculé par IP, puis exclure les IP explicitement autorisées.
$sql = "SELECT ip_source AS ip_address, score_danger AS score, nb_echecs AS failed_count,
               nb_succes AS success_count, nb_comptes_distincts AS distinct_users,
               root_vise AS root_target, niveau_gravite AS severity,
               premiere_tentative AS first_seen, derniere_tentative AS last_seen
        FROM attaques_detectees
        ORDER BY score_danger DESC, nb_echecs DESC, ip_source ASC";
$attacks = $pdo->query($sql)->fetchAll();
$allowSet = array_fill_keys($whitelisted, true);
$attacks = array_values(array_filter($attacks, fn($row) => !isset($allowSet[$row['ip_address']])));

// Agrégation horaire des événements; tableau complété à 24 heures pour le graphique.
$hourRows = $pdo->query("SELECT DATE_FORMAT(date_heure, '%Y-%m-%d %H:00:00') AS hour_key,
        SUM(statut = 'FAILED') AS failures, SUM(statut = 'ACCEPTED') AS successes
        FROM logs_ssh WHERE date_heure >= NOW() - INTERVAL 24 HOUR
        GROUP BY hour_key ORDER BY hour_key")->fetchAll();
$hourMap = [];
foreach ($hourRows as $row) $hourMap[$row['hour_key']] = ['failures' => (int)$row['failures'], 'successes' => (int)$row['successes']];
$chartLabels = $chartFailures = $chartSuccesses = [];
// Le graphique se cale sur la dernière activité analysée pour que les données du labo restent visibles.
$nowHour = $lastAnalyzed ? new DateTimeImmutable((string)$lastAnalyzed) : new DateTimeImmutable('now');
for ($i = 23; $i >= 0; $i--) {
    $hour = $nowHour->modify("-{$i} hours");
    $hour = $hour->setTime((int)$hour->format('H'), 0);
    $key = $hour->format('Y-m-d H:00:00');
    $chartLabels[] = $hour->format('d/m H:00');
    $chartFailures[] = $hourMap[$key]['failures'] ?? 0;
    $chartSuccesses[] = $hourMap[$key]['successes'] ?? 0;
}
?>
<!doctype html>
<html lang="fr">
<head>
  <meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
  <title>SSH Guard — Tableau de bord</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Poppins:wght@400;500;600;700;800&display=swap" rel="stylesheet">
  <link rel="stylesheet" href="assets/style.css">
</head>
<body>
<header class="topbar"><div><h1>SSHGUARD</h1></div><nav class="top-actions" aria-label="Exporter les rapports"><a class="button" href="export_csv.php">Exporter CSV</a><a class="button" href="export_html.php" target="_blank" rel="noopener">Exporter HTML</a></nav></header>
<main class="container">
  <?php if ($message !== ''): ?><p class="notice" role="status"><?= e($message) ?></p><?php endif; ?>
  <?php if ($syncError !== ''): ?><p class="notice" role="alert">Synchronisation du journal impossible : <?= e($syncError) ?></p><?php endif; ?>
  <p class="muted">Dernière activité analysée : <?= $lastAnalyzed ? e($lastAnalyzed) : 'aucune donnée' ?></p>
  <section class="kpis" aria-label="Indicateurs">
    <article class="card"><span>Événements analysés</span><strong><?= (int)($counts['total'] ?? 0) ?></strong></article>
    <article class="card"><span>Échecs de connexion</span><strong><?= (int)($counts['failures'] ?? 0) ?></strong></article>
    <article class="card"><span>Connexions réussies</span><strong><?= (int)($counts['successes'] ?? 0) ?></strong></article>
    <article class="card"><span>IP suspectes (hors liste blanche)</span><strong><?= count($attacks) ?></strong></article>
  </section>
  <section class="panel"><div class="section-heading"><div><h2>Tentatives sur les dernières 24 heures</h2><p>Échecs et connexions acceptées par heure</p></div></div>
    <div class="chart-wrap"><canvas id="hourChart" height="100" aria-label="Graphique des événements SSH par heure"></canvas></div>
  </section>
  <section class="panel"><div class="section-heading"><div><h2>Classement des IP suspectes</h2><p>Scores calculés par l’analyseur; tri décroissant</p></div></div>
    <div class="table-wrap"><table><thead><tr><th>Adresse IP</th><th>Score</th><th>Échecs</th><th>Utilisateurs testés</th><th>Root visé</th><th>Succès enregistrés</th><th>Gravité</th><th>Dernière activité</th></tr></thead><tbody>
    <?php if (!$attacks): ?><tr><td colspan="8" class="empty">Aucune IP suspecte à afficher.</td></tr><?php endif; ?>
    <?php foreach ($attacks as $row): $score = min(100, max(0, (int)$row['score'])); ?>
      <tr><td><code><?= e($row['ip_address']) ?></code></td><td><span class="badge <?= e(scoreClass($score)) ?>"><?= $score ?>/100</span></td><td><?= (int)$row['failed_count'] ?></td><td><?= (int)$row['distinct_users'] ?></td><td><?= $row['root_target'] ? 'Oui' : 'Non' ?></td><td><?= (int)$row['success_count'] ?></td><td><span class="badge <?= e(strtolower($row['severity']) === 'critique' ? 'danger' : (strtolower($row['severity']) === 'suspect' ? 'warning' : 'safe')) ?>"><?= e($row['severity']) ?></span></td><td><?= e($row['last_seen'] ?? '—') ?></td></tr>
    <?php endforeach; ?>
    </tbody></table></div>
  </section>
  <section class="panel"><div class="section-heading"><div><h2>Liste blanche</h2><p>Les IP ajoutées ici sont exclues du classement. Gardez l’IP de votre machine de labo.</p></div></div>
    <form class="inline-form" method="post"><input type="hidden" name="csrf_token" value="<?= e(csrfToken()) ?>"><input type="hidden" name="action" value="add"><label for="ip-add">Adresse IP à autoriser</label><input id="ip-add" name="ip" placeholder="192.168.64.1" required><button class="button" type="submit">Ajouter</button></form>
    <ul class="allow-list"><?php foreach ($whitelisted as $ip): ?><li><code><?= e($ip) ?></code><form method="post"><input type="hidden" name="csrf_token" value="<?= e(csrfToken()) ?>"><input type="hidden" name="action" value="delete"><input type="hidden" name="ip" value="<?= e($ip) ?>"><button class="text-button" type="submit" aria-label="Retirer <?= e($ip) ?>">Retirer</button></form></li><?php endforeach; ?><?php if (!$whitelisted): ?><li class="muted">Liste vide — ajoutez l’adresse de votre labo.</li><?php endif; ?></ul>
  </section>
</main>
<script>
const chartLabels = <?= json_encode($chartLabels, JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_AMP | JSON_HEX_QUOT) ?>;
const failData = <?= json_encode($chartFailures) ?>;
const successData = <?= json_encode($chartSuccesses) ?>;
</script><script src="assets/chart.js"></script>
<script>
// Rafraîchissement automatique : les nouvelles lignes du journal apparaissent sans recharger à la main.
setInterval(() => {
  const active = document.activeElement;
  if (document.hidden) return;
  if (active && ['INPUT', 'TEXTAREA', 'SELECT'].includes(active.tagName)) return;
  location.reload();
}, 5000);
</script>
</body></html>
