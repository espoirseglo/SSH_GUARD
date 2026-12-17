<?php
declare(strict_types=1);
require __DIR__ . '/includes/common.php';
require __DIR__ . '/config/db.php';
require __DIR__ . '/includes/auth_import.php';

try {
    syncConfiguredAuthLog($pdo);
} catch (Throwable $error) {
    http_response_code(500);
    header('Content-Type: text/plain; charset=UTF-8');
    exit('Synchronisation du journal impossible : ' . $error->getMessage());
}

$counts = $pdo->query("SELECT COUNT(*) AS total, SUM(statut = 'FAILED') AS failures,
    SUM(statut = 'ACCEPTED') AS successes FROM logs_ssh")->fetch();
$lastAnalyzed = $pdo->query('SELECT MAX(date_heure) FROM logs_ssh')->fetchColumn();
$whitelisted = $pdo->query('SELECT ip FROM whitelist ORDER BY ip')->fetchAll(PDO::FETCH_COLUMN);
$allowSet = array_fill_keys($whitelisted, true);
$attacks = $pdo->query("SELECT ip_source AS ip_address, score_danger AS score, nb_echecs AS failed_count,
    nb_succes AS success_count, nb_comptes_distincts AS distinct_users, root_vise AS root_target,
    niveau_gravite AS severity, premiere_tentative AS first_seen, derniere_tentative AS last_seen
    FROM attaques_detectees ORDER BY score_danger DESC, nb_echecs DESC, ip_source ASC")->fetchAll();
$attacks = array_values(array_filter($attacks, static fn(array $row): bool => !isset($allowSet[$row['ip_address']])));

header('Content-Type: text/html; charset=UTF-8');
header('X-Content-Type-Options: nosniff');
?>
<!doctype html>
<html lang="fr">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Rapport SSH Guard</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Poppins:wght@400;500;600;700;800&display=swap" rel="stylesheet">
  <style>
    :root{font-family:"Poppins",sans-serif;color:#202838;background:#f4f6fa;font-synthesis:none}
    *{box-sizing:border-box}
    body{margin:0}
    header{background:#1a73e1;color:#fff;padding:24px max(calc((100vw - 1180px)/2),24px);display:flex;align-items:center;justify-content:space-between;gap:16px}
    h1{margin:0;font-size:30px}
    header a,.print-button{border:0;border-radius:7px;background:#111;color:#fff;padding:10px 14px;text-decoration:none;font:inherit;font-weight:600;cursor:pointer;transition:background-color .2s ease,transform .2s ease,box-shadow .2s ease}
    header a:hover,.print-button:hover{background:#000;transform:translateY(-2px);box-shadow:0 6px 16px #0004}
    main{max-width:1180px;margin:24px auto;padding:0 20px}
    .meta{color:#718096;font-size:13px}
    .summary{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin:18px 0}
    .card,section{background:#fff;border:1px solid #e5e9f0;border-radius:12px;box-shadow:0 3px 14px #1c2a3a0a}
    .card{padding:18px}.card span{display:block;color:#667085;font-size:13px}.card strong{display:block;font-size:26px;margin-top:7px}
    section{padding:20px;margin:16px 0}h2{font-size:18px;margin:0 0 14px}
    .table-wrap{overflow-x:auto}table{width:100%;border-collapse:collapse;font-size:13px}
    th,td{text-align:left;padding:11px 9px;border-bottom:1px solid #edf0f4;vertical-align:top}
    th{font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:#657084;white-space:nowrap}
    code{font-family:ui-monospace,Consolas,monospace}
    .badge{display:inline-block;padding:4px 8px;border-radius:999px;font-weight:700;white-space:nowrap}
    .danger{background:#fde8e7;color:#ad2c25}.warning{background:#fff1d6;color:#8c5b00}.safe{background:#e3f5ed;color:#17684f}
    .empty{text-align:center;color:#718096;padding:24px}
    .allow-list{display:flex;flex-wrap:wrap;gap:8px;list-style:none;padding:0;margin:0}
    .allow-list li{background:#f4f6fa;border-radius:6px;padding:6px 10px}
    @media(max-width:800px){header{padding:20px}.summary{grid-template-columns:repeat(2,1fr)}main{padding:0 12px}section{padding:14px}}
    @media(max-width:450px){.summary{grid-template-columns:1fr}h1{font-size:24px}}
    @media print{body{background:#fff}header{background:#fff;color:#202838;padding:0 0 16px}header a,.print-button{display:none}main{max-width:none;margin:0;padding:0}.card,section{box-shadow:none;break-inside:avoid}}
  </style>
</head>
<body>
<header>
  <h1>Rapport SSH Guard</h1>
  <nav aria-label="Actions du rapport"><a href="index.php">Tableau de bord</a> <button class="print-button" type="button" onclick="window.print()">Imprimer</button></nav>
</header>
<main>
  <p class="meta">Généré le <?= e(date('d/m/Y à H:i:s')) ?> · Dernière activité analysée : <?= $lastAnalyzed ? e($lastAnalyzed) : 'aucune donnée' ?></p>
  <div class="summary" aria-label="Résumé des événements">
    <article class="card"><span>Événements analysés</span><strong><?= (int)($counts['total'] ?? 0) ?></strong></article>
    <article class="card"><span>Échecs de connexion</span><strong><?= (int)($counts['failures'] ?? 0) ?></strong></article>
    <article class="card"><span>Connexions réussies</span><strong><?= (int)($counts['successes'] ?? 0) ?></strong></article>
    <article class="card"><span>IP suspectes hors liste blanche</span><strong><?= count($attacks) ?></strong></article>
  </div>
  <section>
    <h2>Classement des IP suspectes</h2>
    <div class="table-wrap"><table>
      <thead><tr><th>Adresse IP</th><th>Score</th><th>Échecs</th><th>Utilisateurs testés</th><th>Root visé</th><th>Succès</th><th>Gravité</th><th>Première activité</th><th>Dernière activité</th></tr></thead>
      <tbody>
      <?php if (!$attacks): ?><tr><td class="empty" colspan="9">Aucune IP suspecte à afficher.</td></tr><?php endif; ?>
      <?php foreach ($attacks as $row): $score = min(100, max(0, (int)$row['score'])); ?>
        <tr>
          <td><code><?= e($row['ip_address']) ?></code></td>
          <td><span class="badge <?= e(scoreClass($score)) ?>"><?= $score ?>/100</span></td>
          <td><?= (int)$row['failed_count'] ?></td>
          <td><?= (int)$row['distinct_users'] ?></td>
          <td><?= $row['root_target'] ? 'Oui' : 'Non' ?></td>
          <td><?= (int)$row['success_count'] ?></td>
          <td><span class="badge <?= e(strtolower($row['severity']) === 'critique' ? 'danger' : (strtolower($row['severity']) === 'suspect' ? 'warning' : 'safe')) ?>"><?= e($row['severity']) ?></span></td>
          <td><?= e($row['first_seen'] ?? '—') ?></td>
          <td><?= e($row['last_seen'] ?? '—') ?></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table></div>
  </section>
  <section>
    <h2>Adresses de la liste blanche</h2>
    <?php if ($whitelisted): ?><ul class="allow-list"><?php foreach ($whitelisted as $ip): ?><li><code><?= e($ip) ?></code></li><?php endforeach; ?></ul><?php else: ?><p class="meta">Aucune adresse autorisée.</p><?php endif; ?>
  </section>
</main>
</body>
</html>
