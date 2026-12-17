<?php
declare(strict_types=1);
require __DIR__ . '/config/db.php';

$attacks = $pdo->query("SELECT ip_source AS ip_address, score_danger AS score, nb_echecs AS failed_count,
    nb_succes AS success_count, nb_comptes_distincts AS distinct_users, root_vise AS root_target,
    niveau_gravite AS severity, premiere_tentative AS first_seen, derniere_tentative AS last_seen
    FROM attaques_detectees ORDER BY score_danger DESC, nb_echecs DESC")->fetchAll();
$allow = $pdo->query('SELECT ip FROM whitelist')->fetchAll(PDO::FETCH_COLUMN);
$allowSet = array_fill_keys($allow, true);

// Neutralise les cellules susceptibles d'être interprétées comme formules par un tableur.
$safeCell = static function (mixed $value): string {
    $text = (string)$value;
    return preg_match('/^[=+@\-\t\r]/u', $text) ? "'" . $text : $text;
};
header('Content-Type: text/csv; charset=UTF-8');
header('Content-Disposition: attachment; filename="rapport_ssh_guard_' . date('Y-m-d_H-i-s') . '.csv"');
header('X-Content-Type-Options: nosniff');
$out = fopen('php://output', 'wb');
fwrite($out, "\xEF\xBB\xBF");
fputcsv($out, ['IP source', 'Score danger', 'Gravité', 'Échecs', 'Succès', 'Comptes distincts', 'Root visé', 'Première tentative', 'Dernière tentative'], ';');
foreach ($attacks as $row) {
    if (isset($allowSet[$row['ip_address']])) continue;
    fputcsv($out, array_map($safeCell, [$row['ip_address'], $row['score'], $row['severity'], $row['failed_count'], $row['success_count'], $row['distinct_users'], $row['root_target'] ? 'Oui' : 'Non', $row['first_seen'], $row['last_seen']]), ';');
}
fclose($out);
