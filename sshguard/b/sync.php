<?php
declare(strict_types=1);
// Synchronisation manuelle de l'analyseur A vers MySQL (utilisée aussi automatiquement par index.php).
require __DIR__ . '/config/db.php';
require __DIR__ . '/includes/auth_import.php';

$logPath = $argv[1] ?? (getenv('AUTH_LOG') ?: __DIR__ . '/../travail-a-analyseur-logs/examples/auth_test.log');
$whitelistPath = getenv('WHITELIST_FILE') ?: __DIR__ . '/../travail-a-analyseur-logs/examples/whitelist.txt';

try {
    $result = syncAuthLog($pdo, $logPath, $whitelistPath, 5, 5);
    echo $result['skipped']
        ? "Rien à faire : journal déjà synchronisé ({$result['events']} événements).\n"
        : "Synchronisé : {$result['events']} événements, {$result['ips']} IP, {$result['ignored']} lignes ignorées.\n";
} catch (Throwable $error) {
    fwrite(STDERR, 'Erreur : ' . $error->getMessage() . "\n");
    exit(1);
}
