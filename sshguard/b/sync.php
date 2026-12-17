<?php
declare(strict_types=1);
// Synchronisation manuelle du journal de la VM vers MySQL.
require __DIR__ . '/config/db.php';
require __DIR__ . '/includes/auth_import.php';

try {
    $result = syncConfiguredAuthLog($pdo, $argv[1] ?? null);
    echo $result['skipped']
        ? "Rien à faire : journal déjà synchronisé ({$result['events']} événements).\n"
        : "Synchronisé : {$result['events']} événements, {$result['ips']} IP, {$result['ignored']} lignes ignorées.\n";
} catch (Throwable $error) {
    fwrite(STDERR, 'Erreur : ' . $error->getMessage() . "\n");
    exit(1);
}
