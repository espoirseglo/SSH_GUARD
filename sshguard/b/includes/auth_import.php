<?php
declare(strict_types=1);

const IMPORT_MONTHS = [
    'Jan' => 1, 'Feb' => 2, 'Mar' => 3, 'Apr' => 4, 'May' => 5, 'Jun' => 6,
    'Jul' => 7, 'Aug' => 8, 'Sep' => 9, 'Oct' => 10, 'Nov' => 11, 'Dec' => 12,
];

/** @return array{events: array<int, array<string,mixed>>, total: int, ignored: int} */
function importParseLog(string $path, int $startYear): array
{
    $handle = @fopen($path, 'rb');
    if ($handle === false) {
        throw new RuntimeException("Impossible d'ouvrir le fichier : {$path}");
    }
    $events = [];
    $total = 0;
    $ignored = 0;
    $year = $startYear;
    $previousMonth = null;
    $tz = new DateTimeZone(date_default_timezone_get());
    try {
        while (($line = fgets($handle)) !== false) {
            $total++;
            $line = rtrim($line, "\r\n");
            $timestamp = null;
            $message = '';
            if (preg_match('/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))\s+\S+\s+sshd(?:\[\d+\])?:\s+(.*)$/', $line, $header)) {
                try {
                    $timestamp = (new DateTimeImmutable($header[1]))->setTimezone($tz);
                } catch (Throwable) {
                    $timestamp = null;
                }
                $message = $header[2];
            } elseif (preg_match('/^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+\S+\s+sshd(?:\[\d+\])?:\s+(.*)$/', $line, $header)) {
                $month = IMPORT_MONTHS[$header[1]] ?? null;
                if ($month === null) {
                    $ignored++;
                    continue;
                }
                if ($previousMonth === 12 && $month === 1) {
                    $year++;
                }
                $previousMonth = $month;
                $dateText = sprintf('%04d-%d-%d %s', $year, $month, (int)$header[2], $header[3]);
                $timestamp = DateTimeImmutable::createFromFormat('!Y-n-j H:i:s', $dateText, $tz);
                $errors = DateTimeImmutable::getLastErrors();
                if ($timestamp === false || ($errors !== false && ($errors['warning_count'] > 0 || $errors['error_count'] > 0))) {
                    $timestamp = null;
                }
                $message = $header[4];
            }
            if ($timestamp === null) {
                $ignored++;
                continue;
            }
            if (!preg_match('/^(Failed password|Accepted password|Accepted publickey) for (?:(invalid user) )?(\S+) from ([^\s]+) port \d+(?:\s+ssh\d+)?(?:\s|$)/', $message, $match)) {
                $ignored++;
                continue;
            }
            $ip = $match[4];
            if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
                $ignored++;
                continue;
            }
            $ip = inet_ntop(inet_pton($ip));
            $events[] = [
                'timestamp' => $timestamp,
                'ip' => $ip,
                'user' => $match[3],
                'failed' => str_starts_with($match[1], 'Failed'),
                'line_number' => $total,
            ];
        }
    } finally {
        fclose($handle);
    }
    return ['events' => $events, 'total' => $total, 'ignored' => $ignored];
}

/** Détection force brute : au moins $threshold échecs dans une fenêtre de $windowMinutes pour une même IP. */
function importHasBruteForce(array $failureTimes, int $threshold, int $windowMinutes): bool
{
    sort($failureTimes);
    $windowSeconds = $windowMinutes * 60;
    $left = 0;
    $count = count($failureTimes);
    for ($right = 0; $right < $count; $right++) {
        while ($failureTimes[$right] - $failureTimes[$left] > $windowSeconds) {
            $left++;
        }
        if ($right - $left + 1 >= $threshold) {
            return true;
        }
    }
    return false;
}

/** Score sur 100 selon regles_score.txt. */
function importScore(int $failures, int $distinctUsers, bool $rootTargeted, bool $successAfterFailure): int
{
    $points = min($failures * 2, 40)
        + ($rootTargeted ? 20 : 0)
        + min($distinctUsers * 4, 20)
        + ($successAfterFailure ? 20 : 0);
    return min(100, max(0, $points));
}

function importSeverity(int $score): string
{
    if ($score >= 70) {
        return 'Critique';
    }
    return $score >= 31 ? 'Suspect' : 'Faible';
}

/** @return array<string,int> */
function importReadWhitelist(string $path): array
{
    $addresses = [];
    if (!is_file($path) || !is_readable($path)) {
        return $addresses;
    }
    $handle = fopen($path, 'rb');
    if ($handle === false) {
        return $addresses;
    }
    try {
        while (($line = fgets($handle)) !== false) {
            $address = trim(explode('#', $line, 2)[0]);
            if ($address !== '' && filter_var($address, FILTER_VALIDATE_IP) !== false) {
                $addresses[inet_ntop(inet_pton($address))] = 1;
            }
        }
    } finally {
        fclose($handle);
    }
    return $addresses;
}

/**
 * Synchronisation du journal d'authentification vers la base de données.
 * @return array{skipped: bool, events: int, ips: int, ignored: int}
 */
function syncAuthLog(PDO $pdo, string $logPath, string $whitelistPath, int $threshold = 5, int $windowMinutes = 5): array
{
    if (!is_file($logPath) || !is_readable($logPath)) {
        throw new RuntimeException("Journal introuvable : {$logPath}");
    }
    clearstatcache(true, $logPath);
    $signature = sha1($logPath . '|' . filemtime($logPath) . '|' . filesize($logPath) . '|' . $threshold . '|' . $windowMinutes);
    $stateDir = __DIR__ . '/../data';
    if (!is_dir($stateDir)) {
        @mkdir($stateDir, 0775, true);
    }
    $stateFile = $stateDir . '/sync_state.json';

    // Whitelist : le fichier texte du labo est repris dans la table whitelist.
    $whitelistIps = importReadWhitelist($whitelistPath);
    if ($whitelistIps) {
        $insertWhitelist = $pdo->prepare("INSERT IGNORE INTO whitelist (ip, description) VALUES (:ip, 'Liste blanche (whitelist.txt)')");
        foreach (array_keys($whitelistIps) as $ip) {
            $insertWhitelist->execute(['ip' => $ip]);
        }
    }

    $dbEmpty = (int)$pdo->query('SELECT COUNT(*) FROM logs_ssh')->fetchColumn() === 0;
    $state = [];
    if (is_file($stateFile)) {
        $decoded = json_decode((string)@file_get_contents($stateFile), true);
        if (is_array($decoded)) {
            $state = $decoded;
        }
    }
    if (($state['signature'] ?? '') === $signature && !$dbEmpty) {
        return ['skipped' => true, 'events' => (int)($state['events'] ?? 0), 'ips' => (int)($state['ips'] ?? 0), 'ignored' => (int)($state['ignored'] ?? 0)];
    }

    $parsed = importParseLog($logPath, (int)date('Y'));
    $events = $parsed['events'];
    usort($events, fn($a, $b) => [$a['timestamp']->getTimestamp(), $a['line_number']] <=> [$b['timestamp']->getTimestamp(), $b['line_number']]);

    // Regroupement par IP pour le score.
    $groups = [];
    foreach ($events as $event) {
        $groups[$event['ip']][] = $event;
    }
    $detections = [];
    foreach ($groups as $ip => $items) {
        $failureTimes = [];
        $users = [];
        $rootTargeted = false;
        $seenFailure = false;
        $successAfterFailure = false;
        $successes = 0;
        $first = $items[0]['timestamp'];
        $last = $items[0]['timestamp'];
        foreach ($items as $event) {
            if ($event['timestamp'] < $first) {
                $first = $event['timestamp'];
            }
            if ($event['timestamp'] > $last) {
                $last = $event['timestamp'];
            }
            if ($event['failed']) {
                $failureTimes[] = $event['timestamp']->getTimestamp();
                $users[$event['user']] = true;
                if (strtolower($event['user']) === 'root') {
                    $rootTargeted = true;
                }
                $seenFailure = true;
            } else {
                $successes++;
                if ($seenFailure) {
                    $successAfterFailure = true;
                }
            }
        }
        $failures = count($failureTimes);
        $score = importScore($failures, count($users), $rootTargeted, $successAfterFailure);
        $detections[] = [
            'ip' => $ip,
            'failures' => $failures,
            'successes' => $successes,
            'root' => $rootTargeted ? 1 : 0,
            'users' => count($users),
            'score' => $score,
            'severity' => importSeverity($score),
            'first' => $first->format('Y-m-d H:i:s'),
            'last' => $last->format('Y-m-d H:i:s'),
            'brute' => importHasBruteForce($failureTimes, $threshold, $windowMinutes),
        ];
    }

    $pdo->beginTransaction();
    try {
        $pdo->exec('DELETE FROM logs_ssh');
        $insertLog = $pdo->prepare('INSERT INTO logs_ssh (date_heure, ip_source, utilisateur, statut) VALUES (:date_heure, :ip_source, :utilisateur, :statut)');
        foreach ($events as $event) {
            $insertLog->execute([
                'date_heure' => $event['timestamp']->format('Y-m-d H:i:s'),
                'ip_source' => $event['ip'],
                'utilisateur' => $event['user'],
                'statut' => $event['failed'] ? 'FAILED' : 'ACCEPTED',
            ]);
        }
        $pdo->exec('DELETE FROM attaques_detectees');
        $insertAttack = $pdo->prepare('INSERT INTO attaques_detectees
            (ip_source, nb_echecs, nb_succes, root_vise, nb_comptes_distincts, score_danger, niveau_gravite, premiere_tentative, derniere_tentative)
            VALUES (:ip, :failures, :successes, :root, :users, :score, :severity, :first, :last)');
        foreach ($detections as $row) {
            $insertAttack->execute([
                'ip' => $row['ip'], 'failures' => $row['failures'], 'successes' => $row['successes'],
                'root' => $row['root'], 'users' => $row['users'], 'score' => $row['score'],
                'severity' => $row['severity'], 'first' => $row['first'], 'last' => $row['last'],
            ]);
        }
        $pdo->commit();
    } catch (Throwable $error) {
        $pdo->rollBack();
        throw $error;
    }

    @file_put_contents($stateFile, json_encode([
        'signature' => $signature,
        'events' => count($events),
        'ips' => count($detections),
        'ignored' => $parsed['ignored'],
        'synced_at' => date('Y-m-d H:i:s'),
    ]));

    return ['skipped' => false, 'events' => count($events), 'ips' => count($detections), 'ignored' => $parsed['ignored']];
}

/** Synchronise le journal configuré, avec possibilité de fournir un chemin explicite depuis la CLI. */
function syncConfiguredAuthLog(PDO $pdo, ?string $logPathOverride = null): array
{
    $logPath = $logPathOverride ?? (getenv('AUTH_LOG') ?: dirname(__DIR__, 2) . '/a/examples/auth_test.log');
    $whitelistPath = getenv('WHITELIST_FILE') ?: dirname(__DIR__, 2) . '/a/examples/whitelist.txt';

    return syncAuthLog($pdo, $logPath, $whitelistPath, 5, 5);
}
