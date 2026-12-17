#!/usr/bin/env php
<?php
declare(strict_types=1);

/** Analyse défensive d'un auth.log SSH. PHP 8.1+ ; aucune extension tierce. */

date_default_timezone_set(date_default_timezone_get());

const MONTHS = [
    'Jan' => 1, 'Feb' => 2, 'Mar' => 3, 'Apr' => 4, 'May' => 5, 'Jun' => 6,
    'Jul' => 7, 'Aug' => 8, 'Sep' => 9, 'Oct' => 10, 'Nov' => 11, 'Dec' => 12,
];

function usage(): string {
    return <<<TXT
Usage : php auth_analyzer.php <auth.log> [options]

Options :
  --year ANNEE                  Année de référence (défaut : année courante)
  --threshold N                 Échecs requis (défaut : 5)
  --window-minutes N            Durée de fenêtre (défaut : 5)
  --html FICHIER                Rapport HTML (défaut : report.html)
  --csv FICHIER                 Export CSV (défaut : attempts.csv)
  --block-commands FICHIER      Aperçu de commandes (défaut : block_commands.sh)
  --whitelist FICHIER           IP à exclure, une IP par ligne
  --help                        Afficher cette aide

TXT;
}

function parseArguments(array $argv): array {
    $options = [
        'year' => (int)date('Y'), 'threshold' => 5, 'window-minutes' => 5,
        'html' => 'report.html', 'csv' => 'attempts.csv',
        'block-commands' => 'block_commands.sh', 'whitelist' => null, 'input' => null,
    ];
    $valueOptions = ['year', 'threshold', 'window-minutes', 'html', 'csv', 'block-commands', 'whitelist'];
    for ($i = 1; $i < count($argv); $i++) {
        $arg = $argv[$i];
        if ($arg === '--help' || $arg === '-h') {
            echo usage();
            exit(0);
        }
        if (str_starts_with($arg, '--')) {
            $parts = explode('=', substr($arg, 2), 2);
            $key = $parts[0];
            if (!in_array($key, $valueOptions, true)) {
                throw new InvalidArgumentException("Option inconnue : --{$key}");
            }
            if (array_key_exists(1, $parts)) {
                $value = $parts[1];
            } else {
                if (!isset($argv[$i + 1]) || str_starts_with($argv[$i + 1], '--')) {
                    throw new InvalidArgumentException("Valeur manquante pour --{$key}");
                }
                $value = $argv[++$i];
            }
            if (in_array($key, ['year', 'threshold', 'window-minutes'], true)) {
                if (!ctype_digit((string)$value) || (int)$value <= 0) {
                    throw new InvalidArgumentException("--{$key} doit être un entier strictement positif");
                }
                $value = (int)$value;
            }
            $options[$key] = $value;
        } elseif ($options['input'] === null) {
            $options['input'] = $arg;
        } else {
            throw new InvalidArgumentException("Argument inattendu : {$arg}");
        }
    }
    if ($options['input'] === null) {
        throw new InvalidArgumentException("Le chemin du journal est obligatoire.\n" . usage());
    }
    return $options;
}

/** @return array{events: array<int, array<string,mixed>>, total: int, ignored: int} */
function parseLog(string $path, int $startYear): array {
    $handle = @fopen($path, 'rb');
    if ($handle === false) {
        throw new RuntimeException("Impossible d'ouvrir le fichier : {$path}");
    }
    $events = [];
    $total = 0;
    $ignored = 0;
    $year = $startYear;
    $previousMonth = null;
    try {
        while (($line = fgets($handle)) !== false) {
            $total++;
            $line = rtrim($line, "\r\n");
            $timestamp = null;
            $message = '';
            if (preg_match('/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))\s+\S+\s+sshd(?:\[\d+\])?:\s+(.*)$/', $line, $header)) {
                // Format ISO 8601 (rsyslog/journald modernes, ex. auth_test.log de la VM).
                try {
                    $timestamp = (new DateTimeImmutable($header[1]))->setTimezone(new DateTimeZone(date_default_timezone_get()));
                } catch (Throwable) {
                    $timestamp = null;
                }
                $message = $header[2];
            } elseif (preg_match('/^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+\S+\s+sshd(?:\[\d+\])?:\s+(.*)$/', $line, $header)) {
                $month = MONTHS[$header[1]] ?? null;
                if ($month === null) {
                    $ignored++;
                    continue;
                }
                if ($previousMonth === 12 && $month === 1) {
                    $year++;
                }
                $previousMonth = $month;
                $dateText = sprintf('%04d-%d-%d %s', $year, $month, (int)$header[2], $header[3]);
                $timestamp = DateTimeImmutable::createFromFormat('!Y-n-j H:i:s', $dateText);
                $dateErrors = DateTimeImmutable::getLastErrors();
                if ($timestamp === false || ($dateErrors !== false && ($dateErrors['warning_count'] > 0 || $dateErrors['error_count'] > 0))) {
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
            $kind = $match[1];
            $events[] = [
                'timestamp' => $timestamp,
                'ip' => $ip,
                'user' => $match[3],
                'status' => str_starts_with($kind, 'Failed') ? 'failure' : 'success',
                'method' => str_ends_with($kind, 'password') ? 'password' : 'publickey',
                'invalid_user' => ($match[2] ?? '') === 'invalid user',
                'line_number' => $total,
            ];
        }
    } finally {
        fclose($handle);
    }
    return ['events' => $events, 'total' => $total, 'ignored' => $ignored];
}

/** @param array<int,array<string,mixed>> $failures @return array{?DateTimeImmutable,?DateTimeImmutable,int} */
function findBruteWindow(array $failures, int $threshold, int $windowMinutes): array {
    usort($failures, fn($a, $b) => [$a['timestamp']->getTimestamp(), $a['line_number']] <=> [$b['timestamp']->getTimestamp(), $b['line_number']]);
    $right = 0;
    $count = count($failures);
    $windowSeconds = $windowMinutes * 60;
    for ($left = 0; $left < $count; $left++) {
        if ($right < $left) {
            $right = $left;
        }
        while ($right < $count && $failures[$right]['timestamp']->getTimestamp() - $failures[$left]['timestamp']->getTimestamp() <= $windowSeconds) {
            $right++;
        }
        $inside = $right - $left;
        if ($inside >= $threshold) {
            return [$failures[$left]['timestamp'], $failures[$right - 1]['timestamp'], $inside];
        }
    }
    return [null, null, 0];
}

function scoreComponents(int $failures, int $distinctUsers, bool $rootTargeted, bool $successAfterFailure): array {
    // Règles du groupe (regles_score.txt) : 2 pts/échec (max 40), 4 pts/compte (max 20),
    // +20 si root visé, +20 si réussite après des échecs.
    return [
        'failures' => (float)min($failures * 2, 40),
        'users' => (float)min($distinctUsers * 4, 20),
        'root' => $rootTargeted ? 20.0 : 0.0,
        'success' => $successAfterFailure ? 20.0 : 0.0,
    ];
}

function calculateScore(int $failures, int $distinctUsers, bool $rootTargeted, bool $successAfterFailure): int {
    $points = array_sum(scoreComponents($failures, $distinctUsers, $rootTargeted, $successAfterFailure));
    return min(100, (int)round($points, 0, PHP_ROUND_HALF_UP));
}

/** @param array<int,array<string,mixed>> $events @return array<int,array<string,mixed>> */
function analyze(array $events, int $threshold, int $windowMinutes): array {
    $groups = [];
    foreach ($events as $event) {
        $groups[$event['ip']][] = $event;
    }
    $results = [];
    foreach ($groups as $ip => $items) {
        usort($items, fn($a, $b) => [$a['timestamp']->getTimestamp(), $a['line_number']] <=> [$b['timestamp']->getTimestamp(), $b['line_number']]);
        $failures = array_values(array_filter($items, fn($event) => $event['status'] === 'failure'));
        $users = array_values(array_unique(array_column($failures, 'user')));
        $rootTargeted = false;
        foreach ($failures as $event) {
            if (strtolower($event['user']) === 'root') {
                $rootTargeted = true;
                break;
            }
        }
        $seenFailure = false;
        $successAfterFailure = false;
        foreach ($items as $event) {
            if ($event['status'] === 'failure') {
                $seenFailure = true;
            } elseif ($seenFailure) {
                $successAfterFailure = true;
            }
        }
        [$windowStart, $windowEnd, $windowCount] = findBruteWindow($failures, $threshold, $windowMinutes);
        $results[] = [
            'ip' => $ip,
            'failures' => count($failures),
            'distinct_users' => count($users),
            'root_targeted' => $rootTargeted,
            'success_after_failure' => $successAfterFailure,
            'score_components' => scoreComponents(count($failures), count($users), $rootTargeted, $successAfterFailure),
            'score' => calculateScore(count($failures), count($users), $rootTargeted, $successAfterFailure),
            'brute_force' => $windowStart !== null,
            'window_start' => $windowStart,
            'window_end' => $windowEnd,
            'window_count' => $windowCount,
        ];
    }
    usort($results, fn($a, $b) => [$b['score'], $b['failures'], $a['ip']] <=> [$a['score'], $a['failures'], $b['ip']]);
    return $results;
}

function csvSafe(string $value): string {
    if ($value !== '' && str_contains('=+-@', $value[0])) {
        return "'" . $value;
    }
    if ($value !== '' && ($value[0] === "\t" || $value[0] === "\r")) {
        return "'" . $value;
    }
    return $value;
}

/** @param array<int,array<string,mixed>> $events */
function writeCsv(string $path, array $events): void {
    usort($events, fn($a, $b) => [$a['timestamp']->getTimestamp(), $a['line_number']] <=> [$b['timestamp']->getTimestamp(), $b['line_number']]);
    $handle = @fopen($path, 'wb');
    if ($handle === false) {
        throw new RuntimeException("Impossible d'écrire le CSV : {$path}");
    }
    fwrite($handle, "\xEF\xBB\xBF");
    fputcsv($handle, ['timestamp', 'ip', 'user', 'status', 'method', 'invalid_user'], ',', '"', '');
    foreach ($events as $event) {
        fputcsv($handle, [
            $event['timestamp']->format('Y-m-d H:i:s'), $event['ip'], csvSafe($event['user']),
            $event['status'], $event['method'], $event['invalid_user'] ? 'true' : 'false',
        ], ',', '"', '');
    }
    fclose($handle);
}

function escapeHtml(string $value): string {
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function formatPoints(float $points): string {
    return rtrim(rtrim(number_format($points, 3, ',', ''), '0'), ',');
}

/** @param array<int,array<string,mixed>> $events @param array<int,array<string,mixed>> $results */
function writeHtml(string $path, array $events, array $results, int $total, int $ignored, int $threshold, int $windowMinutes): void {
    $bruteCount = count(array_filter($results, fn($r) => $r['brute_force']));
    $failureCount = array_sum(array_column($results, 'failures'));
    $hours = [];
    foreach ($events as $event) {
        $hour = $event['timestamp']->format('Y-m-d H:00');
        $hours[$hour] ??= ['failure' => 0, 'success' => 0];
        $hours[$hour][$event['status']]++;
    }
    ksort($hours);
    $rowHtml = '';
    foreach ($results as $r) {
        $windowText = '—';
        if ($r['window_start'] instanceof DateTimeImmutable) {
            $windowText = $r['window_start']->format('Y-m-d H:i:s') . ' – ' . $r['window_end']->format('H:i:s') . ' (' . $r['window_count'] . ' échecs)';
        }
        $components = $r['score_components'];
        $scoreDetail = 'Échecs ' . formatPoints((float)$components['failures']) . '/40 · Utilisateurs ' . formatPoints((float)$components['users']) . '/20 · Root ' . formatPoints((float)$components['root']) . '/20 · Succès après échec ' . formatPoints((float)$components['success']) . '/20';
        $rowHtml .= '<tr><td><code>' . escapeHtml($r['ip']) . '</code></td>'
            . '<td>' . $r['failures'] . '</td><td>' . $r['distinct_users'] . '</td>'
            . '<td>' . ($r['root_targeted'] ? 'Oui' : 'Non') . '</td>'
            . '<td>' . ($r['success_after_failure'] ? 'Oui' : 'Non') . '</td>'
            . '<td>' . ($r['brute_force'] ? 'Oui' : 'Non') . '</td>'
            . '<td><strong>' . $r['score'] . '/100</strong><progress max="100" value="' . $r['score'] . '"></progress></td>'
            . '<td class="score-detail">' . escapeHtml($scoreDetail) . '</td>'
            . '<td>' . escapeHtml($windowText) . '</td></tr>';
    }
    if ($rowHtml === '') {
        $rowHtml = '<tr><td colspan="9">Aucun événement SSH reconnu.</td></tr>';
    }
    $jsonFlags = JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE;
    $labelsJson = json_encode(array_keys($hours), $jsonFlags);
    $failureValues = array_map(fn($counts) => $counts['failure'], array_values($hours));
    $successValues = array_map(fn($counts) => $counts['success'], array_values($hours));
    $failureJson = json_encode($failureValues, $jsonFlags);
    $successJson = json_encode($successValues, $jsonFlags);
    if ($labelsJson === false || $failureJson === false || $successJson === false) {
        throw new RuntimeException('Impossible de préparer les données du graphique.');
    }
    $year = count($events) ? $events[0]['timestamp']->format('Y') : '—';
    $template = <<<'HTML'
<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Analyse SSH — rapport</title><style>
:root{color-scheme:light;--ink:#172033;--muted:#657187;--line:#dbe2ec;--blue:#2157a5;--bg:#f5f7fb}*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}main{max-width:1200px;margin:32px auto;padding:0 20px}
h1{margin:0 0 4px;font-size:28px}h2{font-size:20px;margin-top:28px}.muted{color:var(--muted)}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin:22px 0}
.card,section{background:white;border:1px solid var(--line);border-radius:12px;padding:16px}.card b{display:block;font-size:26px;color:var(--blue)}.table-wrap{overflow-x:auto}
table{border-collapse:collapse;width:100%;min-width:900px}th,td{padding:10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}th{font-size:12px;text-transform:uppercase;color:var(--muted)}progress{display:block;width:100px;height:10px;accent-color:var(--blue)}
canvas{width:100%;height:300px}.score-detail{min-width:300px;font-size:13px;color:var(--muted)}.notice{border-left:4px solid #d49418;padding:10px 14px;background:#fff8e8;border-radius:4px}code{font-family:ui-monospace,monospace}footer{margin:20px 0 40px;color:var(--muted);font-size:13px}
</style></head><body><main><h1>Analyse des journaux SSH</h1><div class="muted">Paramètres : __THRESHOLD__ échecs en __WINDOW__ minutes · Année de référence : __YEAR__</div>
<div class="cards"><div class="card">Événements reconnus<b>__EVENTS__</b></div><div class="card">Lignes ignorées<b>__IGNORED__ / __TOTAL__</b></div><div class="card">IP distinctes<b>__IPS__</b></div><div class="card">Force brute détectée<b>__BRUTES__</b></div><div class="card">Échecs SSH<b>__FAILURES__</b></div></div>
<section><h2>Classement par IP</h2><div class="table-wrap"><table><thead><tr><th>Adresse IP</th><th>Échecs</th><th>Utilisateurs</th><th>Root visé</th><th>Succès après échec</th><th>Force brute</th><th>Score</th><th>Détail du score (points)</th><th>Première fenêtre qualifiante</th></tr></thead><tbody>__ROWS__</tbody></table></div></section>
<section><h2>Tentatives SSH par heure</h2><canvas id="hourly" aria-label="Graphique Chart.js des échecs et réussites SSH par heure"></canvas></section>
<p class="notice"><strong>À interpréter :</strong> le score est une heuristique de triage pédagogique. Il ne constitue pas une preuve de compromission. Les commandes de blocage, si elles sont générées, sont des propositions à vérifier manuellement.</p>
<footer>Rapport généré localement. Aucune donnée n’a été envoyée sur le réseau. Les horaires reflètent les horodatages présents dans le journal.</footer></main>
<script src="chart.umd.min.js"></script><script>const labels=__LABELS__;const failures=__FAILURES_BY_HOUR__;const successes=__SUCCESSES_BY_HOUR__;const canvas=document.getElementById('hourly');
new Chart(canvas,{type:'bar',data:{labels:labels,datasets:[{label:'Échecs',data:failures,backgroundColor:'#d65353'},{label:'Réussites',data:successes,backgroundColor:'#3976cb'}]},options:{responsive:true,maintainAspectRatio:false,interaction:{mode:'index',intersect:false},scales:{x:{title:{display:true,text:'Heure'}},y:{beginAtZero:true,ticks:{precision:0},title:{display:true,text:'Nombre d’événements'}}},plugins:{legend:{position:'top',labels:{usePointStyle:true,pointStyle:'circle'}},tooltip:{enabled:true}}}});</script></body></html>
HTML;
    $replacements = [
        '__THRESHOLD__' => (string)$threshold, '__WINDOW__' => (string)$windowMinutes,
        '__YEAR__' => escapeHtml($year), '__EVENTS__' => (string)count($events),
        '__IGNORED__' => (string)$ignored, '__TOTAL__' => (string)$total,
        '__IPS__' => (string)count($results), '__BRUTES__' => (string)$bruteCount,
        '__FAILURES__' => (string)$failureCount, '__ROWS__' => $rowHtml,
        '__LABELS__' => $labelsJson, '__FAILURES_BY_HOUR__' => $failureJson,
        '__SUCCESSES_BY_HOUR__' => $successJson,
    ];
    $output = strtr($template, $replacements);
    if (file_put_contents($path, $output) === false) {
        throw new RuntimeException("Impossible d'écrire le rapport HTML : {$path}");
    }
    $chartSource = __DIR__ . '/assets/chart.umd.min.js';
    $chartDestination = rtrim(dirname($path), DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'chart.umd.min.js';
    if (!is_file($chartSource) || !copy($chartSource, $chartDestination)) {
        throw new RuntimeException("Impossible de copier le bundle Chart.js local à côté du rapport : {$chartDestination}");
    }
}

/** @return array<string,bool> */
function readWhitelist(?string $path): array {
    $addresses = [];
    if ($path === null) {
        return $addresses;
    }
    $handle = @fopen($path, 'rb');
    if ($handle === false) {
        throw new RuntimeException("Impossible de lire la liste blanche : {$path}");
    }
    $lineNumber = 0;
    while (($line = fgets($handle)) !== false) {
        $lineNumber++;
        $address = trim(explode('#', $line, 2)[0]);
        if ($address === '') {
            continue;
        }
        if (filter_var($address, FILTER_VALIDATE_IP) === false) {
            fclose($handle);
            throw new InvalidArgumentException("IP invalide dans la liste blanche, ligne {$lineNumber} : {$address}");
        }
        $addresses[inet_ntop(inet_pton($address))] = true;
    }
    fclose($handle);
    return $addresses;
}

/** @param array<int,array<string,mixed>> $results @param array<string,bool> $whitelist @return array<int,string> */
function writeBlockPreview(string $path, array $results, array $whitelist): array {
    $candidates = [];
    foreach ($results as $result) {
        if ($result['brute_force'] && $result['score'] >= 50 && !isset($whitelist[$result['ip']])) {
            $candidates[] = $result['ip'];
        }
    }
    $lines = [
        '# APERÇU UNIQUEMENT — aucune commande n’a été exécutée par auth_analyzer.php.',
        '# Relire chaque IP, confirmer la liste blanche et adapter au pare-feu local.',
        '# Les commandes sont commentées : les décommenter uniquement après validation.', '',
    ];
    foreach ($candidates as $ip) {
        $command = filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) ? 'ip6tables' : 'iptables';
        $lines[] = "# IP proposée : {$ip}";
        $lines[] = "# ufw deny from {$ip}";
        $lines[] = "# {$command} -I INPUT -s {$ip} -j DROP";
        $lines[] = '';
    }
    if (!$candidates) {
        $lines[] = '# Aucune IP ne satisfait les critères de proposition de blocage.';
    }
    if (file_put_contents($path, implode("\n", $lines) . "\n") === false) {
        throw new RuntimeException("Impossible d'écrire l'aperçu de blocage : {$path}");
    }
    return $candidates;
}

try {
    $options = parseArguments($argv);
    if (!is_file($options['input']) || !is_readable($options['input'])) {
        throw new RuntimeException("Fichier d’entrée absent ou illisible : {$options['input']}");
    }
    $parsed = parseLog($options['input'], $options['year']);
    $whitelist = readWhitelist($options['whitelist']);
    $results = analyze($parsed['events'], $options['threshold'], $options['window-minutes']);
    writeCsv($options['csv'], $parsed['events']);
    writeHtml($options['html'], $parsed['events'], $results, $parsed['total'], $parsed['ignored'], $options['threshold'], $options['window-minutes']);
    $candidates = writeBlockPreview($options['block-commands'], $results, $whitelist);
    echo "Lignes lues : {$parsed['total']} ; événements reconnus : " . count($parsed['events']) . " ; lignes ignorées : {$parsed['ignored']}\n";
    echo 'IP distinctes : ' . count($results) . ' ; force brute : ' . count(array_filter($results, fn($r) => $r['brute_force'])) . "\n";
    echo "Rapport HTML : {$options['html']}\nExport CSV : {$options['csv']}\nAperçu de blocage : {$options['block-commands']}\n";
    echo 'IP proposées au blocage (aperçu seulement) : ' . count($candidates) . "\n";
} catch (Throwable $error) {
    fwrite(STDERR, 'Erreur : ' . $error->getMessage() . "\n");
    exit(2);
}
