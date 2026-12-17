<?php
declare(strict_types=1);
require __DIR__ . '/../includes/common.php';
$tests = [
    'IP IPv4 valide' => validIp('192.168.56.10') === true,
    'IP IPv6 valide' => validIp('2001:db8::1') === true,
    'IP invalide refusée' => validIp('999.1.2.3') === false,
    'Échappement HTML' => e('<script>') === '&lt;script&gt;',
    'Score visuel plafonné' => fallbackScore(100, 10, true, true) === 100,
    'Classe danger à 70' => scoreClass(70) === 'danger',
    'Classe avertissement à 40' => scoreClass(40) === 'warning',
    'Classe avertissement à 31' => scoreClass(31) === 'warning',
    'Classe sûre à 30' => scoreClass(30) === 'safe',
    'Score règles (14 échecs, root)' => fallbackScore(14, 1, true, false) === 52,
];
$failed = 0;
foreach ($tests as $name => $ok) { echo ($ok ? 'OK   ' : 'ECHEC ') . $name . PHP_EOL; if (!$ok) $failed++; }
exit($failed ? 1 : 0);
