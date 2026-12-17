<?php
declare(strict_types=1);

function e(mixed $value): string
{
    return htmlspecialchars((string)$value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function validIp(string $ip): bool
{
    return filter_var($ip, FILTER_VALIDATE_IP) !== false;
}

function csrfToken(): string
{
    if (session_status() !== PHP_SESSION_ACTIVE) {
        session_start();
    }
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function requireCsrf(): void
{
    if (session_status() !== PHP_SESSION_ACTIVE) {
        session_start();
    }
    $given = $_POST['csrf_token'] ?? '';
    if (!is_string($given) || !hash_equals($_SESSION['csrf_token'] ?? '', $given)) {
        http_response_code(400);
        exit('Jeton de sécurité invalide. Rechargez la page et réessayez.');
    }
}

/** Score visuel borné sur 100, construit d'après le nombre d'échecs.
 * Le score métier de parser.php reste prioritaire s'il est fourni.
 */
function fallbackScore(int $failures, int $distinctUsers, bool $rootTarget, bool $successAfterFailures): int
{
    // Règles regles_score.txt : 2 pts/échec (max 40), 4 pts/compte (max 20), root +20, succès après échec +20.
    return min(100, max(0, min($failures * 2, 40) + min($distinctUsers * 4, 20) + ($rootTarget ? 20 : 0) + ($successAfterFailures ? 20 : 0)));
}

function scoreClass(int $score): string
{
    // Niveaux : 0-30 Faible, 31-69 Suspect, 70-100 Critique.
    return $score >= 70 ? 'danger' : ($score >= 31 ? 'warning' : 'safe');
}
