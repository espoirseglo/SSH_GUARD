<?php
declare(strict_types=1);

// Réglages XAMPP par défaut. Modifiez-les selon votre environnement.
$host = getenv('DB_HOST') ?: '127.0.0.1';
$dbname = getenv('DB_NAME') ?: 'ssh_guard';
$username = getenv('DB_USER') ?: 'root';
$password = getenv('DB_PASS') ?: '';

$options = [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    PDO::ATTR_EMULATE_PREPARES => false,
];

try {
    $pdo = new PDO("mysql:host={$host};dbname={$dbname};charset=utf8mb4", $username, $password, $options);
} catch (PDOException $e) {
    http_response_code(500);
    exit('Connexion à la base impossible. Vérifiez config/db.php et le service MySQL.');
}
