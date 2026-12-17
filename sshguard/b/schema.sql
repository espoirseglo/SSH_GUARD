CREATE DATABASE IF NOT EXISTS ssh_guard CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE ssh_guard;

CREATE TABLE IF NOT EXISTS logs_ssh (
    id INT AUTO_INCREMENT PRIMARY KEY,
    date_heure DATETIME NOT NULL,
    ip_source VARCHAR(45) NOT NULL,
    utilisateur VARCHAR(100) NOT NULL,
    statut ENUM('FAILED', 'ACCEPTED') NOT NULL,
    INDEX idx_logs_date (date_heure),
    INDEX idx_logs_ip_date (ip_source, date_heure)
);

CREATE TABLE IF NOT EXISTS attaques_detectees (
    ip_source VARCHAR(45) PRIMARY KEY,
    nb_echecs INT DEFAULT 0,
    nb_succes INT DEFAULT 0,
    root_vise TINYINT(1) DEFAULT 0,
    nb_comptes_distincts INT DEFAULT 0,
    score_danger INT DEFAULT 0,
    niveau_gravite ENUM('Faible', 'Suspect', 'Critique') DEFAULT 'Faible',
    premiere_tentative DATETIME,
    derniere_tentative DATETIME
);

CREATE TABLE IF NOT EXISTS whitelist (
    ip VARCHAR(45) PRIMARY KEY,
    description VARCHAR(150) DEFAULT 'IP de confiance'
);

INSERT IGNORE INTO whitelist (ip, description)
VALUES ('127.0.0.1', 'Localhost'), ('192.168.64.1', 'Hote VMware');
