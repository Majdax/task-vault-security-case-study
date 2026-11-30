<?php
// Database connection (PDO). Values can be overridden with environment variables.
$host   = getenv('TV_DB_HOST') ?: 'localhost';
$dbname = getenv('TV_DB_NAME') ?: 'task_vault_db';
$dbuser = getenv('TV_DB_USER') ?: 'root'; // Default local user; use a dedicated low-privilege user in production
$dbpass = getenv('TV_DB_PASS') !== false ? getenv('TV_DB_PASS') : ''; // Empty by default (local MariaDB)

try {
    $pdo = new PDO("mysql:host=$host;dbname=$dbname;charset=utf8mb4", $dbuser, $dbpass, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false, // Use real server-side prepared statements
    ]);
} catch (PDOException $e) {
    // Log details server-side only; never expose them to the client
    error_log('Task Vault DB connection failed: ' . $e->getMessage());
    http_response_code(500);
    die('Database connection failed.');
}
