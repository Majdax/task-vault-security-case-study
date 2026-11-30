<?php
// Shared bootstrap: secure session, security headers, CSRF and auth helpers.

const SESSION_IDLE_TIMEOUT = 1800; // Idle timeout in seconds (30 minutes)
const DUMMY_HASH = '$2y$10$ZrsC345qSaufWYMBncInCebhW8mIVBT02iTHYGqyejfHFluht0kUK'; // Used to keep login timing similar for unknown usernames

// Strict session configuration
$isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');
ini_set('session.use_strict_mode', '1');
ini_set('session.use_only_cookies', '1');
session_set_cookie_params([
    'lifetime' => 0,
    'path'     => '/',
    'secure'   => $isHttps,
    'httponly' => true,
    'samesite' => 'Strict',
]);
session_start();

// Per-request nonce for inline scripts (used by the Content-Security-Policy)
$csp_nonce = base64_encode(random_bytes(16));

// Security headers
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: no-referrer');
header("Content-Security-Policy: default-src 'self'; script-src 'nonce-" . $csp_nonce . "'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'");

require_once __DIR__ . '/db.php';

// Escape output for HTML (XSS protection)
function e($value): string
{
    return htmlspecialchars((string)$value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

// Return the CSRF token of the current session (created on first use)
function csrf_token(): string
{
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

// Hidden input holding the CSRF token for POST forms
function csrf_field(): string
{
    return '<input type="hidden" name="csrf_token" value="' . e(csrf_token()) . '">';
}

// Validate the CSRF token submitted with a POST request
function csrf_valid(): bool
{
    $sent = $_POST['csrf_token'] ?? '';
    return is_string($sent) && !empty($_SESSION['csrf_token']) && hash_equals($_SESSION['csrf_token'], $sent);
}

// Fully destroy the current session, including its cookie
function destroy_session(): void
{
    $_SESSION = [];
    if (ini_get('session.use_cookies')) {
        $p = session_get_cookie_params();
        setcookie(session_name(), '', time() - 42000, $p['path'], $p['domain'], $p['secure'], $p['httponly']);
    }
    session_destroy();
}

// Send a JSON response and stop
function json_out(array $payload, int $status = 200): void
{
    http_response_code($status);
    header('Content-Type: application/json; charset=UTF-8');
    echo json_encode($payload, JSON_UNESCAPED_UNICODE);
    exit();
}

// Return true if the current session is a valid, authenticated session.
// The user and role are re-checked against the database on every request.
function authenticate(PDO $pdo): bool
{
    if (empty($_SESSION['logged_in']) || $_SESSION['logged_in'] !== true || empty($_SESSION['user_id'])) {
        return false;
    }
    if (isset($_SESSION['last_activity']) && (time() - $_SESSION['last_activity']) > SESSION_IDLE_TIMEOUT) {
        destroy_session();
        return false;
    }
    $stmt = $pdo->prepare('SELECT id, username, role FROM users WHERE id = :id');
    $stmt->execute(['id' => $_SESSION['user_id']]);
    $user = $stmt->fetch();
    if (!$user) {
        destroy_session();
        return false;
    }
    $_SESSION['last_activity'] = time();
    $_SESSION['username'] = $user['username'];
    $_SESSION['role'] = $user['role']; // Role always comes from the database
    return true;
}

// Page guard: redirect to login if not authenticated
function require_login(PDO $pdo): void
{
    if (!authenticate($pdo)) {
        header('Location: index.php');
        exit();
    }
}

// API guard: respond with 401 JSON if not authenticated
function require_login_api(PDO $pdo): void
{
    if (!authenticate($pdo)) {
        json_out(['status' => 'error', 'error' => 'Unauthorized access. Please login first.'], 401);
    }
}

// RBAC helper
function is_admin(): bool
{
    return isset($_SESSION['role']) && $_SESSION['role'] === 'admin';
}

// Fetch tasks visible to the current user (admin: all tasks, user: own tasks only)
function fetch_tasks(PDO $pdo): array
{
    if (is_admin()) {
        $stmt = $pdo->query('SELECT tasks.id, tasks.task_name, tasks.category, tasks.priority, tasks.user_id, users.username AS owner_name
                              FROM tasks LEFT JOIN users ON tasks.user_id = users.id
                              ORDER BY tasks.id DESC');
    } else {
        $stmt = $pdo->prepare('SELECT id, task_name, category, priority, user_id FROM tasks WHERE user_id = :uid ORDER BY id DESC');
        $stmt->execute(['uid' => $_SESSION['user_id']]);
    }
    return $stmt->fetchAll();
}

// Generate a random numeric task ID (10 digits)
function random_task_id(): int
{
    return random_int(1000000000, 9999999999);
}
