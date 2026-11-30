<?php
// JSON API: returns the tasks visible to the current user (admin: all, user: own only)
require_once __DIR__ . '/bootstrap.php';

require_login_api($pdo);

try {
    $tasks = fetch_tasks($pdo);

    json_out([
        "status" => "success",
        "count"  => count($tasks),
        "data"   => $tasks
    ]);
} catch (PDOException $e) {
    error_log('api_tasks error: ' . $e->getMessage());
    json_out(["status" => "error", "message" => "A server error occurred."], 500);
}
