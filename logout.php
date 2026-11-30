<?php
// Logout: fully destroy the session and return to the login page
require_once __DIR__ . '/bootstrap.php';

destroy_session();

header("Location: index.php");
exit();
