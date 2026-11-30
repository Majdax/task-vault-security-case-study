<?php
// Login page
require_once __DIR__ . '/bootstrap.php';

// Already logged in: go straight to the dashboard
if (authenticate($pdo)) {
    header('Location: dashboard.php');
    exit();
}

$error_message = "";

if ($_SERVER["REQUEST_METHOD"] === "POST") {
    $username = trim((string)($_POST['username'] ?? ''));
    $password = (string)($_POST['password'] ?? ''); // Passwords are never trimmed

    if (!csrf_valid()) {
        $error_message = "Invalid request. Please reload the page and try again.";
    } elseif ($username === '' || $password === '') {
        $error_message = "Please fill in all fields.";
    } elseif (strlen($username) > 50 || strlen($password) > 1024) {
        $error_message = "Invalid username or password!";
    } else {
        try {
            // Look up the user with a prepared statement
            $stmt = $pdo->prepare("SELECT id, username, password, role FROM users WHERE username = :username");
            $stmt->execute(['username' => $username]);
            $user = $stmt->fetch();

            // Always run password_verify (dummy hash for unknown users) to keep timing similar
            $hash = $user ? $user['password'] : DUMMY_HASH;
            $valid = password_verify($password, $hash);

            if ($user && $valid) {
                // Prevent session fixation and start a fresh authenticated session
                session_regenerate_id(true);
                $_SESSION['logged_in'] = true;
                $_SESSION['user_id'] = (int)$user['id'];
                $_SESSION['username'] = $user['username'];
                $_SESSION['role'] = $user['role'];
                $_SESSION['last_activity'] = time();
                $_SESSION['csrf_token'] = bin2hex(random_bytes(32));

                header("Location: dashboard.php");
                exit();
            }
            $error_message = "Invalid username or password!";
        } catch (PDOException $e) {
            error_log('Login error: ' . $e->getMessage());
            $error_message = "A server error occurred. Please try again later.";
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Task Vault - Login</title>
    <style>
        /* Light background and clean design based on palette */
        body { 
            background-color: #FFFFFF; 
            color: #17181C; 
            font-family: Arial, sans-serif; 
            display: flex; 
            justify-content: center; 
            align-items: center; 
            height: 100vh; 
            margin: 0; 
        }
        .login-card { 
            background-color: #f4f6f9; 
            padding: 30px; 
            border-radius: 8px; 
            border: 1px solid #9BA5C9; 
            width: 340px; 
            box-shadow: 0 4px 15px rgba(0,0,0,0.1); 
        }
        h2 { 
            color: #17181C; 
            text-align: center; 
            margin-bottom: 5px; 
        }
        .welcome-text {
            text-align: center;
            font-size: 13px;
            color: #555;
            margin-bottom: 20px;
        }
        label { 
            display: block; 
            margin-bottom: 8px; 
            font-size: 14px; 
            color: #17181C; 
        }
        input { 
            width: 100%; 
            padding: 10px; 
            margin-bottom: 15px; 
            background-color: #FFFFFF; 
            border: 1px solid #9BA5C9; 
            border-radius: 4px; 
            box-sizing: border-box; 
            color: #17181C; 
        }
        input:focus { 
            border-color: #FA4753; 
            outline: none; 
        }
        button { 
            width: 100%; 
            padding: 10px; 
            background-color: #FA4753; 
            color: #FFFFFF; 
            border: none; 
            border-radius: 4px; 
            font-weight: bold; 
            cursor: pointer; 
        }
        button:hover { 
            background-color: #d93d47; 
        }
        .error-msg {
            color: #FA4753;
            font-size: 13px;
            text-align: center;
            margin-bottom: 15px;
            font-weight: bold;
        }
        .register-link {
            text-align: center;
            margin-top: 15px;
            font-size: 13px;
        }
        .register-link a {
            color: #FA4753;
            text-decoration: none;
            font-weight: bold;
        }
        .register-link a:hover {
            text-decoration: underline;
        }
    </style>
</head>
<body>

    <div class="login-card">
        <h2>Task Vault</h2>
        <div class="welcome-text">Welcome to your secure workspace. Sign in to manage and protect your tasks.</div>
        
        <!-- Display error message if login fails -->
        <?php if (!empty($error_message)) { echo '<div class="error-msg">' . e($error_message) . '</div>'; } ?>

        <!-- Login form (CSRF protected) -->
        <form id="loginForm" action="index.php" method="POST">
            <?php echo csrf_field(); ?>
            <label for="username">Username:</label>
            <input type="text" id="username" name="username" placeholder="Enter your username" maxlength="50" autocomplete="username">
            
            <label for="password">Password:</label>
            <input type="password" id="password" name="password" placeholder="Enter your password" autocomplete="current-password">
            
            <button type="submit">Sign In</button>
        </form>

        <div class="register-link">
            Don't have an account? <a href="register.php">Create an account</a>
        </div>
    </div>

    <script nonce="<?php echo e($csp_nonce); ?>">
        // Client-side validation (the server validates again)
        document.getElementById('loginForm').addEventListener('submit', function (event) {
            const user = document.getElementById('username').value.trim();
            const pass = document.getElementById('password').value.trim();

            if (user === "" || pass === "") {
                alert("Security Warning: Please do not leave login fields empty!");
                event.preventDefault();
            }
        });
    </script>
</body>
</html>
