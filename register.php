<?php
// Registration page: always creates accounts with the 'user' role
require_once __DIR__ . '/bootstrap.php';

$error_message = "";
$success_message = "";

if ($_SERVER["REQUEST_METHOD"] === "POST") {
    $username = trim((string)($_POST['username'] ?? ''));
    $password = (string)($_POST['password'] ?? ''); // Passwords are never trimmed

    if (!csrf_valid()) {
        $error_message = "Invalid request. Please reload the page and try again.";
    } elseif ($username === '' || $password === '') {
        $error_message = "Please fill in all fields.";
    } elseif (!preg_match('/^[A-Za-z0-9_.-]{3,50}$/', $username)) {
        $error_message = "Username must be 3-50 characters: letters, numbers, dot, dash or underscore.";
    } elseif (strlen($password) < 8) {
        $error_message = "Password must be at least 8 characters.";
    } elseif (strlen($password) > 72) {
        $error_message = "Password must be at most 72 characters.";
    } else {
        try {
            // Hash the password and insert with a fixed 'user' role (unique key enforces unique usernames)
            $hash = password_hash($password, PASSWORD_DEFAULT);
            $stmt = $pdo->prepare("INSERT INTO users (username, password, role) VALUES (:username, :password, 'user')");
            $stmt->execute(['username' => $username, 'password' => $hash]);
            $success_message = "Account created successfully! You can now sign in.";
        } catch (PDOException $e) {
            if ($e->getCode() === '23000') { // Duplicate username
                $error_message = "Username already exists! Please choose another.";
            } else {
                error_log('Register error: ' . $e->getMessage());
                $error_message = "A server error occurred. Please try again later.";
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Task Vault - Register</title>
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
        .success-msg {
            color: #28a745;
            font-size: 13px;
            text-align: center;
            margin-bottom: 15px;
            font-weight: bold;
        }
        .login-link {
            text-align: center;
            margin-top: 15px;
            font-size: 13px;
        }
        .login-link a {
            color: #FA4753;
            text-decoration: none;
            font-weight: bold;
        }
        .login-link a:hover {
            text-decoration: underline;
        }
    </style>
</head>
<body>

    <div class="login-card">
        <h2>Create Account</h2>
        <div class="welcome-text">Welcome to Task Vault! Register a new user account.</div>
        
        <!-- Display error or success message -->
        <?php if (!empty($error_message)) { echo '<div class="error-msg">' . e($error_message) . '</div>'; } ?>
        <?php if (!empty($success_message)) { echo '<div class="success-msg">' . e($success_message) . '</div>'; } ?>

        <!-- Registration form (CSRF protected) -->
        <form id="registerForm" action="register.php" method="POST">
            <?php echo csrf_field(); ?>
            <label for="username">Choose Username:</label>
            <input type="text" id="username" name="username" placeholder="Enter new username" maxlength="50" autocomplete="username">
            
            <label for="password">Choose Password:</label>
            <input type="password" id="password" name="password" placeholder="Enter new password" maxlength="72" autocomplete="new-password">
            
            <button type="submit">Sign Up</button>
        </form>

        <div class="login-link">
            Already have an account? <a href="index.php">Sign In</a>
        </div>
    </div>

    <script nonce="<?php echo e($csp_nonce); ?>">
        // Client-side validation (the server validates again)
        document.getElementById('registerForm').addEventListener('submit', function (event) {
            const user = document.getElementById('username').value.trim();
            const pass = document.getElementById('password').value.trim();

            if (user === "" || pass === "") {
                alert("Security Warning: Please do not leave registration fields empty!");
                event.preventDefault();
            }
        });
    </script>
</body>
</html>
