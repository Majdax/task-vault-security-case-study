<?php
// Dashboard: task management with role-based access control
require_once __DIR__ . '/bootstrap.php';

$api_mode = (isset($_GET['api']) && $_GET['api'] === 'tasks');

if ($api_mode) {
    require_login_api($pdo);
} else {
    require_login($pdo);
}

// Handle Logout (kept for compatibility; the Logout button uses logout.php)
if (isset($_GET['action']) && $_GET['action'] === 'logout') {
    destroy_session();
    header("Location: index.php");
    exit();
}

// Background JSON endpoint (used without UI visibility)
if ($api_mode) {
    try {
        $tasks_json = fetch_tasks($pdo);
        json_out([
            'status' => 'success',
            'user'   => $_SESSION['username'],
            'role'   => $_SESSION['role'],
            'count'  => count($tasks_json),
            'data'   => $tasks_json
        ]);
    } catch (PDOException $e) {
        error_log('Dashboard API error: ' . $e->getMessage());
        json_out(['status' => 'error', 'message' => 'A server error occurred.'], 500);
    }
}

$error = "";
$allowed_priorities = ['HIGH', 'MEDIUM'];

// Character length of a UTF-8 string (works even if the mbstring extension is missing)
function text_len(string $s): int
{
    return function_exists('mb_strlen') ? mb_strlen($s, 'UTF-8') : (int)preg_match_all('/./us', $s);
}

// Validate common task fields; returns an error message or null
function validate_task_fields(string $name, string $cat, string $pri, array $allowed): ?string
{
    if ($name === '' || $cat === '') {
        return "Please enter both task name and category!";
    }
    if (!preg_match('//u', $name) || !preg_match('//u', $cat)) {
        return "Invalid characters in input.";
    }
    if (text_len($name) > 255) {
        return "Task name must be at most 255 characters.";
    }
    if (text_len($cat) > 100) {
        return "Category must be at most 100 characters.";
    }
    if (!in_array($pri, $allowed, true)) {
        return "Invalid priority value.";
    }
    return null;
}

// Validate a task ID coming from the client (digits only, fits BIGINT UNSIGNED)
function valid_task_id($id): bool
{
    return is_string($id) && ctype_digit($id) && strlen($id) <= 19;
}

if ($_SERVER["REQUEST_METHOD"] === "POST") {
    $action = (string)($_POST['action'] ?? '');

    if (!csrf_valid()) {
        $error = "Invalid request. Please reload the page and try again.";
    } elseif ($action === 'add') {
        // Handle Add Task (always owned by the current user)
        $task_name = trim((string)($_POST['task_name'] ?? ''));
        $category = trim((string)($_POST['category'] ?? ''));
        $priority = (string)($_POST['priority'] ?? '');

        $error = validate_task_fields($task_name, $category, $priority, $allowed_priorities) ?? "";
        if ($error === "") {
            try {
                $inserted = false;
                // Retry with a new random ID if a collision occurs
                for ($attempt = 0; $attempt < 10 && !$inserted; $attempt++) {
                    try {
                        $stmt = $pdo->prepare("INSERT INTO tasks (id, task_name, category, priority, user_id) VALUES (:id, :name, :cat, :pri, :uid)");
                        $stmt->execute([
                            'id'   => random_task_id(),
                            'name' => $task_name,
                            'cat'  => $category,
                            'pri'  => $priority,
                            'uid'  => $_SESSION['user_id']
                        ]);
                        $inserted = true;
                    } catch (PDOException $e) {
                        // Only duplicate-key errors (1062) are retried
                        if (!isset($e->errorInfo[1]) || (int)$e->errorInfo[1] !== 1062) {
                            throw $e;
                        }
                    }
                }
                if (!$inserted) {
                    $error = "Could not generate a unique task ID. Please try again.";
                } else {
                    header("Location: dashboard.php");
                    exit();
                }
            } catch (PDOException $e) {
                error_log('Add task error: ' . $e->getMessage());
                $error = "Error adding task.";
            }
        }
    } elseif ($action === 'delete') {
        // Handle Delete Task (POST + CSRF; admin: any task, user: own tasks only)
        $task_id = $_POST['task_id'] ?? '';
        if (!valid_task_id($task_id)) {
            $error = "Invalid task ID.";
        } else {
            try {
                if (is_admin()) {
                    $stmt = $pdo->prepare("DELETE FROM tasks WHERE id = :id");
                    $stmt->execute(['id' => $task_id]);
                } else {
                    $stmt = $pdo->prepare("DELETE FROM tasks WHERE id = :id AND user_id = :uid");
                    $stmt->execute(['id' => $task_id, 'uid' => $_SESSION['user_id']]);
                }
                header("Location: dashboard.php");
                exit();
            } catch (PDOException $e) {
                error_log('Delete task error: ' . $e->getMessage());
                $error = "Error deleting task.";
            }
        }
    } elseif ($action === 'edit') {
        // Handle Edit Task (admin: any task, user: own tasks only)
        $task_id = $_POST['task_id'] ?? '';
        $task_name = trim((string)($_POST['edit_task_name'] ?? ''));
        $category = trim((string)($_POST['edit_task_cat'] ?? ''));
        $priority = (string)($_POST['edit_task_priority'] ?? '');

        if (!valid_task_id($task_id)) {
            $error = "Invalid task ID.";
        } else {
            $error = validate_task_fields($task_name, $category, $priority, $allowed_priorities) ?? "";
            if ($error === "") {
                try {
                    if (is_admin()) {
                        $stmt = $pdo->prepare("UPDATE tasks SET task_name = :name, category = :cat, priority = :pri WHERE id = :id");
                        $stmt->execute([
                            'name' => $task_name,
                            'cat'  => $category,
                            'pri'  => $priority,
                            'id'   => $task_id
                        ]);
                    } else {
                        $stmt = $pdo->prepare("UPDATE tasks SET task_name = :name, category = :cat, priority = :pri WHERE id = :id AND user_id = :uid");
                        $stmt->execute([
                            'name' => $task_name,
                            'cat'  => $category,
                            'pri'  => $priority,
                            'id'   => $task_id,
                            'uid'  => $_SESSION['user_id']
                        ]);
                    }
                    header("Location: dashboard.php");
                    exit();
                } catch (PDOException $e) {
                    error_log('Edit task error: ' . $e->getMessage());
                    $error = "Error updating task.";
                }
            }
        }
    }
}

// Fetch tasks based on user role
try {
    $tasks = fetch_tasks($pdo);
} catch (PDOException $e) {
    error_log('Fetch tasks error: ' . $e->getMessage());
    $tasks = [];
    $error = "Could not fetch tasks.";
}
$admin = is_admin();
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Task Vault - Dashboard</title>
    <style>
        body { 
            background-color: #FFFFFF; 
            color: #17181C; 
            font-family: Arial, sans-serif; 
            margin: 0; 
            padding: 20px; 
        }
        .header { 
            display: flex; 
            justify-content: space-between; 
            align-items: center; 
            background-color: #f4f6f9; 
            padding: 15px 30px; 
            border-radius: 8px; 
            border: 1px solid #9BA5C9; 
            box-shadow: 0 4px 10px rgba(0,0,0,0.05); 
        }
        .header h2 { 
            color: #17181C; 
            margin: 0; 
        }
        .logout-btn { 
            background-color: #FA4753; 
            color: #FFFFFF; 
            border: none; 
            padding: 8px 15px; 
            border-radius: 4px; 
            font-weight: bold; 
            cursor: pointer; 
            text-decoration: none; 
        }
        .logout-btn:hover { 
            background-color: #d93d47; 
        }
        .container { 
            margin-top: 30px; 
        }
        .card { 
            background-color: #f4f6f9; 
            padding: 20px; 
            border-radius: 8px; 
            border: 1px solid #9BA5C9; 
            margin-bottom: 20px; 
            box-shadow: 0 4px 10px rgba(0,0,0,0.05); 
        }
        .card h3 { 
            color: #17181C; 
            margin-top: 0; 
        }
        table { 
            width: 100%; 
            border-collapse: collapse; 
            margin-top: 15px; 
            background-color: #FFFFFF; 
            border-radius: 6px; 
            overflow: hidden; 
        }
        th, td { 
            padding: 12px; 
            text-align: left; 
            border-bottom: 1px solid #e1e4e8; 
            color: #17181C; 
        }
        th { 
            background-color: #eaeef2;
            color: #17181C; 
        }
        .badge-high { 
            background-color: #FA4753; 
            color: #FFFFFF; 
            padding: 4px 8px; 
            border-radius: 4px; 
            font-size: 12px; 
            font-weight: bold; 
        }
        .badge-medium { 
            background-color: #9BA5C9; 
            color: #17181C; 
            padding: 4px 8px; 
            border-radius: 4px; 
            font-size: 12px; 
            font-weight: bold; 
        }
        .form-group { 
            margin-top: 20px; 
            display: flex; 
            gap: 10px; 
        }
        input, select { 
            padding: 8px; 
            background-color: #FFFFFF; 
            border: 1px solid #9BA5C9; 
            color: #17181C; 
            border-radius: 4px; 
            flex: 1; 
        }
        button.add-btn { 
            background-color: #9BA5C9; 
            color: #17181C; 
            border: none; 
            padding: 8px 15px; 
            border-radius: 4px; 
            font-weight: bold; 
            cursor: pointer; 
        }
        button.add-btn:hover { 
            background-color: #8591b8; 
        }
        .action-btn-delete { 
            background-color: #FA4753; 
            color: #FFFFFF; 
            border: none; 
            padding: 5px 10px; 
            border-radius: 4px; 
            cursor: pointer; 
            font-size: 12px; 
            text-decoration: none;
            display: inline-block;
            margin-right: 5px; 
        }
        .action-btn-delete:hover { 
            background-color: #d93d47; 
        }
        .action-btn-edit { 
            background-color: #9BA5C9; 
            color: #17181C; 
            border: none; 
            padding: 5px 10px; 
            border-radius: 4px; 
            cursor: pointer; 
            font-size: 12px; 
        }
        .action-btn-edit:hover { 
            background-color: #8591b8; 
        }

        /* Professional Modal Overlay Styling */
        .modal-overlay {
            display: none;
            position: fixed;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            background-color: rgba(0, 0, 0, 0.5);
            justify-content: center;
            align-items: center;
        }
        .modal-content {
            background-color: #FFFFFF;
            padding: 25px;
            border-radius: 8px;
            border: 1px solid #9BA5C9;
            width: 350px;
            box-shadow: 0 4px 20px rgba(0,0,0,0.15);
        }
        .modal-content h3 {
            margin-top: 0;
            color: #17181C;
        }
        .modal-actions {
            display: flex;
            gap: 10px;
            margin-top: 15px;
        }
        .modal-save-btn {
            background-color: #9BA5C9;
            color: #17181C;
            border: none;
            padding: 8px 15px;
            border-radius: 4px;
            font-weight: bold;
            cursor: pointer;
            flex: 1;
        }
        .modal-save-btn:hover {
            background-color: #8591b8;
        }
        .modal-cancel-btn {
            background-color: #FA4753;
            color: #FFFFFF;
            border: none;
            padding: 8px 15px;
            border-radius: 4px;
            font-weight: bold;
            cursor: pointer;
            flex: 1;
        }
        .modal-cancel-btn:hover {
            background-color: #d93d47;
        }
        .error-banner {
            background-color: #FA4753;
            color: #fff;
            padding: 10px;
            border-radius: 4px;
            margin-bottom: 15px;
            text-align: center;
            font-weight: bold;
        }
        /* Inline form wrapper so the Delete button keeps its original look */
        form.inline-form { display: inline; margin: 0; }
        button.action-btn-delete { border: none; }
    </style>
</head>
<body>

    <div class="header">
        <h2>Task Vault - Dashboard</h2>
        <a href="logout.php" class="logout-btn">Logout</a>
    </div>

    <div class="container">
        <?php if (!empty($error)) { echo '<div class="error-banner">' . e($error) . '</div>'; } ?>

        <div class="card">
            <h3>Welcome, <?php echo e($_SESSION['username']); ?>! 
                <?php if ($admin): ?>
                    <span style="font-size: 12px; background: #FA4753; color: white; padding: 2px 6px; border-radius: 3px;">ADMIN</span>
                <?php endif; ?>
            </h3>
            <p>Manage your active security assessment tasks below:</p>
            
            <!-- Tasks Management Table -->
            <table id="taskTable">
                <thead>
                    <tr>
                        <th>Task ID</th>
                        <?php if ($admin): ?>
                            <th>Owner</th>
                        <?php endif; ?>
                        <th>Task Name</th>
                        <th>Category</th>
                        <th>Priority</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody>
                    <?php if (count($tasks) > 0): ?>
                        <?php foreach ($tasks as $task): ?>
                            <tr>
                                <td>#<?php echo e($task['id']); ?></td>
                                <?php if ($admin): ?>
                                    <td><strong><?php echo e($task['owner_name'] ?? 'Unknown'); ?></strong></td>
                                <?php endif; ?>
                                <td><?php echo e($task['task_name']); ?></td>
                                <td><?php echo e($task['category']); ?></td>
                                <td>
                                    <?php if ($task['priority'] === 'HIGH'): ?>
                                        <span class="badge-high">HIGH</span>
                                    <?php else: ?>
                                        <span class="badge-medium">MEDIUM</span>
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <button type="button" class="action-btn-edit"
                                        data-id="<?php echo e($task['id']); ?>"
                                        data-name="<?php echo e($task['task_name']); ?>"
                                        data-cat="<?php echo e($task['category']); ?>"
                                        data-priority="<?php echo e($task['priority']); ?>">Edit</button>
                                    <form action="dashboard.php" method="POST" class="inline-form delete-form">
                                        <?php echo csrf_field(); ?>
                                        <input type="hidden" name="action" value="delete">
                                        <input type="hidden" name="task_id" value="<?php echo e($task['id']); ?>">
                                        <button type="submit" class="action-btn-delete">Delete</button>
                                    </form>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    <?php else: ?>
                        <tr>
                            <td colspan="<?php echo $admin ? '6' : '5'; ?>" style="text-align: center;">No tasks found. Add a new task below!</td>
                        </tr>
                    <?php endif; ?>
                </tbody>
            </table>

            <!-- Add New Task Form -->
            <form id="addTaskForm" action="dashboard.php" method="POST" class="form-group">
                <?php echo csrf_field(); ?>
                <input type="hidden" name="action" value="add">
                <input type="text" id="taskName" name="task_name" placeholder="New Task Name..." maxlength="255">
                <input type="text" id="taskCat" name="category" placeholder="Category..." maxlength="100">
                <select id="taskPriority" name="priority">
                    <option value="HIGH">HIGH</option>
                    <option value="MEDIUM">MEDIUM</option>
                </select>
                <button type="submit" class="add-btn">Add Task</button>
            </form>
        </div>
    </div>

    <!-- Professional Edit Modal -->
    <div id="editModal" class="modal-overlay">
        <div class="modal-content">
            <h3>Edit Task</h3>
            <form action="dashboard.php" method="POST">
                <?php echo csrf_field(); ?>
                <input type="hidden" name="action" value="edit">
                <input type="hidden" id="editTaskId" name="task_id">
                
                <label for="editTaskName" style="display:block; margin-bottom:5px; font-size:14px;">Task Name:</label>
                <input type="text" id="editTaskName" name="edit_task_name" style="width:100%; margin-bottom:15px; box-sizing:border-box;" maxlength="255" required>
                
                <label for="editTaskCat" style="display:block; margin-bottom:5px; font-size:14px;">Category:</label>
                <input type="text" id="editTaskCat" name="edit_task_cat" style="width:100%; margin-bottom:15px; box-sizing:border-box;" maxlength="100" required>
                
                <label for="editTaskPriority" style="display:block; margin-bottom:5px; font-size:14px;">Priority:</label>
                <select id="editTaskPriority" name="edit_task_priority" style="width:100%; box-sizing:border-box;">
                    <option value="HIGH">HIGH</option>
                    <option value="MEDIUM">MEDIUM</option>
                </select>
                
                <div class="modal-actions">
                    <button type="submit" class="modal-save-btn">Save Changes</button>
                    <button type="button" class="modal-cancel-btn" id="cancelEditBtn">Cancel</button>
                </div>
            </form>
        </div>
    </div>

    <script nonce="<?php echo e($csp_nonce); ?>">
        // Client-side validation for adding tasks (the server validates again)
        document.getElementById('addTaskForm').addEventListener('submit', function (event) {
            const name = document.getElementById('taskName').value.trim();
            const cat = document.getElementById('taskCat').value.trim();

            if (name === "" || cat === "") {
                alert("Please enter both task name and category!");
                event.preventDefault();
            }
        });

        // Open edit modal and populate fields from data attributes
        function openEditModal(id, name, cat, priority) {
            document.getElementById('editTaskId').value = id;
            document.getElementById('editTaskName').value = name;
            document.getElementById('editTaskCat').value = cat;
            document.getElementById('editTaskPriority').value = priority;

            document.getElementById('editModal').style.display = 'flex';
        }

        // Close edit modal
        function closeEditModal() {
            document.getElementById('editModal').style.display = 'none';
        }

        document.querySelectorAll('.action-btn-edit').forEach(function (btn) {
            btn.addEventListener('click', function () {
                openEditModal(btn.dataset.id, btn.dataset.name, btn.dataset.cat, btn.dataset.priority);
            });
        });

        document.getElementById('cancelEditBtn').addEventListener('click', closeEditModal);

        // Confirm before deleting a task
        document.querySelectorAll('.delete-form').forEach(function (form) {
            form.addEventListener('submit', function (event) {
                if (!confirm('Are you sure you want to delete this task?')) {
                    event.preventDefault();
                }
            });
        });
    </script>
</body>
</html>
