# Task Vault — Security Refactoring Case Study

A small task-management web app (PHP + MariaDB/MySQL) with two roles, `user` and `admin`.
I first built it as a learning project to understand how the browser, session, API and database interact. I then refactored it with a security-first mindset, applying common secure-coding practices directly in the code instead of only reading about them.

> **Scope:** this repository is a portfolio / case study. It is not intended as a production-ready or publicly deployable application. See [Known Limitations](#known-limitations).

## Tech Stack

- **Backend:** PHP (PDO)
- **Database:** MariaDB / MySQL
- **Frontend:** HTML, CSS, vanilla JavaScript (no frameworks)
- **Tested with:** PHP 8.3, MariaDB 10.11

## Application Features

- Registration and login
- Create, edit and delete tasks
- Two roles: a `user` sees and manages only their own tasks; an `admin` sees all tasks with an Owner column
- JSON endpoint for tasks (`api_tasks.php`, also reachable as `dashboard.php?api=tasks`)

## What Changed: Before → After

| Area | Original version | Refactored version |
|---|---|---|
| Passwords | Stored and compared as plain text | `password_hash()` (`PASSWORD_DEFAULT`) on register, `password_verify()` on login |
| Task deletion | `GET` link (`?delete=ID`), no token | `POST` form with per-session CSRF token |
| Role checks | Role cached in the session only | Role re-read from the database on every request |
| Error handling | Exception messages shown to users | Logged server-side, generic message shown |
| Output | Some messages echoed unescaped | All output passes through `htmlspecialchars` |
| Input validation | Mostly empty checks | Whitelists and length/format checks (see below) |
| Task IDs | Sequential `AUTO_INCREMENT` | Random 10-digit `BIGINT UNSIGNED` with collision retry |
| Sessions | Default cookie settings, no timeout | Hardened cookie flags, strict mode, 30-minute idle timeout |
| Logout | Session destroyed | Session destroyed and cookie expired |
| Registration | Check-then-insert | Insert with unique key (no race condition) |
| Inline JS | Inline `onclick` / `onsubmit` handlers | Event listeners plus a nonce-based Content-Security-Policy |

## Security Hardening & Architecture

### Request flow

```
Request
  └─ bootstrap.php   session config → security headers → DB connection
       └─ authenticate()   session valid? idle timeout? user still exists? role from DB
            └─ csrf_valid()   (POST only) token matches session token?
                 └─ validation   whitelist / length / format checks
                      └─ prepared statement   ownership enforced in the WHERE clause
```

### Session management & authorization

- Session cookie: `HttpOnly`, `SameSite=Strict`, `Secure` when served over HTTPS; `session.use_strict_mode` and `use_only_cookies` enabled.
- `session_regenerate_id(true)` after a successful login (session fixation).
- Server-side idle timeout of 30 minutes.
- Logout clears session data, destroys the session and expires the cookie.
- `authenticate()` re-checks the user in the database on every request, so deleted accounts lose access and the role always comes from the database, never from client-controlled data.
- Registration always creates the `user` role (hard-coded in the query). The admin account is created outside the app, directly in the database.
- Authorization is enforced in the backend queries, not only in the UI:
  `DELETE/UPDATE ... WHERE id = :id AND user_id = :uid` for regular users; admins operate on any task.

### Authentication

- Passwords are hashed with `password_hash()` and verified with `password_verify()`.
- Unknown usernames are verified against a dummy hash to keep response timing similar and avoid trivially revealing which usernames exist.
- Login always returns the same generic message for wrong username or wrong password.

### CSRF protection

- State-changing actions (add, edit, delete) were moved from `GET` links to `POST` forms.
- Each form carries a random token stored in the session, verified server-side with `hash_equals()`.
- `SameSite=Strict` on the session cookie adds a second layer.

### Input validation & output encoding

- **SQL injection:** every query that takes input uses PDO prepared statements, with `ATTR_EMULATE_PREPARES = false` (real server-side prepares). The only unprepared query is a static admin listing with no user input.
- **XSS:** all dynamic output goes through `htmlspecialchars` (`ENT_QUOTES`, UTF-8). Edit-modal values are passed through `data-*` attributes instead of inline JavaScript strings.
- **Content-Security-Policy:** `script-src` uses a per-request nonce; plus `frame-ancestors 'none'`, `form-action 'self'`, `base-uri 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.
- **Validation rules:**
  - username: 3–50 characters, `[A-Za-z0-9_.-]`
  - password: 8–72 characters (bcrypt limit), not trimmed
  - task name ≤ 255 chars, category ≤ 100 chars, valid UTF-8
  - priority: whitelist (`HIGH`, `MEDIUM`)
  - task ID: digits only, length-limited
- Database errors are written to `error_log`; users only see a generic message.

### API endpoint hardening

- `api_tasks.php` (and `dashboard.php?api=tasks`) return JSON only.
- No valid session returns `401` with a JSON error instead of data.
- Data is scoped by role: a regular user receives only their own tasks, an admin receives all tasks with owner names.
- Server errors return a generic `500` JSON message.

### Database design

- `tasks.id` is a random numeric `BIGINT UNSIGNED` (10 digits) generated with `random_int()`; a duplicate-key error (1062) triggers a retry with a new ID. Random IDs make guessing harder but are **not** an access-control mechanism; ownership checks still apply to every request.
- `tasks.user_id` has a foreign key to `users` with `ON DELETE CASCADE`.
- `role` and `priority` are `ENUM` columns.

## Project Structure

```
.
├── bootstrap.php       # Session config, security headers, CSRF/auth helpers
├── db.php              # PDO connection (env overrides: TV_DB_HOST/NAME/USER/PASS)
├── index.php           # Login
├── register.php        # Registration (role is always "user")
├── dashboard.php       # Task UI + add/edit/delete handlers + ?api=tasks
├── api_tasks.php       # JSON API
├── logout.php          # Logout
└── database/
    └── schema.sql      # Table definitions (no data)
```

## Running Locally (for review)

1. Create the schema: `mysql -u root -p < database/schema.sql`
2. Generate a password hash and create an admin account (no default credentials are shipped):
   ```
   php -r "echo password_hash('YOUR_PASSWORD', PASSWORD_DEFAULT);"
   ```
   ```sql
   USE task_vault_db;
   INSERT INTO users (username, password, role) VALUES ('admin', '<PASTE_HASH_HERE>', 'admin');
   ```
3. Set DB credentials through environment variables or edit `db.php` locally (do not commit them).
4. Start the built-in server from the project root: `php -S localhost:8000`

## Verification Performed

Checked manually with scripted HTTP requests against a local instance:

- Login with wrong password and with a SQL-injection string is rejected
- POST without a CSRF token is rejected
- A regular user cannot edit or delete another user's task
- `GET ?delete=ID` no longer deletes anything
- `<script>` in a task name is rendered as inert text
- Invalid priority values are rejected
- After logout, the API returns `401`
- Regular users see only their own tasks; admins see all tasks with owners

This is not a formal penetration test and there is no automated test suite.

## Known Limitations

- No login rate limiting or account lockout (brute force is not mitigated).
- No HTTPS enforcement or HSTS; the `Secure` cookie flag only applies when the site is served over HTTPS.
- CSP still allows inline styles (`style-src 'unsafe-inline'`) to preserve the original layout.
- Default DB credentials (`root`, empty password) are for local learning only; a dedicated least-privilege DB user should be used elsewhere.
- No password reset, email verification or audit logging.
- The dashboard renders the task table server-side; the JSON endpoint exists but the page does not consume it.
- PHP and HTML are intentionally kept in the same files for readability; a larger project would separate them.
