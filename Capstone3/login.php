<?php
// Set session name BEFORE including config.php (which includes security.php)
session_name('manager_session');
// Configure secure session settings before starting
require_once 'security.php';
configureSecureSession();
session_start();
require_once 'config.php';

// Include error modal functions
require_once 'includes/error_modal.php';

$error = '';
$username = '';
$role = 'manager';

// Redirect if already logged in
if (isLoggedIn()) {
    if (isManager()) {
        redirect('dashboard.php');
    } else {
        redirect('supplier_dashboard.php');
    }
}

// Process login form
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Verify CSRF token
    if (!isset($_POST['csrf_token']) || !verifyCSRFToken($_POST['csrf_token'])) {
        $error = "Security validation failed. Please try again.";
    } else {
        $username = sanitizeInput($_POST['username'] ?? '', 'string');
        $password = $_POST['password'] ?? '';
        $role = 'manager';
        
        if (empty($username) || empty($password)) {
            $error = "Please enter both username and password";
        } else {
            // Rate limiting check
            $rateLimitCheck = checkRateLimit($username . '_manager');
            if (!$rateLimitCheck['allowed']) {
                $error = $rateLimitCheck['message'];
            } else {
                try {
                    // Check if login is with email or username
                    $isEmail = validateEmail($username);
                    
                    if ($isEmail) {
                        $stmt = $pdo->prepare("SELECT * FROM users WHERE email = ? AND role = ? LIMIT 1");
                    } else {
                        $stmt = $pdo->prepare("SELECT * FROM users WHERE username = ? AND role = ? LIMIT 1");
                    }
                    
                    $stmt->execute([$username, $role]);
                    $user = $stmt->fetch();
                    
                    if ($user && password_verify($password, $user['password'])) {
                        // Login successful - reset rate limit
                        resetRateLimit($username . '_manager');
                        
                        // Regenerate session ID to prevent session fixation
                        regenerateSessionId();
                        
                        // Set session variables
                        $_SESSION['user_id'] = $user['id'];
                        $_SESSION['username'] = $user['username'];
                        $_SESSION['role'] = $user['role'];
                        $_SESSION['login_time'] = time();
                        
                        // Log the login activity
                        try {
                            $stmt = $pdo->prepare("INSERT INTO system_access_logs (user_id, activity) VALUES (?, ?)");
                            $stmt->execute([$_SESSION['user_id'], "Manager logged in"]);
                            logSecurityEvent("Manager login successful", "User ID: " . $_SESSION['user_id']);
                            
                            // Set last_activity to current time
                            $stmt = $pdo->prepare("UPDATE users SET last_activity = NOW() WHERE id = ?");
                            $stmt->execute([$_SESSION['user_id']]);
                        } catch (PDOException $e) {
                            error_log("Failed to log login activity: " . $e->getMessage());
                        }
                        
                        // Redirect based on role
                        redirect('dashboard.php');
                    } else {
                        $error = "Invalid username/email or password";
                        logSecurityEvent("Failed login attempt", "Username/Email: " . $username);
                    }
                } catch (PDOException $e) {
                    $error = handleError($e->getMessage());
                    error_log("Login database error: " . $e->getMessage());
                }
            }
        }
    }
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Manager Login - Warehouse Management System</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0-alpha1/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.1/font/bootstrap-icons.css">
    <link rel="stylesheet" href="css/login.css">
    <style>
        :root { --midnight-express: #0b2239; --midnight-contrast: #ffffff; }

        /* Header area: solid midnight express background */
        .login-container .text-center.mb-4 {
            background-color: var(--midnight-express);
            color: var(--midnight-contrast);
            padding: 1.25rem 1rem;
            border-top-left-radius: 0.5rem;
            border-top-right-radius: 0.5rem;
            margin-bottom: 1rem;
        }

        .login-container .text-center.mb-4 .bi {
            color: var(--midnight-contrast);
        }

        .login-container .text-center.mb-4 .text-muted {
            color: rgba(255,255,255,0.85) !important;
        }
    </style>
</head>
<body style="background: #1a1a2e !important; min-height: 100vh;">
<style>
    /* Solid midnight-express styling for the login area */
    :root { --midnight-express: #0b2239; --midnight-contrast: #ffffff; }

    /* Apply gradient background to the entire login container */
    .login-container {
        background: linear-gradient(135deg, var(--midnight-express) 0%, #1a3a5c 50%, var(--midnight-express) 100%) !important;
        color: var(--midnight-contrast) !important;
        padding: 1rem;
        border-radius: 0.5rem;
        box-shadow: 0 8px 32px rgba(11, 34, 57, 0.3);
    }

    /* Make inner card transparent so the container color shows through */
    .login-container .card {
        background-color: transparent !important;
        color: var(--midnight-contrast) !important;
        border: none !important;
        box-shadow: none !important;
    }

    /* Ensure header text and icon are white */
    .login-container .header-block h2,
    .login-container .header-block p,
    .login-container .header-block .bi {
        color: var(--midnight-contrast) !important;
    }

    /* Inputs: transparent background but white text and light borders */
    .login-container .form-control,
    .login-container .form-select {
        background-color: transparent !important;
        color: var(--midnight-contrast) !important;
        border: 1px solid rgba(255,255,255,0.12) !important;
    }

    .login-container .input-group-text {
        background: transparent !important;
        color: var(--midnight-contrast) !important;
        border: 1px solid rgba(255,255,255,0.12) !important;
    }

    /* Buttons: keep Bootstrap primary but ensure contrast */
    .login-container .btn-primary {
        background-color: #0d6efd !important;
        color: #fff !important;
        border: 1px solid #0d6efd !important;
    }

    .login-container a { color: var(--midnight-contrast) !important; }
    .register-block { background-color: var(--midnight-express) !important; }
    
    /* Animations and Transitions */
    @keyframes fadeInUp {
        from {
            opacity: 0;
            transform: translateY(30px);
        }
        to {
            opacity: 1;
            transform: translateY(0);
        }
    }
    
    @keyframes fadeIn {
        from {
            opacity: 0;
        }
        to {
            opacity: 1;
        }
    }
    
    @keyframes slideIn {
        from {
            opacity: 0;
            transform: translateX(-20px);
        }
        to {
            opacity: 1;
            transform: translateX(0);
        }
    }
    
    .login-container {
        animation: fadeInUp 0.6s ease-out;
    }
    
    .login-container .text-center.mb-4 {
        animation: fadeIn 0.8s ease-out;
    }
    
    .login-container .card {
        animation: fadeInUp 0.6s ease-out 0.2s both;
    }
    
    .login-container .form-control,
    .login-container .input-group-text,
    .login-container .form-label {
        transition: all 0.3s ease;
    }
    
    .login-container .form-control:focus {
        transform: scale(1.02);
        box-shadow: 0 0 0 0.2rem rgba(13, 110, 253, 0.25) !important;
    }
    
    .login-container .btn-primary {
        transition: all 0.3s ease;
        position: relative;
        overflow: hidden;
    }
    
    .login-container .btn-primary:hover {
        transform: translateY(-2px);
        box-shadow: 0 6px 20px rgba(13, 110, 253, 0.4) !important;
    }
    
    .login-container .btn-primary:active {
        transform: translateY(0);
    }
    
    .login-container .input-group-text {
        transition: all 0.3s ease;
    }
    
    .login-container .form-control:focus + .input-group-text,
    .login-container .input-group:focus-within .input-group-text {
        border-color: rgba(13, 110, 253, 0.5) !important;
    }
    
    .login-container a {
        transition: all 0.3s ease;
    }
    
    .login-container a:hover {
        transform: translateX(3px);
        text-decoration: underline !important;
    }
    
    #togglePassword {
        transition: all 0.3s ease;
    }
    
    #togglePassword:hover {
        transform: scale(1.1);
    }
    
    .text-center.mb-4 .bi {
        animation: fadeIn 1s ease-out 0.3s both;
    }
    
    .text-center.mb-4 h2 {
        animation: slideIn 0.8s ease-out 0.4s both;
    }
    
    .text-center.mb-4 p {
        animation: fadeIn 0.8s ease-out 0.5s both;
    }
</style>
    <div class="container">
        <div class="row justify-content-center">
            <div class="col-md-6 col-lg-5">
                <div class="login-container">
                    <div class="text-center mb-4">
                        <i class="bi bi-box-seam display-1 text-primary"></i>
                        <h2 class="mt-3">Warehouse Information System</h2>
                        <p class="text-muted fw-bold">Manager Login</p>
                    </div>
                    
                    <?php if (!empty($error)): ?>
                        <?php showErrorModal($error, 'Login Error'); ?>
                    <?php endif; ?>

                    <form method="POST" action="<?php echo htmlspecialchars($_SERVER['PHP_SELF'], ENT_QUOTES, 'UTF-8'); ?>">
                        <?php echo getCSRFTokenInput(); ?>
                        <div class="card shadow-sm">
                            <div class="card-body">
                                <div class="mb-3">
                                    <label for="username" class="form-label">Username or Email</label>
                                    <div class="input-group">
                                        <span class="input-group-text"><i class="bi bi-person"></i></span>
                                        <input type="text" class="form-control" id="username" name="username" required value="<?php echo escapeHtml($username); ?>" maxlength="255" autocomplete="username">
                                    </div>
                                </div>

                                <div class="mb-3">
                                    <label for="password" class="form-label">Password</label>
                                    <div class="input-group">
                                        <span class="input-group-text"><i class="bi bi-lock"></i></span>
                                        <input type="password" class="form-control" id="password" name="password" required aria-describedby="togglePasswordHelp" autocomplete="current-password" maxlength="255">
                                        <!-- Hidden by default; shown when user types in the password field -->
                                        <button type="button" class="btn btn-outline-secondary" id="togglePassword" aria-label="Show password" title="Show/hide password" style="display:none;" aria-hidden="true">
                                            <i class="bi bi-eye" id="togglePasswordIcon"></i>
                                        </button>
                                    </div>
                                </div>
                        
                                <br>


                                <div class="grid gap-4">
                                    <div class="text-center">
                                    <button type="submit" class="btn btn-primary" style="min-width:140px;">Login</button>
                                </div>
                            </div>
                        </div>
                    </form>
                    
                    <div class="text-center mt-1">
                        <p style="color: white !important;">For suppliers: <a href="supplier_login.php" style="color:#0d6efd !important; text-decoration:underline !important;">Supplier Login</a></p>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0-alpha1/dist/js/bootstrap.bundle.min.js"></script>
    <script>
        // Preserve username variable if form submitted
        <?php if ($_SERVER['REQUEST_METHOD'] === 'POST') { ?>
            <?php /* keep $username and $role already set in PHP processing above */ ?>
        <?php } ?>

        // Toggle password visibility and show toggle only when user types
        (function() {
            var toggle = document.getElementById('togglePassword');
            var pwd = document.getElementById('password');
            if (!toggle || !pwd) return;
            var icon = document.getElementById('togglePasswordIcon');

            function updateToggleVisibility() {
                if (pwd.value && pwd.value.length > 0) {
                    toggle.style.display = 'inline-flex';
                    toggle.setAttribute('aria-hidden', 'false');
                } else {
                    toggle.style.display = 'none';
                    toggle.setAttribute('aria-hidden', 'true');
                    // If hiding, ensure password is masked
                    if (pwd.type !== 'password') {
                        pwd.type = 'password';
                        icon.classList.remove('bi-eye-slash');
                        icon.classList.add('bi-eye');
                        toggle.setAttribute('aria-label', 'Show password');
                    }
                }
            }

            // show/hide toggle when typing
            pwd.addEventListener('input', updateToggleVisibility);

            // click to toggle password visibility
            toggle.addEventListener('click', function() {
                if (pwd.type === 'password') {
                    pwd.type = 'text';
                    icon.classList.remove('bi-eye');
                    icon.classList.add('bi-eye-slash');
                    toggle.setAttribute('aria-label', 'Hide password');
                } else {
                    pwd.type = 'password';
                    icon.classList.remove('bi-eye-slash');
                    icon.classList.add('bi-eye');
                    toggle.setAttribute('aria-label', 'Show password');
                }
            });

            // initialize visibility on page load (in case browser autofills)
            updateToggleVisibility();
        })();

        // Error modal will be shown automatically by the PHP function
    </script>
</body>
</html>
