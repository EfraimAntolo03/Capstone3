<?php
// Set session name BEFORE including config.php (which includes security.php)
session_name('supplier_session');
// Configure secure session settings before starting
require_once 'security.php';
configureSecureSession();
session_start();
require_once 'config.php';

// Log the logout activity if user is logged in
if (isLoggedIn()) {
    try {
        $stmt = $pdo->prepare("INSERT INTO system_access_logs (user_id, activity) VALUES (?, ?)");
        $stmt->execute([$_SESSION['user_id'], "Supplier logged out"]);
        
        // Set last_activity to a past date to mark as offline immediately (if column exists)
        try {
            $stmt = $pdo->prepare("UPDATE users SET last_activity = '2000-01-01 00:00:00' WHERE id = ?");
            $stmt->execute([$_SESSION['user_id']]);
        } catch (PDOException $e) {
            // Column might not exist, silently continue
        }
    } catch (PDOException $e) {
        // Silently fail
    }
}

// Destroy the session
session_unset();
session_destroy();

// Also destroy manager session
session_name('manager_session');
session_start();
session_unset();
session_destroy();

// Redirect to supplier login page
redirect('supplier_login.php');
?>