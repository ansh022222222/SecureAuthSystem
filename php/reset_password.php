<?php
session_start();

require '../PHPMailer-master/src/Exception.php';
require '../PHPMailer-master/src/PHPMailer.php';
require '../PHPMailer-master/src/SMTP.php';

use PHPMailer\PHPMailer\PHPMailer;
use PHPMailer\PHPMailer\Exception;
use PHPMailer\PHPMailer\SMTP;


if ($_SERVER['REQUEST_METHOD'] == 'POST') {
    $token = filter_input(INPUT_POST, 'token', FILTER_SANITIZE_STRING);
    $new_password = $_POST['password'];
    $confirm_new_password = $_POST['confirm_password'];

    error_log("reset_password.php received POST request.");
    error_log("Token received: " . htmlspecialchars($token));
    

    if (empty($token) || empty($new_password) || empty($confirm_new_password)) {
        header('Content-Type: application/json');
        echo json_encode([
            'success' => false,
            'message' => 'All fields are required. Please try again from the reset link.'
        ]);
        exit();
    }

    if ($new_password !== $confirm_new_password) {
        header('Content-Type: application/json');
        echo json_encode([
            'success' => false,
            'message' => 'New passwords do not match. Please try again.'
        ]);
        exit();
    }

    
    $conn = new mysqli("localhost", "root", "", "auth_db");
    if ($conn->connect_error) {
     
        error_log("Database connection failed: " . $conn->connect_error);
        header('Content-Type: application/json');
        echo json_encode([
            'success' => false,
            'message' => 'Database connection failed: ' . $conn->connect_error
        ]);
        exit();
    }

  
    $stmt = $conn->prepare("SELECT user_id, reset_expiry FROM password_resets WHERE reset_token = ? AND reset_expiry > NOW()");
    $stmt->bind_param("s", $token);
    $stmt->execute();
    $stmt->bind_result($user_id, $reset_expiry);

   
    $num_rows_found = 0;
    if ($stmt->store_result()) {
        $num_rows_found = $stmt->num_rows;
    }
    error_log("SQL query for token validation executed. Rows found: " . $num_rows_found);
    if ($num_rows_found > 0) {
        error_log("Token is present in DB. Expires at: " . $reset_expiry);
    } else {
        error_log("Token NOT found in DB or has expired.");
    }


    if (!$stmt->fetch()) { 
        $stmt->close();
        $conn->close();
        header('Content-Type: application/json');
        echo json_encode([
            'success' => false,
            'message' => 'Invalid or expired password reset token. Please request a new one.'
        ]);
        exit();
    }
    $stmt->close();

    
    $hashed_new_password = password_hash($new_password, PASSWORD_BCRYPT);

    $stmt_history = $conn->prepare("
        SELECT password_hash FROM password_history
        WHERE user_id = ?
        ORDER BY changed_at DESC
        LIMIT 3
    ");
    $stmt_history->bind_param("i", $user_id);
    $stmt_history->execute();
    $history_result = $stmt_history->get_result();
    $password_history = [];
    $matched_history = false; 
    while ($row = $history_result->fetch_assoc()) {
        $password_history[] = $row['password_hash'];
        if (password_verify($new_password, $row['password_hash'])) {
            $matched_history = true;
        }
    }
    $stmt_history->close();

    if ($matched_history) {
       
        error_log("Error: New password matches one of the last three in history.");
        
        $conn->close();
        header('Content-Type: application/json');
        echo json_encode([
            'success' => false,
            'message' => 'You cannot use one of your last three passwords. Please choose a different password.'
        ]);
        exit();
    }

   
    $update_user_stmt = $conn->prepare("UPDATE users SET password = ?, last_password_change = NOW() WHERE id = ?");
    $update_user_stmt->bind_param("si", $hashed_new_password, $user_id);
    if (!$update_user_stmt->execute()) {
      
        error_log("Error updating password in users table: " . $update_user_stmt->error);
        
        $update_user_stmt->close();
        $conn->close();
        header('Content-Type: application/json');
        echo json_encode([
            'success' => false,
            'message' => 'Error updating password.'
        ]);
        exit();
    }
    $update_user_stmt->close();

  
    $insert_ph_stmt = $conn->prepare("INSERT INTO password_history (user_id, password_hash) VALUES (?, ?)");
    $insert_ph_stmt->bind_param("is", $user_id, $hashed_new_password);
    $insert_ph_stmt->execute();
    $insert_ph_stmt->close();

    
    $delete_stmt = $conn->prepare("DELETE FROM password_resets WHERE reset_token = ?");
    $delete_stmt->bind_param("s", $token);
    if (!$delete_stmt->execute()) { 
        error_log("Error deleting token from password_resets: " . $delete_stmt->error);
    }
    $delete_stmt->close();

    $conn->close();

    header('Content-Type: application/json');
    echo json_encode([
        'success' => true,
        'message' => 'Password reset successful! You can now log in with your new password.'
    ]);
    exit();

} else {
  
    header("Location: ../login.html");
    exit();
}
?>
