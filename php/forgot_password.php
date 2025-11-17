<?php
session_start();

require '../PHPMailer-master/src/Exception.php';
require '../PHPMailer-master/src/PHPMailer.php';
require '../PHPMailer-master/src/SMTP.php';

use PHPMailer\PHPMailer\PHPMailer;
use PHPMailer\PHPMailer\Exception;

if ($_SERVER['REQUEST_METHOD'] == 'POST') {
    $email = filter_input(INPUT_POST, 'email', FILTER_SANITIZE_EMAIL);

    if (empty($email) || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
        die("Please provide a valid email address.");
    }

    
    $conn = new mysqli("localhost", "root", "", "auth_db");
    if ($conn->connect_error) {
        error_log("forgot_password.php: Database connection failed: " . $conn->connect_error);
        die("Database connection failed: " . $conn->connect_error);
    }

  
    $stmt = $conn->prepare("SELECT id FROM users WHERE email = ?");
    $stmt->bind_param("s", $email);
    $stmt->execute();
    $stmt->bind_result($user_id);
    $user_found = $stmt->fetch();
    $stmt->close();
    

    error_log("User found: " . ($user_found ? "YES" : "NO") . " for email: $email");

    if (!$user_found) {
        $conn->close();
        showConfirmation($email);
        exit();
    }

   
    $conn->autocommit(FALSE);

   
    $conn->begin_transaction();

    try {
        
        $token = bin2hex(random_bytes(32));
        $expires = date('Y-m-d H:i:s', strtotime('+24 hours'));

        
        $delete_stmt = $conn->prepare("DELETE FROM password_resets WHERE user_id = ?");
        $delete_stmt->bind_param("i", $user_id);
        $delete_stmt->execute();
        $delete_stmt->close();

        
        $used = 0;
        $created_at = date("Y-m-d H:i:s");
        $insert_stmt = $conn->prepare("INSERT INTO password_resets (user_id, reset_token, reset_expiry, used, created_at) VALUES (?, ?, ?, ?, ?)");
        $insert_stmt->bind_param("issis", $user_id, $token, $expires, $used, $created_at);
        $insert_stmt->execute();
        
        error_log("Password reset insert affected rows: " . $insert_stmt->affected_rows);

        if ($insert_stmt->affected_rows === 0) {
            throw new Exception("Failed to insert new password reset token.");
        }

        $insert_stmt->close();

        error_log("Inserted password reset for user_id: $user_id, token: $token");

        
        $conn->commit();

    } catch (Exception $e) {
        $conn->rollback();
        error_log("forgot_password.php: Transaction failed for user_id: {$user_id}. Error: " . $e->getMessage());
        error_log("Exception in password reset: " . $e->getMessage());
        die("Error generating reset token. Please try again.");
    }

    $conn->autocommit(TRUE); 
    $conn->close();

    
    $mail = new PHPMailer(true);
    try {
        $mail->isSMTP();
        $mail->Host = 'smtp.gmail.com';
        $mail->SMTPAuth = true;
        $mail->Username = 'anshu205902@gmail.com';
        $mail->Password = 'nxpaqvfnecvwmexz';
        $mail->SMTPSecure = 'tls';
        $mail->Port = 587;

        $mail->setFrom('anshu205902@gmail.com', 'Auth App Password Reset');
        $mail->addAddress($email);

        $reset_link = "http://localhost/SecureAuthSystem/reset_password.html?token=" . $token;

        $mail->isHTML(true);
        $mail->Subject = 'Password Reset Request';
        $mail->Body = 'Click this link to reset your password: <a href="' . htmlspecialchars($reset_link) . '">Reset Password</a>';

        $mail->send();
    } catch (Exception $e) {
        error_log("Password reset mailer error: " . $e->getMessage());
        
    }

    showConfirmation($email, $token);

} else {
    header("Location: ../forgot_password.html");
    exit();
}


function showConfirmation($email, $token = null) {
    echo '<!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Password Reset Link Sent</title>
        <link rel="stylesheet" href="../assets/css/style.css">
        <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&display=swap" rel="stylesheet">
    </head>
    <body>
        <div class="container">
            <h2 style="color: #28a745;">Password Reset Link Sent!</h2>
            <p style="font-size: 1.1rem; margin-bottom: 1.5rem;">
                A password reset link has been sent to ' . htmlspecialchars($email) . '.
                <br>
                Please check your inbox (and spam folder).
            </p>
            <div class="links">
                <a href="../login.html">Back to Login</a>
            </div>
        </div>
    </body>
    </html>';
}
?>
