<?php
session_start();

if (!isset($_SESSION['otp'])) {
    
    header("Location: ../login.html");
    exit();
}

if ($_SERVER['REQUEST_METHOD'] == 'POST') {
   
    $entered_otp = filter_input(INPUT_POST, 'otp', FILTER_SANITIZE_STRING);

   
    error_log("OTP verification attempt for email: " . ($_SESSION['email'] ?? 'N/A') . " - Entered OTP: " . $entered_otp . " - Stored OTP: " . ($_SESSION['otp'] ?? 'N/A'));


    if ($entered_otp == $_SESSION['otp']) {
       
        unset($_SESSION['otp']);

        
        $_SESSION['authenticated'] = true;

    
        error_log("OTP successfully verified. Redirecting to dashboard.html");
        

        
        header("Location: ../dashboard.html"); 
        exit(); 
    } else {
        
        echo '<!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>OTP Verification Failed</title>
            <link rel="stylesheet" href="../assets/css/style.css">
            <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&display=swap" rel="stylesheet">
        </head>
        <body>
            <div class="container">
                <h2 style="color: #dc3545;">Invalid OTP!</h2>
                <p style="font-size: 1.1rem; margin-bottom: 1.5rem;">The One-Time Password you entered is incorrect.</p>
                <p style="font-size: 1.1rem; margin-bottom: 2.5rem;">Please try again or <a href="../login.html">re-login</a> to receive a new OTP.</p>
                <div class="links">
                    <form method="POST">
                        <label for="otp_input">Enter OTP:</label>
                        <input type="text" id="otp_input" name="otp" required>
                        <button type="submit">Verify OTP</button>
                    </form>
                </div>
            </div>
        </body>
        </html>';
    }
} else {
   
    echo '<!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Verify OTP</title>
        <link rel="stylesheet" href="../assets/css/style.css">
        <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&display=swap" rel="stylesheet">
    </head>
    <body>
        <div class="container">
            <h2>Verify One-Time Password (OTP)</h2>
            <form method="POST">
                <label for="otp_input">Enter OTP:</label>
                <input type="text" id="otp_input" name="otp" required>
                <button type="submit">Verify OTP</button>
            </form>
        </div>
    </body>
    </html>';
}

$otp_code = $_SESSION['otp'];
$otp_expiry = date("Y-m-d H:i:s", strtotime("+10 minutes"));
$verified = 0;
$created_at = date("Y-m-d H:i:s");

$otp_stmt = $conn->prepare("INSERT INTO otp_verifications (user_id, otp_code, otp_expiry, verified, created_at) VALUES (?, ?, ?, ?, ?)");
$otp_stmt->bind_param("issis", $id, $otp_code, $otp_expiry, $verified, $created_at);
$otp_stmt->execute();
$otp_stmt->close();

$mail->SMTPDebug = 2; 
?>
