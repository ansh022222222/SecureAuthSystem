<?php
ini_set('display_errors', 0);
ini_set('log_errors', 1);
error_reporting(E_ALL);

session_start();
header('Content-Type: application/json');

require '../PHPMailer-master/src/Exception.php';
require '../PHPMailer-master/src/PHPMailer.php';
require '../PHPMailer-master/src/SMTP.php';

use PHPMailer\PHPMailer\PHPMailer;
use PHPMailer\PHPMailer\Exception;
use PHPMailer\PHPMailer\SMTP;


$secretKey = "0x4AAAAAABi5HmVN1NYxoZjdQc0vDMWjVUk"; 
$response = $_POST['cf-turnstile-response'] ?? '';


error_log("login.php: Received CAPTCHA response: " . substr($response, 0, 20) . "...");

if (empty($response)) {
    echo json_encode(['success' => false, 'message' => 'CAPTCHA response is missing. Please complete the CAPTCHA verification.']);
    exit();
}

$verify_url = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
$verify_data = [
    'secret' => $secretKey,
    'response' => $response,
    'remoteip' => $_SERVER['REMOTE_ADDR'] ?? ''
];

$verify_options = [
    'http' => [
        'method' => 'POST',
        'header' => 'Content-type: application/x-www-form-urlencoded',
        'content' => http_build_query($verify_data),
        'timeout' => 30
    ]
];

$verify_context = stream_context_create($verify_options);


$verify_result = @file_get_contents($verify_url, false, $verify_context);

if ($verify_result === FALSE) {
    $error = error_get_last();
    error_log("login.php: CAPTCHA verification failed - Network error: " . ($error['message'] ?? 'Unknown error'));
    echo json_encode(['success' => false, 'message' => 'CAPTCHA verification failed due to a network issue. Please try again later.']);
    exit();
}


error_log("login.php: CAPTCHA verification result: " . $verify_result);

$captcha = json_decode($verify_result);

if (!$captcha) {
    error_log("login.php: Failed to decode CAPTCHA response JSON");
    echo json_encode(['success' => false, 'message' => 'CAPTCHA verification failed - Invalid response from verification server.']);
    exit();
}

if (!$captcha->success) {
    $error_codes = $captcha->{'error-codes'} ?? [];
    error_log("login.php: CAPTCHA verification failed - Error codes: " . implode(", ", $error_codes));
    
    $error_message = 'CAPTCHA verification failed. ';
    if (!empty($error_codes)) {
        $error_message .= 'Error: ' . implode(", ", $error_codes) . '. ';
    }
    $error_message .= 'Please try again.';
    
    echo json_encode(['success' => false, 'message' => $error_message]);
    exit();
}


error_log("login.php: CAPTCHA verification successful");

$email = trim($_POST['email'] ?? '');
$password = trim($_POST['password'] ?? '');

if (empty($email) || empty($password)) {
    echo json_encode(['success' => false, 'message' => 'Please enter both email and password.']);
    exit();
}

$conn = new mysqli("localhost", "root", "", "auth_db");
if ($conn->connect_error) {
    echo json_encode(['success' => false, 'message' => 'Database connection failed: ' . $conn->connect_error]);
    exit();
}


$stmt = $conn->prepare("SELECT id, password, last_password_change FROM users WHERE email = ?");
$stmt->bind_param("s", $email);
$stmt->execute();
$stmt->bind_result($id, $hashed_password, $last_change);

$ip_address = $_SERVER['REMOTE_ADDR'];


if ($stmt->fetch()) {
    if (!password_verify($password, $hashed_password)) {
        
        $reason = "Invalid password";
        $null = null;
        $log_stmt = $conn->prepare("INSERT INTO login_logs (user_id, email, login_time, ip_address, status, reason) VALUES (?, ?, NOW(), ?, 'failure', ?)");
        $log_stmt->bind_param("isss", $null, $email, $ip_address, $reason);
        $log_stmt->execute();
        $log_stmt->close();
        $stmt->close();
        $conn->close();
        echo json_encode(['success' => false, 'message' => 'Invalid email or password!']);
        exit();
    }

    $now = new DateTime();
    $last = new DateTime($last_change);
    $interval = $now->diff($last);
    if ($interval->days > 90) {
        
        $reason = "Password expired";
        $null = null;
        $log_stmt = $conn->prepare("INSERT INTO login_logs (user_id, email, login_time, ip_address, status, reason) VALUES (?, ?, NOW(), ?, 'failure', ?)");
        $log_stmt->bind_param("isss", $null, $email, $ip_address, $reason);
        $log_stmt->execute();
        $log_stmt->close();
        $stmt->close();
        $conn->close();
        echo json_encode(['success' => false, 'message' => 'Password expired!']);
        exit();
    }

    $_SESSION['user_id'] = $id;
    $_SESSION['email'] = $email;
    $_SESSION['otp'] = rand(100000, 999999);

    $stmt->close();


    $otp_code = $_SESSION['otp'];
    $otp_expiry = date("Y-m-d H:i:s", strtotime("+10 minutes"));
    $verified = 0;
    $created_at = date("Y-m-d H:i:s");
    $otp_stmt = $conn->prepare("INSERT INTO otp_verifications (user_id, otp_code, otp_expiry, verified, created_at) VALUES (?, ?, ?, ?, ?)");
    $otp_stmt->bind_param("issis", $id, $otp_code, $otp_expiry, $verified, $created_at);
    $otp_stmt->execute();
    $otp_stmt->close();

    
    $log_stmt = $conn->prepare("INSERT INTO login_logs (user_id, email, login_time, ip_address, status, reason) VALUES (?, ?, NOW(), ?, 'success', NULL)");
    $log_stmt->bind_param("iss", $id, $email, $ip_address);
    $log_stmt->execute();
    $log_stmt->close();

    echo json_encode(['success' => true]);
    session_write_close();
    ignore_user_abort(true);
    if (function_exists('fastcgi_finish_request')) {
        fastcgi_finish_request();
    }

    
    try {
        $mail = new PHPMailer(true);
        $mail->isSMTP();
        $mail->Host       = 'smtp.gmail.com';
        $mail->SMTPAuth   = true;
        $mail->Username   = 'anshu205902@gmail.com';
        $mail->Password   = 'nxpaqvfnecvwmexz';
        $mail->SMTPSecure = PHPMailer::ENCRYPTION_STARTTLS;
        $mail->Port       = 587;
        $mail->SMTPDebug  = 0;

        $mail->setFrom('anshu205902@gmail.com', 'Auth App OTP');
        $mail->addAddress($email);

        $mail->isHTML(true);
        $mail->Subject = 'Your One-Time Password (OTP) for Auth App';
        $mail->Body    = '<!DOCTYPE html>
<html>
  <body style="font-family: Arial, sans-serif; background: #fff; margin: 0; padding: 0;">
    <div style="max-width: 600px; margin: 40px auto; padding: 40px 20px;">
      <h2 style="color: #1565c0; text-align: center; margin-bottom: 30px;">Auth App OTP Verification</h2>
      <p>Hello,</p>
      <p>
        Thank you for logging in to our Auth App. To complete your login, please use the following One-Time Password (OTP):
      </p>
      <div style="text-align: center; margin: 30px 0;">
        <div style="display: inline-block; background: #0288f7; color: #fff; font-size: 2em; font-weight: bold; padding: 20px 50px; border-radius: 12px; letter-spacing: 8px;">
          ' . $_SESSION['otp'] . '
        </div>
      </div>
      <p>This OTP is valid for a short period. Do not share this code with anyone.</p>
      <p>If you did not request this, please ignore this email.</p>
    </div>
  </body>
</html>';

        $mail->send();
    } catch (Exception $e) {
        error_log("OTP mailer error: " . $e->getMessage());
    }
    exit();

} else {
    
    $reason = "User not found";
    $null = null;
    $log_stmt = $conn->prepare("INSERT INTO login_logs (user_id, email, login_time, ip_address, status, reason) VALUES (?, ?, NOW(), ?, 'failure', ?)");
    $log_stmt->bind_param("isss", $null, $email, $ip_address, $reason);
    $log_stmt->execute();
    $log_stmt->close();
    echo json_encode(['success' => false, 'message' => 'Invalid email or password!']);
    exit();
}

$conn->close();
?>
