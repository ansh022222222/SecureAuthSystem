<?php
session_start();

$secretKey = "0x4AAAAAABi5HmVN1NYxoZjdQc0vDMWjVUk";
$response = $_POST['cf-turnstile-response'] ?? '';


error_log("register.php: Received CAPTCHA response: " . substr($response, 0, 20) . "...");

if (empty($response)) {
    die("CAPTCHA response is missing. Please complete the CAPTCHA verification.");
}

$url = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
$data = [
    'secret' => $secretKey,
    'response' => $response,
    'remoteip' => $_SERVER['REMOTE_ADDR'] ?? ''
];

$options = [
    'http' => [
        'method' => 'POST',
        'header' => 'Content-type: application/x-www-form-urlencoded',
        'content' => http_build_query($data),
        'timeout' => 30
    ]
];
$context = stream_context_create($options);


$verify = @file_get_contents($url, false, $context); 
if ($verify === FALSE) {
    $error = error_get_last();
    error_log("register.php: CAPTCHA verification failed - Network error: " . ($error['message'] ?? 'Unknown error'));
    die("CAPTCHA verification failed due to a network issue. Please try again later.");
}


error_log("register.php: CAPTCHA verification result: " . $verify);

$captcha = json_decode($verify);

if (!$captcha) {
    error_log("register.php: Failed to decode CAPTCHA response JSON");
    die("CAPTCHA verification failed - Invalid response from verification server.");
}

if (!$captcha->success) {
    $error_codes = $captcha->{'error-codes'} ?? [];
    error_log("register.php: CAPTCHA verification failed - Error codes: " . implode(", ", $error_codes));
    
    $error_message = 'CAPTCHA verification failed. ';
    if (!empty($error_codes)) {
        $error_message .= 'Error: ' . implode(", ", $error_codes) . '. ';
    }
    $error_message .= 'Please try again.';
    
    die($error_message);
}


error_log("register.php: CAPTCHA verification successful");

$email = $_POST['email'];
$password = $_POST['password'];
$confirm_password = $_POST['confirm_password'];


if ($password !== $confirm_password) {
    die("Passwords do not match. Please ensure both passwords are the same.");
}


$conn = new mysqli("localhost", "root", "", "auth_db");
if ($conn->connect_error) {
    die("Database connection failed: " . $conn->connect_error);
}


$stmt = $conn->prepare("SELECT id FROM users WHERE email = ?");
$stmt->bind_param("s", $email);
$stmt->execute();
$stmt->store_result();
if ($stmt->num_rows > 0) {
    $stmt->close();
    $conn->close();
    die("Email already registered. Please use a different email or log in.");
}
$stmt->close();

$hashed_password = password_hash($password, PASSWORD_BCRYPT);


$stmt_history = $conn->prepare("
    SELECT ph.password_hash
    FROM password_history ph
    JOIN users u ON ph.user_id = u.id
    WHERE u.email = ?
    ORDER BY ph.changed_at DESC
    LIMIT 3
");
$stmt_history->bind_param("s", $email);
$stmt_history->execute();
$history_result = $stmt_history->get_result();
$password_history = [];
while ($row = $history_result->fetch_assoc()) {
    $password_history[] = $row['password_hash'];
}
$stmt_history->close();


foreach ($password_history as $old_hash) {
    if (password_verify($password, $old_hash)) {
        $conn->close();
        die("You cannot use one of your last three passwords. Please choose a different password.");
    }
}

$stmt = $conn->prepare("INSERT INTO users (email, password) VALUES (?, ?)");
$stmt->bind_param("ss", $email, $hashed_password);
if ($stmt->execute()) {
    $user_id = $stmt->insert_id;

   
    $ph_insert_stmt = $conn->prepare("INSERT INTO password_history (user_id, password_hash) VALUES (?, ?)");
    $ph_insert_stmt->bind_param("is", $user_id, $hashed_password);
    $ph_insert_stmt->execute();
    $ph_insert_stmt->close();

   
    echo '<!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Registration Successful</title>
        <link rel="stylesheet" href="../assets/css/style.css">
        <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&display=swap" rel="stylesheet">
    </head>
    <body>
        <div class="container">
            <h2 style="color: #28a745;">Registration Successful!</h2>
            <p style="font-size: 1.1rem; margin-bottom: 1.5rem;">Your account has been created successfully.</p>
            <div class="links">
                <a href="../login.html">Click here to login</a>
            </div>
        </div>
    </body>
    </html>';

} else {
    echo "Registration error: " . $stmt->error;
}

$stmt->close();
$conn->close();
?>
