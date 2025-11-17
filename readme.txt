http://localhost/SecureAuthSystem/index.html
http://localhost/phpmyadmin/index.php

SecureAuthSystem


A simple and secure authentication system built with PHP, MySQL, and HTML/CSS.


## Features
- User registration and login
- Password reset via email
- OTP (One-Time Password) verification
- Secure session management
- Dashboard with navigation
- Responsive and modern UI
- Logout tracking (last logout time)

---

## Installation & Setup

1. Requirements:
   - PHP 7.x or higher
   - MySQL/MariaDB
   - Web server (Apache recommended, e.g., XAMPP)

2. Clone or copy the project files to your web server directory (e.g., `htdocs` for XAMPP).

3. Database Setup:
   - Open `sql/setup.sql` in phpMyAdmin or your MySQL client and run the SQL to create the required tables.
   - The provided `sql/setup.sql` includes all required columns, including `last_logout` in the `users` table for logout tracking.

4. Configure Database Connection:
   - In your PHP files (e.g., `php/logout.php`), update the database credentials:
     ```php
     $conn = new mysqli('localhost', 'root', '', 'auth_db');
     ```
     Replace with your actual DB username and password if different.

5. PHPMailer Setup (for email features):
   - The project includes PHPMailer in the `PHPMailer-master` directory.
   - Configure SMTP settings in the relevant PHP files if you want to send emails (e.g., for password reset).
   - If using Gmail, you may need to use an [app password](https://support.google.com/accounts/answer/185833) and enable access for less secure apps, or use OAuth2 for production.

6. Cloudflare Turnstile (CAPTCHA, if used):
   - If you use Cloudflare Turnstile for CAPTCHA, set up your own site and secret keys in your Cloudflare dashboard and update them in the relevant PHP and HTML files.

---

## Usage
- Open `index.html` or `login.html` in your browser via your local server (e.g., `http://localhost/SecureAuthSystem/index.html`).
- Register a new user or log in with existing credentials.
- Use the dashboard and navigation links to explore the site.
- Use the "Forgot Password" link to test password reset.
- When logging out, the system records the last logout time in the database.

---

## Customization
- Update styles in `assets/css/style.css` to change the look and feel.
- Edit HTML files to modify content or add new pages.
- Extend PHP scripts in the `php/` directory for more features.

---

## Credits
- PHPMailer (https://github.com/PHPMailer/PHPMailer)
- UI inspired by modern authentication systems

---

## License
This project is for educational/demo purposes. Adapt and use as needed for your own projects.

Security Note:
This project is for educational/demo purposes. Before using in production, review and harden all code, use environment variables for secrets, and secure your server.
