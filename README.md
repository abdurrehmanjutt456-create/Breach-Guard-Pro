# Breach Guard Pro

Smart data breach detection and protection system. A C++17 web application for the PF Lab project (group Vision X).

It lets a user:

- check whether an e-mail address has appeared in known data breaches (Have I Been Pwned),
- check how strong a password is and whether it has been leaked, without sending the password anywhere,
- watch login activity and get alerts for suspicious behaviour,
- see one risk score from 0 to 100 on a dashboard with clear advice,
- download a security report. An admin can manage users.

Technology: C++17, Crow (web server), MySQL or MariaDB, OpenSSL (hashing), jwt-cpp (login tokens), libcurl (API and e-mail), nlohmann/json, HTML + CSS + JavaScript (no frameworks), Google Test.

---

## 1. Project map (which file belongs to which module)

| Module | What it does | Files |
|---|---|---|
| 1. User authentication and admin panel | Sign up, login, JWT tokens, password hashing, roles, admin panel | `src/routes_auth.cpp`, `src/auth.cpp`, `src/security.cpp` (hashing), `src/db.cpp`, `sql/schema.sql` (users table) |
| 2. Breach and password safety checker | Have I Been Pwned calls, password strength, monitored e-mails | `src/hibp.cpp`, `src/routes_check.cpp`, `src/security.cpp` (strength rules) |
| 3. Login monitor, smart alerts and risk score | Saves logins, detection rules, alerts, SMTP e-mail, 0-100 score | `src/detection.cpp`, `src/mailer.cpp`, `src/routes_monitor.cpp`, `sql/schema.sql` (login_logs, alerts) |
| 4. Web dashboard, security tips and reports | Dashboard data, advice, report, the website | `src/routes_dashboard.cpp`, `src/report.cpp`, `web/index.html`, `web/app.css`, `web/app.js` |

Other files: `src/main.cpp` (start-up, static files), `src/config.hpp` (settings), `CMakeLists.txt` (build), `tests/` (tests).

### Who should be able to explain what

Everyone works on every module, as in the proposal. These are the parts each member wrote or leads, so each person can demonstrate their own work.

| Member | Tasks from the proposal | Look at these |
|---|---|---|
| Muhammad Ahmed (Backend lead) | sign up, login, JWT; REST route for checks; record logins and call detection; dashboard endpoints, CMake | `routes_auth.cpp` (signup/login), `auth.cpp`, `routes_check.cpp`, `detection.cpp` (`recordLogin`), `routes_dashboard.cpp`, `CMakeLists.txt`, `main.cpp` |
| Hafiz Abdur Rehman (Security and database) | password hashing, user and role tables, Have I Been Pwned call with libcurl, login log table and queries, dashboard and report queries | `security.cpp` (`hashPassword`, `verifyPassword`), `sql/schema.sql`, `db.cpp`, `hibp.cpp`, `detection.cpp` (queries), `routes_dashboard.cpp` (queries), `report.cpp` |
| Muhammad Saad Tanveer (Detection and testing) | admin panel API, password strength and leak checks, suspicious activity rules and risk score, reports, Google Test and OWASP ZAP | `routes_auth.cpp` (admin routes), `security.cpp` (`checkPasswordStrength`), `detection.cpp` (rules, `computeRisk`), `report.cpp`, `tests/` |
| Mahnoor Fatima (Frontend and documentation) | sign up, login and admin pages, checker pages, alert e-mails and alert history, dashboard, charts, tips, user guide | `web/*`, `mailer.cpp`, the README and the final report |

---

## 2. Install the tools (Ubuntu or WSL2)

On Windows, the easiest way is **WSL2 with Ubuntu** (`wsl --install` in PowerShell), then work inside Ubuntu. VS Code can open the project from WSL.

```bash
sudo apt update
sudo apt install -y build-essential cmake git pkg-config \
  libssl-dev libcurl4-openssl-dev nlohmann-json3-dev libasio-dev \
  libmariadb-dev mariadb-server
```

(If you prefer MySQL: `sudo apt install mysql-server libmysqlclient-dev`. Nothing in the code changes.)

## 3. Create the database

```bash
sudo service mariadb start        # or: sudo service mysql start
sudo mysql < sql/create_database.sql
```

This creates the database `breachguard` and the user `bguser`. The tables are created automatically when the server starts.

## 4. Build

```bash
mkdir build && cd build
cmake ..
make -j4
```

The first build downloads Crow, jwt-cpp and Google Test automatically (internet needed once). To skip the unit tests: `cmake .. -DBUILD_TESTS=OFF`.

## 5. Run

```bash
export JWT_SECRET="put-a-long-random-text-here-at-least-32-characters"
./breachguard
```

Open **http://localhost:8080** in your browser.

- First run creates an admin account: **admin@breachguard.local** / **Admin@12345**. Change it with `ADMIN_EMAIL` and `ADMIN_PASSWORD` before the first start (or change the password hash in the database later).
- Create a normal account with "Create account" on the first page.
- All settings are environment variables. See `.env.example`.

### Demo mode and real mode

| Feature | Without any key | With a key or SMTP |
|---|---|---|
| Password leak check | Real. Uses the free Pwned Passwords API, no key needed. | same |
| E-mail breach check | **Demo mode:** sample data for addresses containing `pwned`, `breach`, `leak` or `test`. The page shows a "demo data" label. | Set `HIBP_API_KEY` (key from haveibeenpwned.com/API/Key, paid) for real results. |
| Alert e-mails | Printed in the server window only | Set `SMTP_URL`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM` |

If the leak database cannot be reached (no internet), the password checker says so and still shows the local strength result.

---

## 6. Testing

### Unit tests (Google Test, no database needed)

```bash
cd build && ./unit_tests
```

17 tests: password hashing, SHA-1 test vector, e-mail validation, strength rules, parsing of API replies, risk levels.

### End-to-end API test (59 checks)

This uses a **fake Have I Been Pwned server** so it works without internet or an API key. Use three terminals (the database must be running):

```bash
# terminal 1
python3 tests/mock_hibp.py

# terminal 2 (from the project folder)
export PWNED_BASE_URL=http://127.0.0.1:9001 HIBP_BASE_URL=http://127.0.0.1:9001/api/v3 \
       HIBP_API_KEY=testkey TRUST_PROXY=1 JWT_SECRET=test-secret-test-secret-123
./build/breachguard

# terminal 3
python3 tests/api_test.py http://localhost:8080
```

It checks sign up and login rules, fake and tampered tokens, SQL injection attempts, leaked and weak passwords, breach alerts, failed-login alerts, new-location alerts, the risk score, the report, every admin action, and path traversal on the file server. (It creates test users in your database. Use a fresh database if you want it clean.)

### Security testing with OWASP ZAP

Start the server, open ZAP, choose "Automated Scan" and enter `http://localhost:8080`. Also try the Postman collection idea: import the endpoints from section 8.

---

## 7. How the main parts work

**Passwords.** Hashed with PBKDF2-HMAC-SHA256 (OpenSSL), 120,000 rounds, a random 16-byte salt for each user, compared in constant time. Only the hash is saved. The format is `pbkdf2_sha256$rounds$salt$hash`.

**Login tokens.** After login the server returns a JWT (HS256, 8 hours). Every protected request must send `Authorization: Bearer <token>`. The server also checks the database on each request, so a blocked or deleted user stops working immediately.

**SQL.** Every query uses prepared statements (`src/db.cpp`), so user input can never change the SQL.

**Leak check privacy (k-anonymity).** For a password the server computes SHA-1 and sends only the first 5 characters to the leak database. It gets back a list of matching endings and looks for its own ending locally. The password and the full hash never leave the server.

**Detection rules** (`src/detection.cpp`, run after every login attempt):

| Rule | Alert | Severity |
|---|---|---|
| 5 or more failed logins for one e-mail in 10 minutes | `failed_logins` | high |
| Successful login after 3 or more failures in 10 minutes | `login_after_failures` | high |
| Successful login from an IP address never used before by this user | `new_location` | medium |
| Successful login between 00:00 and 05:59 server time (`UNUSUAL_START`, `UNUSUAL_END`) | `unusual_time` | low |
| A monitored e-mail is found in more breaches than before | `breach_found` | high |

**Risk score (0 to 100)** is the sum of these parts, limited to 100:

| Part | Points | Maximum |
|---|---|---|
| Breached monitored e-mails | 12 each | 36 |
| Failed logins in the last 24 hours | 3 each | 15 |
| New-location logins in the last 7 days | 8 each | 16 |
| Unusual-hour logins in the last 7 days | 4 each | 12 |
| Password: weak 12, leaked 21 | | 21 |

Levels: below 30 is low, 30 to 59 is medium, 60 or more is high.

## 8. API list

| Method and path | Who | Purpose |
|---|---|---|
| `POST /api/auth/signup` | public | create account (`username`, `email`, `password`) |
| `POST /api/auth/login` | public | log in, returns token |
| `GET /api/auth/me` | user | current user |
| `POST /api/password/check` | public | strength and leak check (`password`) |
| `POST /api/breach/check` | user | one-time breach check (`email`) |
| `GET/POST /api/emails` | user | list or add monitored e-mails (max 5) |
| `POST /api/emails/<id>/recheck`, `DELETE /api/emails/<id>` | user | check again or remove |
| `GET /api/logins`, `GET /api/alerts` | user | history |
| `GET /api/dashboard` | user | score, factors, advice, counts, chart data |
| `GET /api/report` | user | text report download |
| `GET /api/admin/stats`, `/users`, `/alerts` | admin | overview, users with risk, all alerts |
| `POST /api/admin/users/<id>/block` (`{"blocked":true}`) | admin | block or unblock |
| `DELETE /api/admin/users/<id>` | admin | delete user and data |

## 9. Hosting (week 15)

For the demo, `localhost` is enough. For live hosting (Render, Railway, AWS free tier) build the same project on the server, use a hosted MySQL database, set the environment variables from `.env.example`, set `TRUST_PROXY=1`, and serve it over HTTPS (the host usually provides this).

## 10. Known limits and future work

- The report is a text file. A PDF export can be added later (the dashboard page also prints cleanly with the browser's Print command).
- E-mail breach checks need a paid Have I Been Pwned API key for real data. Demo mode is for presentations.
- The login token is kept in the browser's local storage. For a production system, use secure cookies and add 2FA.
- Ideas from the proposal's future work: mobile app, browser extension, 2FA, AI detection with mlpack, multi-language support.

## 11. Troubleshooting

| Problem | Fix |
|---|---|
| `Database connection failed` | Start MariaDB (`sudo service mariadb start`), run `sql/create_database.sql`, check `DB_*` variables. |
| `cmake` cannot find `mariadb` or `mysqlclient` | Install `libmariadb-dev` (or `libmysqlclient-dev`). |
| `asio` not found while building Crow | `sudo apt install libasio-dev`. |
| Everyone is logged out after each restart | Set a fixed `JWT_SECRET`. |
| Password leak check says "not reachable" | No internet or a firewall. The strength result still works. |
