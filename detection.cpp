#include "detection.hpp"

#include <algorithm>
#include <thread>

#include "mailer.hpp"

namespace bg {

namespace {
long long num(const Row& r, const char* key) {
  auto it = r.find(key);
  if (it == r.end() || it->second.empty()) return 0;
  try { return std::stoll(it->second); } catch (...) { return 0; }
}

long long countOne(Db& db, const std::string& sql, const std::vector<std::string>& p) {
  auto rows = db.query(sql, p);
  return rows.empty() ? 0 : num(rows[0], "c");
}

bool recentAlertExists(Db& db, long long userId, const std::string& type, int minutes) {
  return countOne(db,
                  "SELECT COUNT(*) AS c FROM alerts WHERE user_id = ? AND type = ? AND created_at > NOW() - INTERVAL ? MINUTE",
                  {std::to_string(userId), type, std::to_string(minutes)}) > 0;
}
}  // namespace

std::string riskLevel(int score) { return score < 30 ? "low" : (score < 60 ? "medium" : "high"); }

void createAlert(Db& db, const Config& cfg, long long userId, const std::string& type,
                 const std::string& severity, const std::string& message) {
  auto res = db.exec("INSERT INTO alerts (user_id, type, severity, message) VALUES (?, ?, ?, ?)",
                     {std::to_string(userId), type, severity, message});
  auto u = db.query("SELECT email, username FROM users WHERE id = ?", {std::to_string(userId)});
  if (u.empty()) return;
  const std::string to = u[0]["email"], name = u[0]["username"];
  const long long alertId = static_cast<long long>(res.insertId);
  // Send the e-mail in the background so the user's request is not slowed down.
  std::thread([&db, cfg, to, name, type, message, alertId]() {
    std::string body = "Hello " + name + ",\n\nBreach Guard Pro found a security risk on your account:\n\n" + message +
                       "\n\nOpen your dashboard to see what to do next.\n";
    bool sent = sendMail(cfg, to, "Security alert: " + type, body);
    if (sent) {
      try { db.exec("UPDATE alerts SET emailed = 1 WHERE id = ?", {std::to_string(alertId)}); } catch (...) {}
    }
  }).detach();
}

void recordLogin(Db& db, const Config& cfg, long long userId, const std::string& email,
                 const std::string& ip, bool success) {
  const std::string uid = std::to_string(userId);
  // Facts about the past, read BEFORE saving this attempt.
  const long long recentFails = countOne(
      db, "SELECT COUNT(*) AS c FROM login_logs WHERE email = ? AND success = 0 AND created_at > NOW() - INTERVAL 10 MINUTE",
      {email});
  long long priorSuccess = 0, sameIp = 0;
  if (userId && success) {
    auto rows = db.query("SELECT COUNT(*) AS c, SUM(ip = ?) AS same FROM login_logs WHERE user_id = ? AND success = 1", {ip, uid});
    if (!rows.empty()) { priorSuccess = num(rows[0], "c"); sameIp = num(rows[0], "same"); }
  }

  db.exec("INSERT INTO login_logs (user_id, email, ip, success) VALUES (NULLIF(?, 0), ?, ?, ?)",
          {uid, email, ip, success ? "1" : "0"});
  if (!userId) return;  // unknown e-mail: nothing to alert

  if (!success) {
    // Rule 1: many failed attempts in a short time.
    if (recentFails + 1 >= 5 && !recentAlertExists(db, userId, "failed_logins", 10))
      createAlert(db, cfg, userId, "failed_logins", "high",
                  std::to_string(recentFails + 1) + " failed login attempts in the last 10 minutes (latest from IP " + ip + ").");
    return;
  }
  // Rule 2: a successful login right after several failures may mean a guessed password.
  if (recentFails >= 3 && !recentAlertExists(db, userId, "login_after_failures", 10))
    createAlert(db, cfg, userId, "login_after_failures", "high",
                "A login from IP " + ip + " succeeded after " + std::to_string(recentFails) + " failed attempts.");
  // Rule 3: login from an IP address never used before.
  if (priorSuccess > 0 && sameIp == 0 && !recentAlertExists(db, userId, "new_location", 5))
    createAlert(db, cfg, userId, "new_location", "medium", "Login from a new IP address: " + ip + ".");
  // Rule 4: login at an unusual hour.
  auto h = db.query("SELECT HOUR(NOW()) AS h");
  const int hour = h.empty() ? 12 : static_cast<int>(num(h[0], "h"));
  if (hour >= cfg.unusualStart && hour < cfg.unusualEnd && !recentAlertExists(db, userId, "unusual_time", 60))
    createAlert(db, cfg, userId, "unusual_time", "low",
                "Login at an unusual hour (" + std::to_string(hour) + ":00 server time) from IP " + ip + ".");
}

namespace {
std::string pl(long long n, const char* one, const char* many) { return std::to_string(n) + " " + (n == 1 ? one : many); }
}  // namespace

Risk computeRisk(Db& db, long long userId) {
  Risk r;
  const std::string uid = std::to_string(userId);
  const long long breached = countOne(db, "SELECT COUNT(*) AS c FROM monitored_emails WHERE user_id = ? AND breach_count > 0", {uid});
  const long long fails = countOne(
      db, "SELECT COUNT(*) AS c FROM login_logs WHERE user_id = ? AND success = 0 AND created_at > NOW() - INTERVAL 1 DAY", {uid});
  const long long newLoc = countOne(
      db, "SELECT COUNT(*) AS c FROM alerts WHERE user_id = ? AND type = 'new_location' AND created_at > NOW() - INTERVAL 7 DAY", {uid});
  const long long unusual = countOne(
      db, "SELECT COUNT(*) AS c FROM alerts WHERE user_id = ? AND type = 'unusual_time' AND created_at > NOW() - INTERVAL 7 DAY", {uid});
  std::string pwStatus = "strong";
  auto u = db.query("SELECT password_status FROM users WHERE id = ?", {uid});
  if (!u.empty()) pwStatus = u[0]["password_status"];

  auto add = [&](const std::string& name, int points, const std::string& detail) {
    r.factors.push_back({name, points, detail});
    r.score += points;
  };
  add("Breached e-mails", static_cast<int>(std::min<long long>(36, breached * 12)),
      pl(breached, "monitored e-mail", "monitored e-mails") + " found in known breaches");
  add("Failed logins (24 hours)", static_cast<int>(std::min<long long>(15, fails * 3)),
      pl(fails, "failed login attempt", "failed login attempts"));
  add("New locations (7 days)", static_cast<int>(std::min<long long>(16, newLoc * 8)),
      pl(newLoc, "login", "logins") + " from a new IP address");
  add("Unusual hours (7 days)", static_cast<int>(std::min<long long>(12, unusual * 4)),
      pl(unusual, "login", "logins") + " at an unusual hour");
  add("Password", pwStatus == "leaked" ? 21 : (pwStatus == "weak" ? 12 : 0),
      pwStatus == "leaked" ? "Your password appears in a known leak" : (pwStatus == "weak" ? "Your password is weak" : "Your password looks strong"));
  r.score = std::max(0, std::min(100, r.score));
  r.level = riskLevel(r.score);
  return r;
}

}  // namespace bg
