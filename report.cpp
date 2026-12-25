#include "report.hpp"

#include <sstream>

namespace bg {

std::vector<std::string> buildAdvice(const Risk& risk, const std::string& pw, long long monitoredCount) {
  std::vector<std::string> a;
  if (pw == "leaked") a.push_back("Change your password now. It appears in a known leak, so attackers already have it.");
  else if (pw == "weak") a.push_back("Change your password to a longer one (12+ characters with letters, digits and symbols).");
  for (auto& f : risk.factors) {
    if (f.name == "Breached e-mails" && f.points > 0)
      a.push_back("Change the password on every site that uses a breached e-mail, and never reuse passwords.");
    if (f.name == "Failed logins (24 hours)" && f.points >= 9)
      a.push_back("Many failed logins were seen. Change your password and do not share it with anyone.");
    if (f.name == "New locations (7 days)" && f.points > 0)
      a.push_back("A login came from a new IP address. If that was not you, change your password immediately.");
    if (f.name == "Unusual hours (7 days)" && f.points > 0)
      a.push_back("A login happened at an unusual hour. Check that it was really you.");
  }
  if (monitoredCount == 0) a.push_back("Add your e-mail addresses to monitoring so you are warned about new breaches.");
  if (a.empty()) a.push_back("No action needed right now. Keep using unique passwords and check back regularly.");
  return a;
}

std::string buildReport(Db& db, long long userId) {
  const std::string uid = std::to_string(userId);
  std::ostringstream o;
  auto u = db.query("SELECT username, email, password_status FROM users WHERE id = ?", {uid});
  if (u.empty()) return "User not found.\n";
  auto now = db.query("SELECT DATE_FORMAT(NOW(), '%Y-%m-%d %H:%i') AS t");
  Risk risk = computeRisk(db, userId);
  auto emails = db.query("SELECT email, breach_count, breach_summary, check_mode FROM monitored_emails WHERE user_id = ? ORDER BY id", {uid});

  o << "BREACH GUARD PRO - SECURITY REPORT\n==================================\n";
  o << "Account : " << u[0]["username"] << " <" << u[0]["email"] << ">\n";
  o << "Created : " << (now.empty() ? "" : now[0]["t"]) << " (server time)\n\n";
  o << "RISK SCORE: " << risk.score << " / 100  (" << risk.level << ")\n";
  for (auto& f : risk.factors) o << "  - " << f.name << ": +" << f.points << "  (" << f.detail << ")\n";

  o << "\nMONITORED E-MAILS\n";
  if (emails.empty()) o << "  (none)\n";
  for (auto& e : emails) {
    o << "  - " << e["email"] << ": ";
    if (e["breach_count"] == "0") o << "no breaches found";
    else o << e["breach_count"] << (e["breach_count"] == "1" ? " breach: " : " breaches: ") << e["breach_summary"];
    if (e["check_mode"] == "demo") o << "  [demo data]";
    o << "\n";
  }

  o << "\nRECENT ALERTS\n";
  auto alerts = db.query("SELECT severity, type, message, created_at FROM alerts WHERE user_id = ? ORDER BY id DESC LIMIT 15", {uid});
  if (alerts.empty()) o << "  (none)\n";
  for (auto& a : alerts) o << "  [" << a["severity"] << "] " << a["created_at"] << "  " << a["message"] << "\n";

  o << "\nRECENT LOGINS\n";
  auto logs = db.query("SELECT created_at, ip, success FROM login_logs WHERE user_id = ? ORDER BY id DESC LIMIT 15", {uid});
  if (logs.empty()) o << "  (none)\n";
  for (auto& l : logs) o << "  " << l["created_at"] << "  " << l["ip"] << "  " << (l["success"] == "1" ? "success" : "FAILED") << "\n";

  o << "\nWHAT TO DO NEXT\n";
  for (auto& s : buildAdvice(risk, u[0]["password_status"], static_cast<long long>(emails.size()))) o << "  * " << s << "\n";
  return o.str();
}

}  // namespace bg
