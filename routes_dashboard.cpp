// Module 4: dashboard data and the downloadable security report.
#include "detection.hpp"
#include "report.hpp"
#include "routes.hpp"

namespace bg {

void registerDashboardRoutes(App& app, Ctx& ctx) {
  CROW_ROUTE(app, "/api/dashboard")([&ctx](const crow::request& req) {
    return safe([&]() -> crow::response {
      REQUIRE_USER(user)
      const std::string uid = std::to_string(user->id);
      Risk risk = computeRisk(ctx.db, user->id);

      auto pw = ctx.db.query("SELECT password_status FROM users WHERE id = ?", {uid});
      const std::string pwStatus = pw.empty() ? "strong" : pw[0]["password_status"];
      auto num = [&](const std::string& sql) {
        auto r = ctx.db.query(sql, {uid});
        return r.empty() ? 0LL : std::stoll(r[0]["c"]);
      };
      const long long monitored = num("SELECT COUNT(*) AS c FROM monitored_emails WHERE user_id = ?");

      json factors = json::array();
      for (auto& f : risk.factors) factors.push_back({{"name", f.name}, {"points", f.points}, {"detail", f.detail}});

      json logins = json::array();
      for (auto& r : ctx.db.query("SELECT created_at, ip, success FROM login_logs WHERE user_id = ? ORDER BY id DESC LIMIT 8", {uid}))
        logins.push_back({{"time", r["created_at"]}, {"ip", r["ip"]}, {"success", r["success"] == "1"}});

      json alerts = json::array();
      for (auto& r : ctx.db.query("SELECT type, severity, message, created_at FROM alerts WHERE user_id = ? ORDER BY id DESC LIMIT 5", {uid}))
        alerts.push_back({{"type", r["type"]}, {"severity", r["severity"]}, {"message", r["message"]}, {"time", r["created_at"]}});

      // Logins per day for the last 7 days (oldest first) for the chart.
      json activity = json::array();
      for (int back = 6; back >= 0; --back) {
        auto r = ctx.db.query(
            "SELECT DATE_FORMAT(CURDATE() - INTERVAL ? DAY, '%a %d') AS d, "
            "COALESCE(SUM(success = 1), 0) AS ok, COALESCE(SUM(success = 0), 0) AS bad "
            "FROM login_logs WHERE user_id = ? AND DATE(created_at) = CURDATE() - INTERVAL ? DAY",
            {std::to_string(back), uid, std::to_string(back)});
        if (!r.empty())
          activity.push_back({{"day", r[0]["d"]}, {"success", std::stoll(r[0]["ok"])}, {"failed", std::stoll(r[0]["bad"])}});
      }

      json out{{"user", userToJson(*user)},
               {"password_status", pwStatus},
               {"risk", {{"score", risk.score}, {"level", risk.level}, {"factors", factors}}},
               {"advice", buildAdvice(risk, pwStatus, monitored)},
               {"counts", {{"monitored_emails", monitored},
                           {"breached_emails", num("SELECT COUNT(*) AS c FROM monitored_emails WHERE user_id = ? AND breach_count > 0")},
                           {"alerts_7d", num("SELECT COUNT(*) AS c FROM alerts WHERE user_id = ? AND created_at > NOW() - INTERVAL 7 DAY")},
                           {"failed_24h", num("SELECT COUNT(*) AS c FROM login_logs WHERE user_id = ? AND success = 0 AND created_at > NOW() - INTERVAL 1 DAY")}}},
               {"recent_logins", logins},
               {"recent_alerts", alerts},
               {"activity", activity}};
      return jsonResp(200, out);
    });
  });

  CROW_ROUTE(app, "/api/report")([&ctx](const crow::request& req) {
    return safe([&]() -> crow::response {
      REQUIRE_USER(user)
      crow::response r(200, buildReport(ctx.db, user->id));
      r.set_header("Content-Type", "text/plain; charset=utf-8");
      r.set_header("Content-Disposition", "attachment; filename=\"breach-guard-report.txt\"");
      return r;
    });
  });
}

}  // namespace bg
