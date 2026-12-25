// Module 1: user authentication and admin panel.
#include "detection.hpp"
#include "hibp.hpp"
#include "routes.hpp"
#include "security.hpp"

namespace bg {

void registerAuthRoutes(App& app, Ctx& ctx) {
  CROW_ROUTE(app, "/api/auth/signup").methods("POST"_method)([&ctx](const crow::request& req) {
    return safe([&]() -> crow::response {
      auto body = parseBody(req);
      if (!body) return errorResp(400, "Send a JSON body.");
      std::string username = jstr(*body, "username"), email = toLower(jstr(*body, "email")), pw = jstr(*body, "password");
      if (username.size() < 3 || username.size() > 32) return errorResp(400, "Username must be 3 to 32 characters.");
      if (!isValidEmail(email)) return errorResp(400, "Enter a valid e-mail address.");
      if (pw.size() < 8) return errorResp(400, "Password must be at least 8 characters.");
      if (pw.size() > 128) return errorResp(400, "Password must be at most 128 characters.");
      if (!ctx.db.query("SELECT id FROM users WHERE email = ?", {email}).empty())
        return errorResp(409, "An account with this e-mail already exists.");

      auto strength = checkPasswordStrength(pw);
      std::string status = (strength.common || strength.level == "weak") ? "weak" : "strong";
      auto pwned = checkPwnedPassword(ctx.cfg, pw);
      if (pwned.ok && pwned.count > 0) status = "leaked";

      auto res = ctx.db.exec("INSERT INTO users (username, email, password_hash, password_status) VALUES (?, ?, ?, ?)",
                             {username, email, hashPassword(pw), status});
      AuthUser u{static_cast<long long>(res.insertId), username, email, "user"};
      json out{{"token", makeToken(ctx, u)}, {"user", userToJson(u)}, {"password_status", status}};
      if (status == "leaked") out["message"] = "Account created, but this password appears in known leaks. Please change it.";
      else if (status == "weak") out["message"] = "Account created, but your password is weak. A longer one is safer.";
      return jsonResp(201, out);
    });
  });

  CROW_ROUTE(app, "/api/auth/login").methods("POST"_method)([&ctx](const crow::request& req) {
    return safe([&]() -> crow::response {
      auto body = parseBody(req);
      if (!body) return errorResp(400, "Send a JSON body.");
      std::string email = toLower(jstr(*body, "email")), pw = jstr(*body, "password");
      if (email.empty() || pw.empty() || pw.size() > 128) return errorResp(400, "Enter your e-mail and password.");
      const std::string ip = clientIp(ctx, req);

      auto rows = ctx.db.query("SELECT id, username, email, role, password_hash, is_blocked, password_status FROM users WHERE email = ?", {email});
      if (rows.empty()) {
        recordLogin(ctx.db, ctx.cfg, 0, email, ip, false);
        return errorResp(401, "Wrong e-mail or password.");
      }
      auto& r = rows[0];
      const long long id = std::stoll(r["id"]);
      if (r["is_blocked"] == "1") {
        recordLogin(ctx.db, ctx.cfg, id, email, ip, false);
        return errorResp(403, "This account is blocked. Contact the administrator.");
      }
      const bool ok = verifyPassword(pw, r["password_hash"]);
      recordLogin(ctx.db, ctx.cfg, id, email, ip, ok);
      if (!ok) return errorResp(401, "Wrong e-mail or password.");

      // Keep the weak/strong status current (a leaked status stays until the password changes).
      if (r["password_status"] != "leaked") {
        auto s = checkPasswordStrength(pw);
        std::string st = (s.common || s.level == "weak") ? "weak" : "strong";
        if (st != r["password_status"]) ctx.db.exec("UPDATE users SET password_status = ? WHERE id = ?", {st, r["id"]});
        r["password_status"] = st;
      }
      AuthUser u{id, r["username"], r["email"], r["role"]};
      return jsonResp(200, json{{"token", makeToken(ctx, u)}, {"user", userToJson(u)}, {"password_status", r["password_status"]}});
    });
  });

  CROW_ROUTE(app, "/api/auth/me")([&ctx](const crow::request& req) {
    return safe([&]() -> crow::response {
      REQUIRE_USER(user)
      auto r = ctx.db.query("SELECT password_status FROM users WHERE id = ?", {std::to_string(user->id)});
      return jsonResp(200, json{{"user", userToJson(*user)}, {"password_status", r.empty() ? "strong" : r[0]["password_status"]}});
    });
  });

  // ---------------- Admin panel ----------------
  CROW_ROUTE(app, "/api/admin/stats")([&ctx](const crow::request& req) {
    return safe([&]() -> crow::response {
      REQUIRE_ADMIN(admin)
      auto one = [&](const std::string& sql) {
        auto r = ctx.db.query(sql);
        return r.empty() ? 0LL : std::stoll(r[0]["c"]);
      };
      return jsonResp(200, json{
          {"users", one("SELECT COUNT(*) AS c FROM users")},
          {"blocked", one("SELECT COUNT(*) AS c FROM users WHERE is_blocked = 1")},
          {"alerts_24h", one("SELECT COUNT(*) AS c FROM alerts WHERE created_at > NOW() - INTERVAL 1 DAY")},
          {"failed_logins_24h", one("SELECT COUNT(*) AS c FROM login_logs WHERE success = 0 AND created_at > NOW() - INTERVAL 1 DAY")},
          {"breached_emails", one("SELECT COUNT(*) AS c FROM monitored_emails WHERE breach_count > 0")}});
    });
  });

  CROW_ROUTE(app, "/api/admin/users")([&ctx](const crow::request& req) {
    return safe([&]() -> crow::response {
      REQUIRE_ADMIN(admin)
      auto rows = ctx.db.query(
          "SELECT u.id, u.username, u.email, u.role, u.is_blocked, u.created_at, "
          "(SELECT MAX(l.created_at) FROM login_logs l WHERE l.user_id = u.id AND l.success = 1) AS last_login "
          "FROM users u ORDER BY u.id");
      json list = json::array();
      for (auto& r : rows) {
        Risk risk = computeRisk(ctx.db, std::stoll(r["id"]));
        list.push_back({{"id", std::stoll(r["id"])}, {"username", r["username"]}, {"email", r["email"]}, {"role", r["role"]},
                        {"blocked", r["is_blocked"] == "1"}, {"created_at", r["created_at"]}, {"last_login", r["last_login"]},
                        {"risk_score", risk.score}, {"risk_level", risk.level}});
      }
      return jsonResp(200, json{{"users", list}});
    });
  });

  CROW_ROUTE(app, "/api/admin/users/<int>/block").methods("POST"_method)([&ctx](const crow::request& req, int id) {
    return safe([&]() -> crow::response {
      REQUIRE_ADMIN(admin)
      auto body = parseBody(req);
      if (!body || !body->contains("blocked") || !(*body)["blocked"].is_boolean()) return errorResp(400, "Send {\"blocked\": true or false}.");
      if (id == admin->id) return errorResp(400, "You cannot block your own account.");
      auto res = ctx.db.exec("UPDATE users SET is_blocked = ? WHERE id = ?", {(*body)["blocked"].get<bool>() ? "1" : "0", std::to_string(id)});
      if (ctx.db.query("SELECT id FROM users WHERE id = ?", {std::to_string(id)}).empty()) return errorResp(404, "User not found.");
      (void)res;
      return jsonResp(200, json{{"ok", true}});
    });
  });

  CROW_ROUTE(app, "/api/admin/users/<int>").methods("DELETE"_method)([&ctx](const crow::request& req, int id) {
    return safe([&]() -> crow::response {
      REQUIRE_ADMIN(admin)
      if (id == admin->id) return errorResp(400, "You cannot delete your own account.");
      auto res = ctx.db.exec("DELETE FROM users WHERE id = ?", {std::to_string(id)});
      if (res.affected == 0) return errorResp(404, "User not found.");
      return jsonResp(200, json{{"ok", true}});
    });
  });

  CROW_ROUTE(app, "/api/admin/alerts")([&ctx](const crow::request& req) {
    return safe([&]() -> crow::response {
      REQUIRE_ADMIN(admin)
      auto rows = ctx.db.query(
          "SELECT a.id, u.username, a.type, a.severity, a.message, a.emailed, a.created_at FROM alerts a "
          "JOIN users u ON u.id = a.user_id ORDER BY a.id DESC LIMIT 50");
      json list = json::array();
      for (auto& r : rows)
        list.push_back({{"id", std::stoll(r["id"])}, {"username", r["username"]}, {"type", r["type"]}, {"severity", r["severity"]},
                        {"message", r["message"]}, {"emailed", r["emailed"] == "1"}, {"created_at", r["created_at"]}});
      return jsonResp(200, json{{"alerts", list}});
    });
  });
}

}  // namespace bg
