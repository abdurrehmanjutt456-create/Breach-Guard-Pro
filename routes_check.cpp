// Module 2: breach checker and password safety checker.
#include "detection.hpp"
#include "hibp.hpp"
#include "routes.hpp"
#include "security.hpp"

namespace bg {

namespace {
json breachesToJson(const std::vector<Breach>& list) {
  json arr = json::array();
  for (auto& b : list) arr.push_back({{"name", b.name}, {"title", b.title}, {"date", b.date}, {"data", b.classes}});
  return arr;
}

// Checks one monitored e-mail, saves the result and raises an alert if new breaches appeared.
json checkAndStore(Ctx& ctx, long long userId, long long rowId, const std::string& email) {
  EmailCheck c = checkEmailBreaches(ctx.cfg, email);
  if (!c.ok) return json{{"ok", false}, {"error", c.error}};
  auto prev = ctx.db.query("SELECT breach_count FROM monitored_emails WHERE id = ? AND user_id = ?", {std::to_string(rowId), std::to_string(userId)});
  const long long before = prev.empty() ? 0 : std::stoll(prev[0]["breach_count"]);
  const long long now = static_cast<long long>(c.breaches.size());
  ctx.db.exec("UPDATE monitored_emails SET breach_count = ?, breach_summary = ?, check_mode = ?, last_checked = NOW() WHERE id = ? AND user_id = ?",
              {std::to_string(now), summarizeBreaches(c.breaches), c.mode, std::to_string(rowId), std::to_string(userId)});
  if (now > before)
    createAlert(ctx.db, ctx.cfg, userId, "breach_found", "high",
                email + " was found in " + std::to_string(now) + (now == 1 ? " known breach: " : " known breaches: ") + summarizeBreaches(c.breaches));
  return json{{"ok", true}, {"mode", c.mode}, {"count", now}, {"breaches", breachesToJson(c.breaches)}};
}

json emailRow(const Row& r) {
  return json{{"id", std::stoll(r.at("id"))}, {"email", r.at("email")}, {"breach_count", std::stoll(r.at("breach_count"))},
              {"summary", r.at("breach_summary")}, {"mode", r.at("check_mode")}, {"last_checked", r.at("last_checked")}};
}
}  // namespace

void registerCheckRoutes(App& app, Ctx& ctx) {
  // Password checker: local rules + leak check. The password is never saved or logged.
  CROW_ROUTE(app, "/api/password/check").methods("POST"_method)([&ctx](const crow::request& req) {
    return safe([&]() -> crow::response {
      auto body = parseBody(req);
      if (!body) return errorResp(400, "Send a JSON body.");
      std::string pw = jstr(*body, "password");
      if (pw.empty()) return errorResp(400, "Enter a password to check.");
      if (pw.size() > 128) return errorResp(400, "Password must be at most 128 characters.");
      auto s = checkPasswordStrength(pw);
      auto leak = checkPwnedPassword(ctx.cfg, pw);
      json out{{"score", s.score}, {"level", s.level}, {"common", s.common}, {"issues", s.issues},
               {"leak", {{"checked", leak.ok}, {"count", leak.count}, {"error", leak.error}}}};
      return jsonResp(200, out);
    });
  });

  // Quick breach check for any e-mail (nothing is saved).
  CROW_ROUTE(app, "/api/breach/check").methods("POST"_method)([&ctx](const crow::request& req) {
    return safe([&]() -> crow::response {
      REQUIRE_USER(user)
      auto body = parseBody(req);
      if (!body) return errorResp(400, "Send a JSON body.");
      std::string email = toLower(jstr(*body, "email"));
      if (!isValidEmail(email)) return errorResp(400, "Enter a valid e-mail address.");
      EmailCheck c = checkEmailBreaches(ctx.cfg, email);
      if (!c.ok) return errorResp(502, c.error);
      return jsonResp(200, json{{"email", email}, {"mode", c.mode}, {"count", c.breaches.size()}, {"breaches", breachesToJson(c.breaches)}});
    });
  });

  CROW_ROUTE(app, "/api/emails")([&ctx](const crow::request& req) {
    return safe([&]() -> crow::response {
      REQUIRE_USER(user)
      auto rows = ctx.db.query("SELECT id, email, breach_count, breach_summary, check_mode, last_checked FROM monitored_emails WHERE user_id = ? ORDER BY id",
                               {std::to_string(user->id)});
      json list = json::array();
      for (auto& r : rows) list.push_back(emailRow(r));
      return jsonResp(200, json{{"emails", list}});
    });
  });

  CROW_ROUTE(app, "/api/emails").methods("POST"_method)([&ctx](const crow::request& req) {
    return safe([&]() -> crow::response {
      REQUIRE_USER(user)
      auto body = parseBody(req);
      if (!body) return errorResp(400, "Send a JSON body.");
      std::string email = toLower(jstr(*body, "email"));
      if (!isValidEmail(email)) return errorResp(400, "Enter a valid e-mail address.");
      auto cnt = ctx.db.query("SELECT COUNT(*) AS c FROM monitored_emails WHERE user_id = ?", {std::to_string(user->id)});
      if (!cnt.empty() && std::stoll(cnt[0]["c"]) >= 5) return errorResp(400, "You can monitor up to 5 e-mail addresses.");
      if (!ctx.db.query("SELECT id FROM monitored_emails WHERE user_id = ? AND email = ?", {std::to_string(user->id), email}).empty())
        return errorResp(409, "This e-mail is already monitored.");
      auto res = ctx.db.exec("INSERT INTO monitored_emails (user_id, email) VALUES (?, ?)", {std::to_string(user->id), email});
      json result = checkAndStore(ctx, user->id, static_cast<long long>(res.insertId), email);
      return jsonResp(201, json{{"id", res.insertId}, {"email", email}, {"check", result}});
    });
  });

  CROW_ROUTE(app, "/api/emails/<int>/recheck").methods("POST"_method)([&ctx](const crow::request& req, int id) {
    return safe([&]() -> crow::response {
      REQUIRE_USER(user)
      auto rows = ctx.db.query("SELECT email FROM monitored_emails WHERE id = ? AND user_id = ?", {std::to_string(id), std::to_string(user->id)});
      if (rows.empty()) return errorResp(404, "E-mail not found.");
      json result = checkAndStore(ctx, user->id, id, rows[0]["email"]);
      if (!result["ok"].get<bool>()) return errorResp(502, result["error"].get<std::string>());
      return jsonResp(200, result);
    });
  });

  CROW_ROUTE(app, "/api/emails/<int>").methods("DELETE"_method)([&ctx](const crow::request& req, int id) {
    return safe([&]() -> crow::response {
      REQUIRE_USER(user)
      auto res = ctx.db.exec("DELETE FROM monitored_emails WHERE id = ? AND user_id = ?", {std::to_string(id), std::to_string(user->id)});
      if (res.affected == 0) return errorResp(404, "E-mail not found.");
      return jsonResp(200, json{{"ok", true}});
    });
  });
}

}  // namespace bg
