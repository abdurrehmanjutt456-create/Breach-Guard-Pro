// Module 3: login history and alerts (the detection rules live in detection.cpp).
#include "routes.hpp"

namespace bg {

void registerMonitorRoutes(App& app, Ctx& ctx) {
  CROW_ROUTE(app, "/api/logins")([&ctx](const crow::request& req) {
    return safe([&]() -> crow::response {
      REQUIRE_USER(user)
      auto rows = ctx.db.query("SELECT created_at, ip, success FROM login_logs WHERE user_id = ? ORDER BY id DESC LIMIT 50",
                               {std::to_string(user->id)});
      json list = json::array();
      for (auto& r : rows) list.push_back({{"time", r["created_at"]}, {"ip", r["ip"]}, {"success", r["success"] == "1"}});
      return jsonResp(200, json{{"logins", list}});
    });
  });

  CROW_ROUTE(app, "/api/alerts")([&ctx](const crow::request& req) {
    return safe([&]() -> crow::response {
      REQUIRE_USER(user)
      auto rows = ctx.db.query("SELECT id, type, severity, message, emailed, created_at FROM alerts WHERE user_id = ? ORDER BY id DESC LIMIT 50",
                               {std::to_string(user->id)});
      json list = json::array();
      for (auto& r : rows)
        list.push_back({{"id", std::stoll(r["id"])}, {"type", r["type"]}, {"severity", r["severity"]}, {"message", r["message"]},
                        {"emailed", r["emailed"] == "1"}, {"time", r["created_at"]}});
      return jsonResp(200, json{{"alerts", list}});
    });
  });
}

}  // namespace bg
