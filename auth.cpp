#include "auth.hpp"

#include <jwt-cpp/jwt.h>

#include <chrono>

namespace bg {

std::string makeToken(const Ctx& ctx, const AuthUser& u) {
  const auto now = std::chrono::system_clock::now();
  return jwt::create()
      .set_issuer("breachguard")
      .set_type("JWT")
      .set_issued_at(now)
      .set_expires_at(now + std::chrono::hours(8))
      .set_payload_claim("uid", jwt::claim(std::to_string(u.id)))
      .sign(jwt::algorithm::hs256{ctx.cfg.jwtSecret});
}

std::optional<AuthUser> authenticate(Ctx& ctx, const crow::request& req) {
  std::string h = req.get_header_value("Authorization");
  if (h.rfind("Bearer ", 0) != 0) return std::nullopt;
  const std::string token = h.substr(7);
  long long uid = 0;
  try {
    auto decoded = jwt::decode(token);
    jwt::verify().allow_algorithm(jwt::algorithm::hs256{ctx.cfg.jwtSecret}).with_issuer("breachguard").verify(decoded);
    uid = std::stoll(decoded.get_payload_claim("uid").as_string());
  } catch (...) {
    return std::nullopt;
  }
  auto rows = ctx.db.query("SELECT id, username, email, role, is_blocked FROM users WHERE id = ?", {std::to_string(uid)});
  if (rows.empty() || rows[0]["is_blocked"] == "1") return std::nullopt;
  AuthUser u;
  u.id = std::stoll(rows[0]["id"]);
  u.username = rows[0]["username"];
  u.email = rows[0]["email"];
  u.role = rows[0]["role"];
  return u;
}

crow::response jsonResp(int code, const json& body) {
  crow::response r(code, body.dump());
  r.set_header("Content-Type", "application/json");
  return r;
}

crow::response errorResp(int code, const std::string& message) { return jsonResp(code, json{{"error", message}}); }

std::string clientIp(const Ctx& ctx, const crow::request& req) {
  if (ctx.cfg.trustProxy) {
    std::string xff = req.get_header_value("X-Forwarded-For");
    if (!xff.empty()) {
      auto comma = xff.find(',');
      std::string first = xff.substr(0, comma);
      while (!first.empty() && first.front() == ' ') first.erase(first.begin());
      if (!first.empty() && first.size() <= 45) return first;
    }
  }
  return req.remote_ip_address;
}

std::optional<json> parseBody(const crow::request& req) {
  json j = json::parse(req.body, nullptr, false);
  if (j.is_discarded() || !j.is_object()) return std::nullopt;
  return j;
}

json userToJson(const AuthUser& u) {
  return json{{"id", u.id}, {"username", u.username}, {"email", u.email}, {"role", u.role}};
}

std::string jstr(const json& j, const char* key) {
  auto it = j.find(key);
  return (it != j.end() && it->is_string()) ? it->get<std::string>() : std::string();
}

}  // namespace bg
