// Login tokens (JWT) and request helpers (Module 1).
#pragma once
#include <nlohmann/json.hpp>
#include <optional>
#include <string>

#include "crow.h"
#include "context.hpp"

namespace bg {

using json = nlohmann::json;

struct AuthUser {
  long long id = 0;
  std::string username, email, role;
  bool isAdmin() const { return role == "admin"; }
};

std::string makeToken(const Ctx& ctx, const AuthUser& u);
// Reads "Authorization: Bearer <token>", checks it and loads the user from the database.
// Returns nothing if the token is missing, invalid, expired, or the account is blocked/deleted.
std::optional<AuthUser> authenticate(Ctx& ctx, const crow::request& req);

crow::response jsonResp(int code, const json& body);
crow::response errorResp(int code, const std::string& message);
std::string clientIp(const Ctx& ctx, const crow::request& req);
std::optional<json> parseBody(const crow::request& req);
json userToJson(const AuthUser& u);
// Reads a string field from a JSON object; returns "" if it is missing or not a string.
std::string jstr(const json& j, const char* key);

}  // namespace bg
