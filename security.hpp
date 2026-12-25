// Password hashing (Module 1) and password / e-mail checks (Module 2).
#pragma once
#include <string>
#include <vector>

namespace bg {

std::string randomHex(size_t bytes);
std::string sha1HexUpper(const std::string& data);

// Format: pbkdf2_sha256$iterations$saltHex$hashHex  (the real password is never stored)
std::string hashPassword(const std::string& password);
bool verifyPassword(const std::string& password, const std::string& stored);

bool isValidEmail(const std::string& email);
std::string toLower(std::string s);

struct StrengthResult {
  int score = 0;               // 0 - 100
  std::string level;           // "weak", "medium" or "strong"
  bool common = false;         // appears in the common-password list
  std::vector<std::string> issues;
};
StrengthResult checkPasswordStrength(const std::string& password);

}  // namespace bg
