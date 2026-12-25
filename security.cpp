#include "security.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <cctype>
#include <regex>
#include <set>
#include <sstream>
#include <stdexcept>

namespace bg {

namespace {
constexpr int kIterations = 120000;

std::string toHex(const unsigned char* d, size_t n) {
  static const char* h = "0123456789abcdef";
  std::string s;
  s.reserve(n * 2);
  for (size_t i = 0; i < n; ++i) {
    s.push_back(h[d[i] >> 4]);
    s.push_back(h[d[i] & 15]);
  }
  return s;
}

std::vector<unsigned char> fromHex(const std::string& s) {
  std::vector<unsigned char> out;
  for (size_t i = 0; i + 1 < s.size(); i += 2) out.push_back(static_cast<unsigned char>(std::stoi(s.substr(i, 2), nullptr, 16)));
  return out;
}

const std::set<std::string>& commonPasswords() {
  static const std::set<std::string> c = {
      "password", "password1", "password123", "123456", "1234567", "12345678", "123456789", "1234567890",
      "qwerty", "qwerty123", "qwertyuiop", "abc123", "111111", "000000", "123123", "iloveyou", "admin",
      "admin123", "welcome", "welcome1", "login", "letmein", "monkey", "dragon", "football", "baseball",
      "master", "sunshine", "princess", "shadow", "superman", "michael", "trustno1", "passw0rd", "p@ssw0rd",
      "p@ssword", "pakistan", "pakistan123", "islamabad", "karachi", "lahore", "allah123", "bismillah",
      "123456a", "a123456", "1q2w3e4r", "zaq12wsx", "asdfgh", "asdfghjkl", "zxcvbnm", "654321", "987654321",
      "changeme", "default", "test", "test123", "guest", "root", "toor", "hello", "hello123", "freedom"};
  return c;
}
}  // namespace

std::string toLower(std::string s) {
  std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return std::tolower(c); });
  return s;
}

std::string randomHex(size_t bytes) {
  std::vector<unsigned char> buf(bytes);
  if (RAND_bytes(buf.data(), static_cast<int>(bytes)) != 1) throw std::runtime_error("RAND_bytes failed");
  return toHex(buf.data(), bytes);
}

std::string sha1HexUpper(const std::string& data) {
  unsigned char md[EVP_MAX_MD_SIZE];
  unsigned int len = 0;
  EVP_Digest(data.data(), data.size(), md, &len, EVP_sha1(), nullptr);
  std::string hex = toHex(md, len);
  std::transform(hex.begin(), hex.end(), hex.begin(), [](unsigned char c) { return std::toupper(c); });
  return hex;
}

std::string hashPassword(const std::string& password) {
  unsigned char salt[16];
  if (RAND_bytes(salt, sizeof(salt)) != 1) throw std::runtime_error("RAND_bytes failed");
  unsigned char out[32];
  PKCS5_PBKDF2_HMAC(password.c_str(), static_cast<int>(password.size()), salt, sizeof(salt), kIterations,
                    EVP_sha256(), sizeof(out), out);
  std::ostringstream ss;
  ss << "pbkdf2_sha256$" << kIterations << "$" << toHex(salt, sizeof(salt)) << "$" << toHex(out, sizeof(out));
  return ss.str();
}

bool verifyPassword(const std::string& password, const std::string& stored) {
  std::vector<std::string> parts;
  std::stringstream ss(stored);
  std::string p;
  while (std::getline(ss, p, '$')) parts.push_back(p);
  if (parts.size() != 4 || parts[0] != "pbkdf2_sha256") return false;
  int iter = 0;
  try { iter = std::stoi(parts[1]); } catch (...) { return false; }
  auto salt = fromHex(parts[2]);
  auto expected = fromHex(parts[3]);
  if (salt.empty() || expected.empty() || iter <= 0) return false;
  std::vector<unsigned char> out(expected.size());
  PKCS5_PBKDF2_HMAC(password.c_str(), static_cast<int>(password.size()), salt.data(), static_cast<int>(salt.size()),
                    iter, EVP_sha256(), static_cast<int>(out.size()), out.data());
  return CRYPTO_memcmp(out.data(), expected.data(), out.size()) == 0;  // constant-time compare
}

bool isValidEmail(const std::string& email) {
  if (email.size() < 5 || email.size() > 254) return false;
  static const std::regex re(R"(^[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}$)");
  return std::regex_match(email, re);
}

StrengthResult checkPasswordStrength(const std::string& pw) {
  StrengthResult r;
  const size_t len = pw.size();
  bool lower = false, upper = false, digit = false, symbol = false;
  for (unsigned char c : pw) {
    if (std::islower(c)) lower = true;
    else if (std::isupper(c)) upper = true;
    else if (std::isdigit(c)) digit = true;
    else symbol = true;
  }
  int score = 0;
  if (len >= 12) score += 40;
  else if (len >= 8) score += 25;
  else score += static_cast<int>(len) * 3;
  score += (lower ? 15 : 0) + (upper ? 15 : 0) + (digit ? 15 : 0) + (symbol ? 15 : 0);
  // Length matters most: a short password can never be rated better than "weak",
  // and nothing under 12 characters is rated "strong".
  if (len < 8) score = std::min(score, 30);
  else if (len < 12) score = std::min(score, 69);

  if (len < 8) r.issues.push_back("Use at least 8 characters (12 or more is better).");
  else if (len < 12) r.issues.push_back("Longer is safer: try 12 or more characters.");
  if (!lower) r.issues.push_back("Add lower case letters.");
  if (!upper) r.issues.push_back("Add upper case letters.");
  if (!digit) r.issues.push_back("Add digits.");
  if (!symbol) r.issues.push_back("Add symbols such as ! @ # $.");

  if (commonPasswords().count(toLower(pw))) {
    r.common = true;
    score = std::min(score, 10);
    r.issues.insert(r.issues.begin(), "This is a very common password. Attackers try it first.");
  }
  r.score = std::max(0, std::min(100, score));
  r.level = r.score < 40 ? "weak" : (r.score < 70 ? "medium" : "strong");
  return r;
}

}  // namespace bg
