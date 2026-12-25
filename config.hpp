// Settings are read from environment variables so no secrets are written in the code.
#pragma once
#include <cstdlib>
#include <string>

#ifndef BG_WEB_DIR
#define BG_WEB_DIR "web"
#endif
#ifndef BG_SQL_DIR
#define BG_SQL_DIR "sql"
#endif

namespace bg {

inline std::string env(const char* key, const std::string& fallback = "") {
  const char* v = std::getenv(key);
  return (v && *v) ? std::string(v) : fallback;
}

struct Config {
  int port = 8080;
  std::string dbHost, dbUser, dbPass, dbName;
  unsigned dbPort = 3306;
  std::string jwtSecret;
  std::string hibpKey;                 // Have I Been Pwned API key (needed for e-mail checks)
  std::string hibpBase, pwnedBase;     // API base URLs (can be changed for testing)
  std::string smtpUrl, smtpUser, smtpPass, smtpFrom;  // optional e-mail alerts
  std::string adminEmail, adminPassword;
  std::string webDir, sqlDir;
  bool trustProxy = false;             // use X-Forwarded-For when behind a proxy
  int unusualStart = 0, unusualEnd = 6;  // login hours treated as unusual (0-5)

  static Config load() {
    Config c;
    c.port = std::stoi(env("PORT", "8080"));
    c.dbHost = env("DB_HOST", "127.0.0.1");
    c.dbPort = static_cast<unsigned>(std::stoi(env("DB_PORT", "3306")));
    c.dbUser = env("DB_USER", "bguser");
    c.dbPass = env("DB_PASS", "bgpass");
    c.dbName = env("DB_NAME", "breachguard");
    c.jwtSecret = env("JWT_SECRET");
    c.hibpKey = env("HIBP_API_KEY");
    c.hibpBase = env("HIBP_BASE_URL", "https://haveibeenpwned.com/api/v3");
    c.pwnedBase = env("PWNED_BASE_URL", "https://api.pwnedpasswords.com");
    c.smtpUrl = env("SMTP_URL");
    c.smtpUser = env("SMTP_USER");
    c.smtpPass = env("SMTP_PASS");
    c.smtpFrom = env("SMTP_FROM", c.smtpUser);
    c.adminEmail = env("ADMIN_EMAIL", "admin@breachguard.local");
    c.adminPassword = env("ADMIN_PASSWORD", "Admin@12345");
    c.webDir = env("WEB_DIR", BG_WEB_DIR);
    c.sqlDir = env("SQL_DIR", BG_SQL_DIR);
    c.trustProxy = env("TRUST_PROXY") == "1";
    c.unusualStart = std::stoi(env("UNUSUAL_START", "0"));
    c.unusualEnd = std::stoi(env("UNUSUAL_END", "6"));
    return c;
  }
};

}  // namespace bg
