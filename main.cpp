// Breach Guard Pro - server start-up.
#include <iostream>

#include "config.hpp"
#include "context.hpp"
#include "routes.hpp"
#include "security.hpp"

using namespace bg;

static crow::response serveFile(const std::string& dir, const std::string& name) {
  // Only plain file names are allowed (no folders, no "..").
  if (name.empty() || name.find('/') != std::string::npos || name.find('\\') != std::string::npos || name.find("..") != std::string::npos)
    return crow::response(404);
  crow::response res;
  res.set_static_file_info_unsafe(dir + "/" + name);  // name was checked above
  res.set_header("X-Content-Type-Options", "nosniff");
  return res;
}

int main() {
  try {
    Config cfg = Config::load();
    if (cfg.jwtSecret.size() < 16) {
      cfg.jwtSecret = randomHex(32);
      std::cout << "[warning] JWT_SECRET is not set. A random secret was created; everyone must log in again after a restart.\n";
    }
    if (cfg.hibpKey.empty())
      std::cout << "[info] HIBP_API_KEY is not set: e-mail checks run in DEMO mode (sample data). Password leak checks still use the real free API.\n";
    if (cfg.smtpUrl.empty())
      std::cout << "[info] SMTP_URL is not set: alert e-mails are only printed here, not sent.\n";

    Ctx ctx(cfg);
    ctx.db.runScript(cfg.sqlDir + "/schema.sql");

    // Create the first administrator if none exists.
    auto admins = ctx.db.query("SELECT id FROM users WHERE role = 'admin' LIMIT 1");
    if (admins.empty()) {
      ctx.db.exec("INSERT INTO users (username, email, password_hash, role) VALUES ('admin', ?, ?, 'admin')",
                  {toLower(cfg.adminEmail), hashPassword(cfg.adminPassword)});
      std::cout << "[info] Admin account created: " << cfg.adminEmail << " (change the password with ADMIN_PASSWORD before real use).\n";
    }

    App app;
    registerAuthRoutes(app, ctx);
    registerCheckRoutes(app, ctx);
    registerMonitorRoutes(app, ctx);
    registerDashboardRoutes(app, ctx);

    CROW_ROUTE(app, "/")([&cfg]() { return serveFile(cfg.webDir, "index.html"); });
    CROW_ROUTE(app, "/assets/<string>")([&cfg](const std::string& name) { return serveFile(cfg.webDir, name); });

    std::cout << "Breach Guard Pro is running on http://localhost:" << cfg.port << "\n";
    app.loglevel(crow::LogLevel::Warning);
    app.port(static_cast<uint16_t>(cfg.port)).multithreaded().run();
  } catch (const std::exception& e) {
    std::cerr << "Fatal error: " << e.what() << "\n";
    return 1;
  }
  return 0;
}
