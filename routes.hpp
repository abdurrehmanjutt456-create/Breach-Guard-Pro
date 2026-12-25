#pragma once
#include <iostream>

#include "auth.hpp"
#include "context.hpp"
#include "crow.h"

namespace bg {

using App = crow::SimpleApp;

void registerAuthRoutes(App& app, Ctx& ctx);       // Module 1: sign up, login, admin panel
void registerCheckRoutes(App& app, Ctx& ctx);      // Module 2: breach and password checkers
void registerMonitorRoutes(App& app, Ctx& ctx);    // Module 3: login history and alerts
void registerDashboardRoutes(App& app, Ctx& ctx);  // Module 4: dashboard and report

// Runs a handler and turns any exception (for example a database error) into a clean 500 reply.
template <class F>
crow::response safe(F&& f) {
  try {
    return f();
  } catch (const std::exception& e) {
    std::cerr << "[error] " << e.what() << "\n";
    return errorResp(500, "Something went wrong on the server. Please try again.");
  }
}

#define REQUIRE_USER(var)                                   \
  auto var = authenticate(ctx, req);                        \
  if (!var) return errorResp(401, "Please log in again.");

#define REQUIRE_ADMIN(var)                                  \
  REQUIRE_USER(var)                                         \
  if (!var->isAdmin()) return errorResp(403, "Administrators only.");

}  // namespace bg
