// Login monitor, suspicious activity rules, alerts and the 0-100 risk score (Module 3).
#pragma once
#include <string>
#include <vector>

#include "config.hpp"
#include "db.hpp"

namespace bg {

struct RiskFactor {
  std::string name;
  int points = 0;
  std::string detail;
};

struct Risk {
  int score = 0;            // 0 (safe) - 100 (very risky)
  std::string level;        // "low", "medium", "high"
  std::vector<RiskFactor> factors;
};

std::string riskLevel(int score);

// Saves an alert and e-mails the user (in the background).
void createAlert(Db& db, const Config& cfg, long long userId, const std::string& type,
                 const std::string& severity, const std::string& message);

// Saves a login attempt, then runs the detection rules on it.
// userId = 0 when the e-mail does not belong to any account.
void recordLogin(Db& db, const Config& cfg, long long userId, const std::string& email,
                 const std::string& ip, bool success);

Risk computeRisk(Db& db, long long userId);

}  // namespace bg
