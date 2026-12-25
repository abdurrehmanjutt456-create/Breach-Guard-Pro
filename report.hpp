// Advice texts and the downloadable security report (Module 4).
#pragma once
#include <string>
#include <vector>

#include "db.hpp"
#include "detection.hpp"

namespace bg {
std::vector<std::string> buildAdvice(const Risk& risk, const std::string& passwordStatus, long long monitoredCount);
std::string buildReport(Db& db, long long userId);
}  // namespace bg
