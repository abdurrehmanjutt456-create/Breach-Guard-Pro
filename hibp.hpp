// Breach and password leak checks using the Have I Been Pwned API (Module 2).
#pragma once
#include <string>
#include <vector>

#include "config.hpp"

namespace bg {

struct Breach {
  std::string name, title, date;
  std::vector<std::string> classes;
};

struct EmailCheck {
  bool ok = false;          // false = could not check (see error)
  std::string mode;         // "live" (real API) or "demo" (no API key set)
  std::string error;
  std::vector<Breach> breaches;
};

struct PwnedResult {
  bool ok = false;
  long count = 0;           // how many times the password appears in known leaks
  std::string error;
};

// Reads a "SUFFIX:COUNT" list and returns the count for the given suffix (0 if absent).
long parsePwnedRange(const std::string& body, const std::string& suffix);
// Turns the JSON array returned by the API into a list of breaches.
std::vector<Breach> parseBreachJson(const std::string& body);

// k-anonymity: only the first 5 characters of the SHA-1 hash leave this computer.
PwnedResult checkPwnedPassword(const Config& cfg, const std::string& password);
EmailCheck checkEmailBreaches(const Config& cfg, const std::string& email);

// "Adobe (2013); LinkedIn (2012)" - short text saved in the database.
std::string summarizeBreaches(const std::vector<Breach>& b);

}  // namespace bg
