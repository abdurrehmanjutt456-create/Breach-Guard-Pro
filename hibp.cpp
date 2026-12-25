#include "hibp.hpp"

#include <curl/curl.h>

#include <nlohmann/json.hpp>
#include <sstream>

#include "security.hpp"

namespace bg {

namespace {

size_t writeCb(char* ptr, size_t size, size_t nmemb, void* userdata) {
  static_cast<std::string*>(userdata)->append(ptr, size * nmemb);
  return size * nmemb;
}

struct HttpResult {
  bool ok = false;
  long status = 0;
  std::string body, error;
};

HttpResult httpGet(const std::string& url, const std::vector<std::string>& headers) {
  HttpResult r;
  CURL* curl = curl_easy_init();
  if (!curl) { r.error = "curl init failed"; return r; }
  curl_slist* hs = nullptr;
  for (auto& h : headers) hs = curl_slist_append(hs, h.c_str());
  curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
  curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hs);
  curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, writeCb);
  curl_easy_setopt(curl, CURLOPT_WRITEDATA, &r.body);
  curl_easy_setopt(curl, CURLOPT_TIMEOUT, 8L);
  curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 5L);
  curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
  CURLcode rc = curl_easy_perform(curl);
  if (rc == CURLE_OK) {
    r.ok = true;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &r.status);
  } else {
    r.error = curl_easy_strerror(rc);
  }
  curl_slist_free_all(hs);
  curl_easy_cleanup(curl);
  return r;
}

std::string urlEncode(const std::string& s) {
  CURL* curl = curl_easy_init();
  char* e = curl_easy_escape(curl, s.c_str(), static_cast<int>(s.size()));
  std::string out = e ? e : "";
  curl_free(e);
  curl_easy_cleanup(curl);
  return out;
}

// Used when no API key is set, so the project can be demonstrated offline.
std::vector<Breach> demoBreaches(const std::string& email) {
  std::string e = toLower(email);
  bool hit = false;
  for (const char* k : {"pwned", "breach", "leak", "test"})
    if (e.find(k) != std::string::npos) hit = true;
  if (!hit) return {};
  return {{"DemoShop", "DemoShop (sample data)", "2019-03-12", {"Email addresses", "Passwords"}},
          {"DemoForum", "DemoForum (sample data)", "2021-08-04", {"Email addresses", "Usernames", "IP addresses"}}};
}

}  // namespace

long parsePwnedRange(const std::string& body, const std::string& suffix) {
  std::stringstream ss(body);
  std::string line;
  while (std::getline(ss, line)) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    auto colon = line.find(':');
    if (colon == std::string::npos) continue;
    if (line.substr(0, colon) == suffix) {
      try { return std::stol(line.substr(colon + 1)); } catch (...) { return 0; }
    }
  }
  return 0;
}

std::vector<Breach> parseBreachJson(const std::string& body) {
  std::vector<Breach> out;
  auto j = nlohmann::json::parse(body, nullptr, false);
  if (j.is_discarded() || !j.is_array()) return out;
  for (auto& item : j) {
    Breach b;
    b.name = item.value("Name", "");
    b.title = item.value("Title", b.name);
    b.date = item.value("BreachDate", "");
    if (item.contains("DataClasses") && item["DataClasses"].is_array())
      for (auto& c : item["DataClasses"]) if (c.is_string()) b.classes.push_back(c.get<std::string>());
    if (!b.name.empty()) out.push_back(std::move(b));
  }
  return out;
}

PwnedResult checkPwnedPassword(const Config& cfg, const std::string& password) {
  PwnedResult r;
  const std::string hash = sha1HexUpper(password);
  const std::string prefix = hash.substr(0, 5), suffix = hash.substr(5);
  auto res = httpGet(cfg.pwnedBase + "/range/" + prefix, {"User-Agent: BreachGuardPro-StudentProject", "Add-Padding: true"});
  if (!res.ok) { r.error = "Leak database not reachable: " + res.error; return r; }
  if (res.status != 200) { r.error = "Leak database returned HTTP " + std::to_string(res.status); return r; }
  r.ok = true;
  r.count = parsePwnedRange(res.body, suffix);
  return r;
}

EmailCheck checkEmailBreaches(const Config& cfg, const std::string& email) {
  EmailCheck r;
  if (cfg.hibpKey.empty()) {
    r.ok = true;
    r.mode = "demo";
    r.breaches = demoBreaches(email);
    return r;
  }
  r.mode = "live";
  auto res = httpGet(cfg.hibpBase + "/breachedaccount/" + urlEncode(email) + "?truncateResponse=false",
                     {"hibp-api-key: " + cfg.hibpKey, "User-Agent: BreachGuardPro-StudentProject"});
  if (!res.ok) { r.error = "Breach service not reachable: " + res.error; return r; }
  if (res.status == 404) { r.ok = true; return r; }  // 404 means "not found in any breach"
  if (res.status == 200) { r.ok = true; r.breaches = parseBreachJson(res.body); return r; }
  if (res.status == 401) r.error = "The Have I Been Pwned API key is not valid.";
  else if (res.status == 429) r.error = "Too many requests. Please try again in a minute.";
  else r.error = "Breach service returned HTTP " + std::to_string(res.status);
  return r;
}

std::string summarizeBreaches(const std::vector<Breach>& b) {
  std::string s;
  for (auto& x : b) {
    if (!s.empty()) s += "; ";
    s += x.name;
    if (x.date.size() >= 4) s += " (" + x.date.substr(0, 4) + ")";
    if (s.size() > 1400) { s += "..."; break; }
  }
  return s;
}

}  // namespace bg
