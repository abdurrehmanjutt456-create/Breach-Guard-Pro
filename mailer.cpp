#include "mailer.hpp"

#include <curl/curl.h>

#include <algorithm>
#include <cstring>
#include <iostream>

namespace bg {

namespace {
struct Upload {
  std::string data;
  size_t pos = 0;
};
size_t readCb(char* ptr, size_t size, size_t nmemb, void* userp) {
  auto* up = static_cast<Upload*>(userp);
  size_t room = size * nmemb;
  size_t n = std::min(room, up->data.size() - up->pos);
  if (n) { std::memcpy(ptr, up->data.data() + up->pos, n); up->pos += n; }
  return n;
}
}  // namespace

bool sendMail(const Config& cfg, const std::string& to, const std::string& subject, const std::string& body) {
  if (cfg.smtpUrl.empty()) {
    std::cout << "[mail not sent - SMTP_URL not set] to=" << to << " subject=\"" << subject << "\"\n";
    return false;
  }
  Upload up;
  up.data = "To: " + to + "\r\nFrom: " + cfg.smtpFrom + "\r\nSubject: " + subject + "\r\n\r\n" + body + "\r\n";
  CURL* curl = curl_easy_init();
  if (!curl) return false;
  curl_slist* rcpt = curl_slist_append(nullptr, to.c_str());
  curl_easy_setopt(curl, CURLOPT_URL, cfg.smtpUrl.c_str());
  if (!cfg.smtpUser.empty()) {
    curl_easy_setopt(curl, CURLOPT_USERNAME, cfg.smtpUser.c_str());
    curl_easy_setopt(curl, CURLOPT_PASSWORD, cfg.smtpPass.c_str());
  }
  curl_easy_setopt(curl, CURLOPT_MAIL_FROM, ("<" + cfg.smtpFrom + ">").c_str());
  curl_easy_setopt(curl, CURLOPT_MAIL_RCPT, rcpt);
  curl_easy_setopt(curl, CURLOPT_READFUNCTION, readCb);
  curl_easy_setopt(curl, CURLOPT_READDATA, &up);
  curl_easy_setopt(curl, CURLOPT_UPLOAD, 1L);
  curl_easy_setopt(curl, CURLOPT_USE_SSL, static_cast<long>(CURLUSESSL_TRY));
  curl_easy_setopt(curl, CURLOPT_TIMEOUT, 20L);
  CURLcode rc = curl_easy_perform(curl);
  if (rc != CURLE_OK) std::cerr << "[mail error] " << curl_easy_strerror(rc) << "\n";
  curl_slist_free_all(rcpt);
  curl_easy_cleanup(curl);
  return rc == CURLE_OK;
}

}  // namespace bg
