// Alert e-mails over SMTP using libcurl (Module 3).
#pragma once
#include <string>

#include "config.hpp"

namespace bg {
// Returns true if a real e-mail was sent. Without SMTP settings the message is only printed (demo mode).
bool sendMail(const Config& cfg, const std::string& to, const std::string& subject, const std::string& body);
}  // namespace bg
