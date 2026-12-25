#pragma once
#include "config.hpp"
#include "db.hpp"

namespace bg {
struct Ctx {
  Config cfg;
  Db db;
  explicit Ctx(const Config& c) : cfg(c), db(c) {}
};
}  // namespace bg
