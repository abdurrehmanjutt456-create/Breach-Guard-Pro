// Database layer (Module 1 + 3 + 4 use it). Every query uses prepared statements,
// so user input can never change the SQL (protection against SQL injection).
#pragma once
#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <vector>

#include "config.hpp"

namespace bg {

using Row = std::map<std::string, std::string>;

struct ExecResult {
  uint64_t affected = 0;
  uint64_t insertId = 0;
};

class Db {
 public:
  explicit Db(const Config& cfg);
  ~Db();
  Db(const Db&) = delete;
  Db& operator=(const Db&) = delete;

  // SELECT: returns all rows. NULL values come back as an empty string.
  std::vector<Row> query(const std::string& sql, const std::vector<std::string>& params = {});
  // INSERT / UPDATE / DELETE.
  ExecResult exec(const std::string& sql, const std::vector<std::string>& params = {});
  // Runs every statement of a .sql file (used for the schema).
  void runScript(const std::string& path);

 private:
  std::vector<Row> run(const std::string& sql, const std::vector<std::string>& params, ExecResult* out);
  void connect();
  Config cfg_;
  void* conn_ = nullptr;  // MYSQL* (kept opaque so MySQL and MariaDB headers both work)
  std::mutex mu_;
};

}  // namespace bg
