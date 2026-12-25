#include "db.hpp"

#include <mysql.h>

#include <algorithm>
#include <cstring>
#include <fstream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <type_traits>

namespace bg {

namespace {
struct ThreadInit {
  ThreadInit() { mysql_thread_init(); }
  ~ThreadInit() { mysql_thread_end(); }
};
struct StmtCloser {
  void operator()(MYSQL_STMT* s) const { if (s) mysql_stmt_close(s); }
};
struct ResCloser {
  void operator()(MYSQL_RES* r) const { if (r) mysql_free_result(r); }
};
constexpr unsigned long kBuf = 8192;
}  // namespace

Db::Db(const Config& cfg) : cfg_(cfg) { connect(); }

Db::~Db() {
  if (conn_) mysql_close(static_cast<MYSQL*>(conn_));
}

void Db::connect() {
  if (conn_) mysql_close(static_cast<MYSQL*>(conn_));
  MYSQL* m = mysql_init(nullptr);
  conn_ = m;
  if (!m) throw std::runtime_error("mysql_init failed");
  mysql_options(m, MYSQL_SET_CHARSET_NAME, "utf8mb4");
  if (!mysql_real_connect(m, cfg_.dbHost.c_str(), cfg_.dbUser.c_str(), cfg_.dbPass.c_str(),
                          cfg_.dbName.c_str(), cfg_.dbPort, nullptr, 0)) {
    std::string msg = mysql_error(m);
    mysql_close(m);
    conn_ = nullptr;
    throw std::runtime_error("Database connection failed: " + msg);
  }
}

std::vector<Row> Db::query(const std::string& sql, const std::vector<std::string>& params) {
  return run(sql, params, nullptr);
}

ExecResult Db::exec(const std::string& sql, const std::vector<std::string>& params) {
  ExecResult r;
  run(sql, params, &r);
  return r;
}

std::vector<Row> Db::run(const std::string& sql, const std::vector<std::string>& params, ExecResult* out) {
  static thread_local ThreadInit threadInit;
  (void)threadInit;
  std::lock_guard<std::mutex> lock(mu_);
  if (!conn_ || mysql_ping(static_cast<MYSQL*>(conn_)) != 0) connect();

  std::unique_ptr<MYSQL_STMT, StmtCloser> st(mysql_stmt_init(static_cast<MYSQL*>(conn_)));
  if (!st) throw std::runtime_error("mysql_stmt_init failed");
  if (mysql_stmt_prepare(st.get(), sql.c_str(), static_cast<unsigned long>(sql.size())))
    throw std::runtime_error(std::string("SQL prepare error: ") + mysql_stmt_error(st.get()));

  // Bind the parameters (all sent as strings; the server converts them).
  const size_t n = params.size();
  std::vector<MYSQL_BIND> pb(n);
  std::vector<unsigned long> lens(n);
  if (n) std::memset(pb.data(), 0, sizeof(MYSQL_BIND) * n);
  for (size_t i = 0; i < n; ++i) {
    lens[i] = static_cast<unsigned long>(params[i].size());
    pb[i].buffer_type = MYSQL_TYPE_STRING;
    pb[i].buffer = const_cast<char*>(params[i].data());
    pb[i].buffer_length = lens[i];
    pb[i].length = &lens[i];
  }
  if (n && mysql_stmt_bind_param(st.get(), pb.data()))
    throw std::runtime_error(std::string("SQL bind error: ") + mysql_stmt_error(st.get()));
  if (mysql_stmt_execute(st.get()))
    throw std::runtime_error(std::string("SQL execute error: ") + mysql_stmt_error(st.get()));

  std::vector<Row> rows;
  std::unique_ptr<MYSQL_RES, ResCloser> meta(mysql_stmt_result_metadata(st.get()));
  if (meta) {
    const unsigned nf = mysql_num_fields(meta.get());
    MYSQL_FIELD* fields = mysql_fetch_fields(meta.get());
    using NullT = std::remove_pointer_t<decltype(MYSQL_BIND::is_null)>;
    std::vector<std::string> bufs(nf, std::string(kBuf, '\0'));
    std::vector<unsigned long> rl(nf, 0);
    std::vector<NullT> isNull(nf, 0);
    std::vector<MYSQL_BIND> rb(nf);
    std::memset(rb.data(), 0, sizeof(MYSQL_BIND) * nf);
    for (unsigned i = 0; i < nf; ++i) {
      rb[i].buffer_type = MYSQL_TYPE_STRING;
      rb[i].buffer = bufs[i].data();
      rb[i].buffer_length = kBuf;
      rb[i].length = &rl[i];
      rb[i].is_null = &isNull[i];
    }
    if (mysql_stmt_bind_result(st.get(), rb.data()))
      throw std::runtime_error(std::string("SQL result bind error: ") + mysql_stmt_error(st.get()));
    while (true) {
      int rc = mysql_stmt_fetch(st.get());
      if (rc == MYSQL_NO_DATA) break;
      if (rc == 1) throw std::runtime_error(std::string("SQL fetch error: ") + mysql_stmt_error(st.get()));
      Row row;
      for (unsigned i = 0; i < nf; ++i)
        row[fields[i].name] = isNull[i] ? std::string() : std::string(bufs[i].data(), std::min(rl[i], kBuf));
      rows.push_back(std::move(row));
    }
  } else if (out) {
    out->affected = mysql_stmt_affected_rows(st.get());
    out->insertId = mysql_stmt_insert_id(st.get());
  }
  return rows;
}

void Db::runScript(const std::string& path) {
  std::ifstream f(path);
  if (!f) throw std::runtime_error("Cannot open SQL file: " + path);
  std::string text, line;
  while (std::getline(f, line)) {
    if (line.rfind("--", 0) == 0) continue;  // skip comments
    text += line + "\n";
  }
  std::stringstream ss(text);
  std::string stmt;
  while (std::getline(ss, stmt, ';')) {
    if (stmt.find_first_not_of(" \t\r\n") == std::string::npos) continue;
    exec(stmt);
  }
}

}  // namespace bg
