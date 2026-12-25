-- Breach Guard Pro database schema (MySQL / MariaDB)
-- The server runs this file automatically at start-up (CREATE TABLE IF NOT EXISTS).

CREATE TABLE IF NOT EXISTS users (
  id              BIGINT AUTO_INCREMENT PRIMARY KEY,
  username        VARCHAR(32)  NOT NULL,
  email           VARCHAR(255) NOT NULL UNIQUE,
  password_hash   VARCHAR(255) NOT NULL,
  role            VARCHAR(10)  NOT NULL DEFAULT 'user',
  is_blocked      TINYINT      NOT NULL DEFAULT 0,
  password_status VARCHAR(10)  NOT NULL DEFAULT 'strong',
  created_at      TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS monitored_emails (
  id             BIGINT AUTO_INCREMENT PRIMARY KEY,
  user_id        BIGINT       NOT NULL,
  email          VARCHAR(255) NOT NULL,
  breach_count   INT          NOT NULL DEFAULT 0,
  breach_summary VARCHAR(1500) NOT NULL DEFAULT '',
  check_mode     VARCHAR(10)  NOT NULL DEFAULT '',
  last_checked   TIMESTAMP    NULL,
  UNIQUE KEY uq_user_email (user_id, email),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS login_logs (
  id         BIGINT AUTO_INCREMENT PRIMARY KEY,
  user_id    BIGINT NULL,
  email      VARCHAR(255) NOT NULL,
  ip         VARCHAR(64)  NOT NULL,
  success    TINYINT      NOT NULL,
  created_at TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_log_user (user_id, created_at),
  INDEX idx_log_email (email, created_at),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS alerts (
  id         BIGINT AUTO_INCREMENT PRIMARY KEY,
  user_id    BIGINT       NOT NULL,
  type       VARCHAR(40)  NOT NULL,
  severity   VARCHAR(10)  NOT NULL,
  message    VARCHAR(500) NOT NULL,
  emailed    TINYINT      NOT NULL DEFAULT 0,
  created_at TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_alert_user (user_id, created_at),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
