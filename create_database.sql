-- Run once as the MySQL/MariaDB root user:   sudo mysql < sql/create_database.sql
CREATE DATABASE IF NOT EXISTS breachguard CHARACTER SET utf8mb4;
CREATE USER IF NOT EXISTS 'bguser'@'localhost' IDENTIFIED BY 'bgpass';
CREATE USER IF NOT EXISTS 'bguser'@'127.0.0.1' IDENTIFIED BY 'bgpass';
GRANT ALL PRIVILEGES ON breachguard.* TO 'bguser'@'localhost';
GRANT ALL PRIVILEGES ON breachguard.* TO 'bguser'@'127.0.0.1';
FLUSH PRIVILEGES;
-- Change 'bgpass' to your own password and set DB_PASS to the same value.
-- The tables are created automatically when the server starts (sql/schema.sql).
