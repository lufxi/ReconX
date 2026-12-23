-- Run once as a MySQL admin. Tables are also auto-created by the app (db.create_all()).
CREATE DATABASE IF NOT EXISTS reconx CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS 'reconx'@'localhost' IDENTIFIED BY 'change-me';
GRANT ALL PRIVILEGES ON reconx.* TO 'reconx'@'localhost';
FLUSH PRIVILEGES;

USE reconx;

CREATE TABLE IF NOT EXISTS users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(40) NOT NULL UNIQUE,
  email VARCHAR(120) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  created_at DATETIME NOT NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS scans (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  domain VARCHAR(253) NOT NULL,
  status VARCHAR(20) NOT NULL DEFAULT 'queued',
  progress INT NOT NULL DEFAULT 0,
  stage VARCHAR(80),
  active_ports TINYINT(1) NOT NULL DEFAULT 0,
  score INT,
  grade VARCHAR(2),
  error TEXT,
  results JSON,
  created_at DATETIME NOT NULL,
  finished_at DATETIME,
  INDEX ix_scans_user (user_id),
  INDEX ix_scans_domain (domain),
  CONSTRAINT fk_scans_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;
