-- ============================================================
-- MIGRATION v5 — Authentication, roles and administrator
--                 notifications
-- ============================================================
-- Run ONCE on a database already at v4.
-- Fresh installs do NOT need it — schema.sql has everything.
--
-- Order: schema.sql -> v2 -> v3 -> v4 -> this file
-- ============================================================

USE insider_threat_db;

-- Accounts for the two roles. Grants are a CSV of AccessResource
-- names; passwords are PBKDF2-HMAC-SHA256 hashes.
CREATE TABLE IF NOT EXISTS app_users (
    username        VARCHAR(64)      NOT NULL,
    password_hash   VARCHAR(255)     NOT NULL,
    full_name       VARCHAR(128)     NOT NULL DEFAULT '',
    role            VARCHAR(16)      NOT NULL DEFAULT 'USER',
    grants          VARCHAR(512)     NOT NULL DEFAULT '',
    active          TINYINT(1)       NOT NULL DEFAULT 1,
    created_at      DATETIME(3)      NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (username)
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci
  COMMENT='Accounts and access grants (ADMIN / USER)';

-- One row per misuse incident, with the explanation written for
-- the administrator (LLM or offline template).
CREATE TABLE IF NOT EXISTS admin_notifications (
    id              BIGINT           NOT NULL AUTO_INCREMENT,
    timestamp       DATETIME(3)      NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    user_key        VARCHAR(160)     NOT NULL DEFAULT '',
    severity        VARCHAR(16)      NOT NULL DEFAULT '',
    risk_score      TINYINT UNSIGNED NOT NULL DEFAULT 0,
    title           VARCHAR(255)     NOT NULL DEFAULT '',
    narrative       TEXT,
    mode            VARCHAR(64)      NOT NULL DEFAULT '',
    violations      VARCHAR(512)     NOT NULL DEFAULT '',
    PRIMARY KEY (id),
    INDEX idx_timestamp (timestamp)
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci
  COMMENT='Access-misuse notifications explained to the administrator';


-- The first administrator is created by the application on first
-- run (admin / Admin@123) and then stored here. Change the password
-- from the Users dialog after the first login.

-- ── Report / viva queries ────────────────────────────────────
-- Who holds which grants
--   SELECT username, role, grants, active FROM app_users;
--
-- Misuse by user
--   SELECT user_key, COUNT(*) AS incidents, MAX(risk_score) AS worst
--   FROM admin_notifications GROUP BY user_key ORDER BY worst DESC;
--
-- Read the latest explanation
--   SELECT timestamp, title, narrative, mode
--   FROM admin_notifications ORDER BY id DESC LIMIT 1;

DESCRIBE app_users;
DESCRIBE admin_notifications;
