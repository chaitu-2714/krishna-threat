-- ============================================================
-- MIGRATION v3 — Honeytokens, slow-and-low drip, MITRE mapping
-- and the per-user risk board
-- ============================================================
-- Run this ONCE on a database that is already at v2 (severity
-- scoring). Fresh installs do NOT need it — schema.sql already
-- contains everything.
--
-- Order: schema.sql (v1) -> migration_v2_severity.sql -> this file
-- ============================================================

USE insider_threat_db;

-- 1. Activity rows now record who produced them
ALTER TABLE activity_logs
    ADD COLUMN user_name VARCHAR(128) NOT NULL DEFAULT '' AFTER bytes_received,
    ADD COLUMN host_name VARCHAR(128) NOT NULL DEFAULT '' AFTER user_name;

-- 2. Alerts carry a MITRE ATT&CK technique and the offending user
ALTER TABLE threat_alerts
    ADD COLUMN technique VARCHAR(96)  NOT NULL DEFAULT '' AFTER signals,
    ADD COLUMN user_key  VARCHAR(160) NOT NULL DEFAULT '' AFTER technique,
    ADD INDEX idx_user_key (user_key);

-- 3. Per-user risk score with time decay (dashboard "User Risk" board)
CREATE TABLE IF NOT EXISTS user_risk (
    user_key        VARCHAR(160)     NOT NULL,
    risk_score      TINYINT UNSIGNED NOT NULL DEFAULT 0,
    severity        VARCHAR(16)      NOT NULL DEFAULT 'LOW',
    alert_count     INT UNSIGNED     NOT NULL DEFAULT 0,
    last_alert      DATETIME(3)      NULL,
    PRIMARY KEY (user_key),
    INDEX idx_risk_score (risk_score)
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci
  COMMENT='Per-user risk score with time decay (dashboard User Risk board)';


-- ── Report / viva queries ────────────────────────────────────
-- Riskiest users right now
--   SELECT user_key, risk_score, severity, alert_count
--   FROM user_risk ORDER BY risk_score DESC;
--
-- Technique distribution
--   SELECT technique, COUNT(*) AS alerts
--   FROM threat_alerts WHERE technique <> ''
--   GROUP BY technique ORDER BY alerts DESC;
--
-- Severity distribution
--   SELECT severity, COUNT(*) AS alerts, ROUND(AVG(risk_score),1) AS avg_score
--   FROM threat_alerts GROUP BY severity ORDER BY avg_score DESC;

DESCRIBE activity_logs;
DESCRIBE threat_alerts;
DESCRIBE user_risk;
