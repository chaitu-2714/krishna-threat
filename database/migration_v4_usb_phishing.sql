-- ============================================================
-- MIGRATION v4 — Removable media (USB) monitoring + phishing
-- ============================================================
-- Run ONCE on a database already at v3.
-- Fresh installs do NOT need it — schema.sql has everything.
--
-- Order: schema.sql -> v2 (severity) -> v3 (features) -> this file
-- ============================================================

USE insider_threat_db;

-- Every pendrive insert / remove / file copy, with the file details.
CREATE TABLE IF NOT EXISTS usb_events (
    id              BIGINT           NOT NULL AUTO_INCREMENT,
    timestamp       DATETIME(3)      NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    event_type      VARCHAR(24)      NOT NULL DEFAULT 'usb_copy',
    drive           VARCHAR(16)      NOT NULL DEFAULT '',
    file_name       VARCHAR(512)     NOT NULL DEFAULT '',
    file_path       VARCHAR(1024)    NOT NULL DEFAULT '',
    file_size       BIGINT UNSIGNED  NOT NULL DEFAULT 0,
    user_key        VARCHAR(160)     NOT NULL DEFAULT '',
    risk_score      TINYINT UNSIGNED NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    INDEX idx_timestamp (timestamp),
    INDEX idx_event_type (event_type),
    INDEX idx_user_key (user_key)
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci
  COMMENT='Removable-media events and the files copied to them';

-- Phishing needs no new columns: the indicators are stored in the
-- existing signals column (PHISH_*) and the technique column
-- (T1566 / T1566.002).


-- ── Report / viva queries ────────────────────────────────────
-- Everything copied to pendrives, newest first
--   SELECT timestamp, user_key, drive, file_name, file_size, risk_score
--   FROM usb_events WHERE event_type = 'usb_copy'
--   ORDER BY timestamp DESC LIMIT 50;
--
-- Data-bearing copies only (what an investigation would pull)
--   SELECT timestamp, user_key, drive, file_name
--   FROM usb_events
--   WHERE event_type = 'usb_copy' AND risk_score >= 55
--   ORDER BY risk_score DESC;
--
-- Phishing alerts
--   SELECT timestamp, user_key, risk_score, severity, technique, threat_reason
--   FROM threat_alerts WHERE signals LIKE '%PHISH_%'
--   ORDER BY timestamp DESC;
--
-- Total volume copied per user
--   SELECT user_key, COUNT(*) AS files, ROUND(SUM(file_size)/1048576,1) AS mb
--   FROM usb_events WHERE event_type = 'usb_copy'
--   GROUP BY user_key ORDER BY mb DESC;

DESCRIBE usb_events;
