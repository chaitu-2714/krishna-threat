-- ============================================================
-- MIGRATION v2 — Graded Severity Scoring
-- Run this ONCE on an existing insider_threat_db that was
-- created from the original schema.sql (before severity
-- scoring was added). Fresh installs do NOT need it — the
-- updated schema.sql already contains these columns.
-- ============================================================

USE insider_threat_db;

ALTER TABLE threat_alerts
    ADD COLUMN severity VARCHAR(16)  NOT NULL DEFAULT 'HIGH' AFTER risk_score,
    ADD COLUMN signals  VARCHAR(512) NOT NULL DEFAULT ''     AFTER threat_reason,
    ADD INDEX idx_severity (severity);

-- Back-fill the band for rows written by the old engine
-- (the old engine only ever emitted 75 = HIGH and 95 = CRITICAL)
UPDATE threat_alerts SET severity = 'CRITICAL' WHERE risk_score >= 90;
UPDATE threat_alerts SET severity = 'HIGH'     WHERE risk_score >= 75 AND risk_score < 90;
UPDATE threat_alerts SET severity = 'MEDIUM'   WHERE risk_score >= 30 AND risk_score < 75;
UPDATE threat_alerts SET severity = 'LOW'      WHERE risk_score > 0   AND risk_score < 30;

-- Useful queries for the report / viva
-- Severity distribution
--   SELECT severity, COUNT(*) AS alerts, ROUND(AVG(risk_score),1) AS avg_score
--   FROM threat_alerts GROUP BY severity ORDER BY avg_score DESC;
-- Full alert history, newest first
--   SELECT timestamp, risk_score, severity, signals, threat_reason, malicious_url
--   FROM threat_alerts ORDER BY timestamp DESC LIMIT 50;

DESCRIBE threat_alerts;
