-- ============================================================
-- MIGRATION v6 — Response playbooks (containment approval queue)
-- ============================================================
-- Run ONCE on a database already at v5.
-- Fresh installs do NOT need it — schema.sql has everything.
--
-- Order: schema.sql -> v2 -> v3 -> v4 -> v5 -> this file
-- ============================================================

USE insider_threat_db;

CREATE TABLE IF NOT EXISTS response_actions (
    id              BIGINT           NOT NULL AUTO_INCREMENT,
    timestamp       DATETIME(3)      NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    username        VARCHAR(64)      NOT NULL DEFAULT '',
    user_key        VARCHAR(160)     NOT NULL DEFAULT '',
    action_type     VARCHAR(32)      NOT NULL DEFAULT '',
    resource        VARCHAR(64)      NOT NULL DEFAULT '',
    reason          VARCHAR(512)     NOT NULL DEFAULT '',
    state           VARCHAR(16)      NOT NULL DEFAULT 'PENDING',
    decided_by      VARCHAR(64)      NOT NULL DEFAULT '',
    decided_at      DATETIME(3)      NULL,
    PRIMARY KEY (id),
    INDEX idx_state (state),
    INDEX idx_username (username)
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci
  COMMENT='Playbook containment actions and admin decisions';

-- Threat hunting needs no new table: HuntIndex searches the existing
-- activity_logs / threat_alerts / usb_events rows plus the live session.

-- ── Report / viva queries ────────────────────────────────────
-- What the playbook proposed, and what the administrator decided
--   SELECT timestamp, username, action_type, resource, state, decided_by
--   FROM response_actions ORDER BY id DESC;
--
-- Containment actions still waiting
--   SELECT * FROM response_actions WHERE state = 'PENDING';
--
-- How often each rule fires
--   SELECT action_type, COUNT(*) AS n, SUM(state='APPROVED') AS approved
--   FROM response_actions GROUP BY action_type;

DESCRIBE response_actions;
