package com.insiderthreat;

import java.sql.*;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * DatabaseManager
 * ─────────────────────────────────────────────────────────────
 * Manages all JDBC interactions with the MySQL insider_threat_db.
 * Uses a single reusable connection with auto-reconnect logic.
 *
 * Tables managed:
 *   • activity_logs  — normal endpoint telemetry
 *   • threat_alerts  — flagged threat events
 *
 * Usage:
 *   DatabaseManager db = new DatabaseManager();
 *   db.insertActivityLog(log);
 *   db.insertThreatAlert(alert);
 * ─────────────────────────────────────────────────────────────
 */
public class DatabaseManager {

    private static final Logger LOG = Logger.getLogger(DatabaseManager.class.getName());

    // ── JDBC Configuration ─────────────────────────────────────
    private static final String DB_URL      = "jdbc:mysql://localhost:3306/insider_threat_db"
                                            + "?useSSL=false"
                                            + "&allowPublicKeyRetrieval=true"
                                            + "&serverTimezone=UTC"
                                            + "&rewriteBatchedStatements=true";
    private static final String DB_USER     = "root";
    private static final String DB_PASSWORD = System.getProperty("insiderthreat.db.password", "");

    // ── Pre-compiled Insert Statements ─────────────────────────
    private static final String SQL_INSERT_ACTIVITY =
        "INSERT INTO activity_logs "
        + "(timestamp, active_window, current_url, bytes_sent, bytes_received, user_name, host_name) "
        + "VALUES (?, ?, ?, ?, ?, ?, ?)";

    private static final String SQL_INSERT_THREAT =
        "INSERT INTO threat_alerts "
        + "(timestamp, risk_score, severity, threat_reason, malicious_url, signals, technique, user_key) "
        + "VALUES (?, ?, ?, ?, ?, ?, ?, ?)";

    private static final String SQL_INSERT_USB =
        "INSERT INTO usb_events "
        + "(timestamp, event_type, drive, file_name, file_path, file_size, user_key, risk_score) "
        + "VALUES (?, ?, ?, ?, ?, ?, ?, ?)";

    private static final String SQL_SAVE_USER =
        "INSERT INTO app_users (username, password_hash, full_name, role, grants, active, created_at) "
        + "VALUES (?, ?, ?, ?, ?, ?, ?) "
        + "ON DUPLICATE KEY UPDATE password_hash = VALUES(password_hash), "
        + "full_name = VALUES(full_name), role = VALUES(role), "
        + "grants = VALUES(grants), active = VALUES(active)";

    private static final String SQL_INSERT_NOTIFICATION =
        "INSERT INTO admin_notifications "
        + "(timestamp, user_key, severity, risk_score, title, narrative, mode, violations) "
        + "VALUES (?, ?, ?, ?, ?, ?, ?, ?)";

    private static final String SQL_SELECT_NOTIFICATIONS =
        "SELECT timestamp, user_key, severity, risk_score, title, narrative, mode, violations "
        + "FROM admin_notifications ORDER BY id DESC LIMIT 100";

    private static final String SQL_INSERT_RESPONSE =
        "INSERT INTO response_actions "
        + "(timestamp, username, user_key, action_type, resource, reason, state) "
        + "VALUES (?, ?, ?, ?, ?, ?, ?)";

    private static final String SQL_UPDATE_RESPONSE =
        "UPDATE response_actions SET state = ?, decided_by = ?, decided_at = ? WHERE id = ?";

    private static final String SQL_SELECT_USERS =
        "SELECT username, password_hash, full_name, role, grants, active FROM app_users";

    private static final String SQL_UPSERT_USER_RISK =
        "INSERT INTO user_risk (user_key, risk_score, severity, alert_count, last_alert) "
        + "VALUES (?, ?, ?, ?, ?) "
        + "ON DUPLICATE KEY UPDATE "
        + "risk_score = VALUES(risk_score), severity = VALUES(severity), "
        + "alert_count = VALUES(alert_count), last_alert = VALUES(last_alert)";

    private static final DateTimeFormatter TS_FMT =
        DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    // ── State ───────────────────────────────────────────────────
    private Connection connection;
    private boolean    connected = false;

    public boolean isConnected() {
        return connected && connection != null;
    }

    // ──────────────────────────────────────────────────────────────
    // Constructor
    // ──────────────────────────────────────────────────────────────
    public DatabaseManager() {
        connect();
    }

    // ──────────────────────────────────────────────────────────────
    // Connection Management
    // ──────────────────────────────────────────────────────────────

    /**
     * Establishes a JDBC connection. Loads the MySQL driver explicitly
     * for compatibility with older JVM environments.
     */
    private void connect() {
        try {
            Class.forName("com.mysql.cj.jdbc.Driver");
            connection = DriverManager.getConnection(DB_URL, DB_USER, DB_PASSWORD);
            connection.setAutoCommit(true);
            connected = true;
            LOG.info("Database connection established.");
        } catch (ClassNotFoundException e) {
            connected = false;
            LOG.warning("MySQL JDBC Driver not found in lib/.");
        } catch (SQLException e) {
            connected = false;
            LOG.warning("Failed to connect to MySQL: " + e.getMessage() + ". Running in offline mode.");
        }
    }

    /**
     * Ensures connection is alive; reconnects if needed.
     */
    private void ensureConnected() {
        if (!connected || connection == null) return;
        try {
            if (connection.isClosed() || !connection.isValid(2)) {
                LOG.warning("DB connection lost. Reconnecting…");
                connect();
            }
        } catch (SQLException e) {
            LOG.warning("Connection validity check failed. Reconnecting…");
            connect();
        }
    }

    // ──────────────────────────────────────────────────────────────
    // Public API
    // ──────────────────────────────────────────────────────────────

    /**
     * Inserts a normal activity record into activity_logs.
     *
     * @param activeWindow  Title of the foreground window
     * @param currentUrl    Active browser URL (empty string if none)
     * @param bytesSent     Network bytes sent since last reading
     * @param bytesReceived Network bytes received since last reading
     * @param userName      OS account reported by the agent (may be empty)
     * @param hostName      Machine name reported by the agent (may be empty)
     */
    public synchronized void insertActivityLog(
            String activeWindow,
            String currentUrl,
            long   bytesSent,
            long   bytesReceived,
            String userName,
            String hostName) {

        if (!isConnected()) {
            return;
        }
        ensureConnected();
        if (connection == null) return;
        try (PreparedStatement ps = connection.prepareStatement(SQL_INSERT_ACTIVITY)) {
            ps.setString(1, LocalDateTime.now().format(TS_FMT));
            ps.setString(2, truncate(activeWindow, 512));
            ps.setString(3, truncate(currentUrl,   2048));
            ps.setLong(4, bytesSent);
            ps.setLong(5, bytesReceived);
            ps.setString(6, truncate(userName, 128));
            ps.setString(7, truncate(hostName, 128));
            ps.executeUpdate();
        } catch (SQLException e) {
            LOG.log(Level.WARNING, "Failed to insert activity log: " + e.getMessage(), e);
        }
    }

    /**
     * Inserts a threat event into threat_alerts.
     *
     * The severity band and the per-signal breakdown are stored
     * alongside the numeric score so that every alert remains
     * explainable and auditable after the fact.
     *
     * @param riskScore     Graded risk score (0–100)
     * @param severity      Severity band label (LOW/MEDIUM/HIGH/CRITICAL)
     * @param threatReason  Human-readable headline reason
     * @param maliciousUrl  The URL that triggered the alert (if any)
     * @param signals       Compact signal breakdown, e.g. "URL_BLACKLIST +85 · OFF_HOURS +8"
     * @param technique     MITRE ATT&CK technique for the dominant signal (may be empty)
     * @param userKey       "user@host" that produced the alert
     */
    public synchronized void insertThreatAlert(
            int    riskScore,
            String severity,
            String threatReason,
            String maliciousUrl,
            String signals,
            String technique,
            String userKey) {

        if (!isConnected()) {
            return;
        }
        ensureConnected();
        if (connection == null) return;
        try (PreparedStatement ps = connection.prepareStatement(SQL_INSERT_THREAT)) {
            ps.setString(1, LocalDateTime.now().format(TS_FMT));
            ps.setInt(2, riskScore);
            ps.setString(3, truncate(severity, 16));
            ps.setString(4, truncate(threatReason, 512));
            ps.setString(5, truncate(maliciousUrl, 2048));
            ps.setString(6, truncate(signals, 512));
            ps.setString(7, truncate(technique, 96));
            ps.setString(8, truncate(userKey, 160));
            ps.executeUpdate();
            LOG.warning("THREAT RECORDED | User=" + userKey
                + " | Score=" + riskScore
                + " | Severity=" + severity
                + " | Technique=" + technique
                + " | Signals=[" + signals + "]"
                + " | Reason=" + threatReason);
        } catch (SQLException e) {
            LOG.log(Level.WARNING, "Failed to insert threat alert: " + e.getMessage(), e);
        }
    }

    /**
     * Records one removable-media event (insert / remove / copy).
     *
     * This is what answers "what did he copy": the file name, full
     * path, size and the drive are stored even when the event is
     * not suspicious enough to raise an alert.
     *
     * @param eventType  usb_insert | usb_remove | usb_copy
     * @param drive      Drive root, e.g. "E:"
     * @param fileName   Base name of the file
     * @param filePath   Full path on the removable drive
     * @param fileSize   Size in bytes
     * @param userKey    "user@host"
     * @param riskScore  Score computed for this event (0 when not scored)
     */
    public synchronized void insertUsbEvent(
            String eventType,
            String drive,
            String fileName,
            String filePath,
            long   fileSize,
            String userKey,
            int    riskScore) {

        if (!isConnected()) {
            return;
        }
        ensureConnected();
        if (connection == null) return;
        try (PreparedStatement ps = connection.prepareStatement(SQL_INSERT_USB)) {
            ps.setString(1, LocalDateTime.now().format(TS_FMT));
            ps.setString(2, truncate(eventType, 24));
            ps.setString(3, truncate(drive, 16));
            ps.setString(4, truncate(fileName, 512));
            ps.setString(5, truncate(filePath, 1024));
            ps.setLong(6, fileSize);
            ps.setString(7, truncate(userKey, 160));
            ps.setInt(8, riskScore);
            ps.executeUpdate();
        } catch (SQLException e) {
            LOG.log(Level.WARNING, "Failed to insert USB event: " + e.getMessage(), e);
        }
    }

    /**
     * Creates or updates the per-user risk row (dashboard "User Risk" board).
     *
     * @param userKey     "user@host"
     * @param riskScore   Decayed risk score (0–100)
     * @param severity    Severity band label
     * @param alertCount  Total alerts raised for this user
     */
    public synchronized void upsertUserRisk(
            String userKey,
            int    riskScore,
            String severity,
            int    alertCount) {

        if (!isConnected()) {
            return;
        }
        ensureConnected();
        if (connection == null) return;
        try (PreparedStatement ps = connection.prepareStatement(SQL_UPSERT_USER_RISK)) {
            ps.setString(1, truncate(userKey, 160));
            ps.setInt(2, riskScore);
            ps.setString(3, truncate(severity, 16));
            ps.setInt(4, alertCount);
            ps.setString(5, LocalDateTime.now().format(TS_FMT));
            ps.executeUpdate();
        } catch (SQLException e) {
            LOG.log(Level.WARNING, "Failed to upsert user risk: " + e.getMessage(), e);
        }
    }

    // ──────────────────────────────────────────────────────────────
    // Accounts (authentication)
    // ──────────────────────────────────────────────────────────────

    /** Loads every account into the given map (username → AppUser). */
    public synchronized void loadUsers(java.util.Map<String, AppUser> into) {
        if (!isConnected()) return;
        ensureConnected();
        if (connection == null) return;
        try (PreparedStatement ps = connection.prepareStatement(SQL_SELECT_USERS);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                AppUser.Role role = "ADMIN".equalsIgnoreCase(rs.getString("role"))
                                  ? AppUser.Role.ADMIN : AppUser.Role.USER;
                AppUser u = new AppUser(rs.getString("username"),
                                        rs.getString("full_name"), role);
                u.setPasswordHash(rs.getString("password_hash"));
                u.setActive(rs.getBoolean("active"));
                u.loadGrantsCsv(rs.getString("grants"));
                into.put(u.getUsername(), u);
            }
            LOG.info("Loaded " + into.size() + " account(s) from the database.");
        } catch (SQLException e) {
            LOG.log(Level.WARNING, "Failed to load users: " + e.getMessage(), e);
        }
    }

    /** Inserts or updates one account (password hash, role, grants, active). */
    public synchronized void saveUser(AppUser u) {
        if (!isConnected()) return;
        ensureConnected();
        if (connection == null) return;
        try (PreparedStatement ps = connection.prepareStatement(SQL_SAVE_USER)) {
            ps.setString(1, truncate(u.getUsername(), 64));
            ps.setString(2, truncate(u.getPasswordHash(), 255));
            ps.setString(3, truncate(u.getFullName(), 128));
            ps.setString(4, u.getRole().name());
            ps.setString(5, truncate(u.grantsCsv(), 512));
            ps.setInt(6, u.isActive() ? 1 : 0);
            ps.setString(7, LocalDateTime.now().format(TS_FMT));
            ps.executeUpdate();
        } catch (SQLException e) {
            LOG.log(Level.WARNING, "Failed to save user: " + e.getMessage(), e);
        }
    }

    // ──────────────────────────────────────────────────────────────
    // Administrator notifications
    // ──────────────────────────────────────────────────────────────

    /** Stores one notification; returns the generated id (0 when offline). */
    public synchronized long insertNotification(AdminNotifier.Notification n) {
        if (!isConnected()) return 0;
        ensureConnected();
        if (connection == null) return 0;
        try (PreparedStatement ps = connection.prepareStatement(
                SQL_INSERT_NOTIFICATION, Statement.RETURN_GENERATED_KEYS)) {
            ps.setString(1, n.time);
            ps.setString(2, truncate(n.userKey, 160));
            ps.setString(3, truncate(n.severity, 16));
            ps.setInt(4, n.score);
            ps.setString(5, truncate(n.title, 255));
            ps.setString(6, n.narrative);
            ps.setString(7, truncate(n.mode, 64));
            ps.setString(8, truncate(n.violations, 512));
            ps.executeUpdate();
            try (ResultSet keys = ps.getGeneratedKeys()) {
                if (keys.next()) return keys.getLong(1);
            }
        } catch (SQLException e) {
            LOG.log(Level.WARNING, "Failed to insert notification: " + e.getMessage(), e);
        }
        return 0;
    }

    /** Loads the most recent notifications into the given list. */
    public synchronized void loadNotifications(java.util.List<AdminNotifier.Notification> into) {
        if (!isConnected()) return;
        ensureConnected();
        if (connection == null) return;
        try (PreparedStatement ps = connection.prepareStatement(SQL_SELECT_NOTIFICATIONS);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                AdminNotifier.Notification n = new AdminNotifier.Notification();
                n.time       = rs.getString("timestamp");
                n.userKey    = rs.getString("user_key");
                int at       = n.userKey == null ? -1 : n.userKey.indexOf('@');
                n.username   = n.userKey == null ? "" : (at > 0 ? n.userKey.substring(0, at) : n.userKey);
                n.severity   = rs.getString("severity");
                n.score      = rs.getInt("risk_score");
                n.title      = rs.getString("title");
                n.narrative  = rs.getString("narrative");
                n.mode       = rs.getString("mode");
                n.violations = rs.getString("violations");
                n.read       = true;              // history is not "unread"
                into.add(n);
            }
        } catch (SQLException e) {
            LOG.log(Level.WARNING, "Failed to load notifications: " + e.getMessage(), e);
        }
    }

    // ──────────────────────────────────────────────────────────────
    // Response playbook actions
    // ──────────────────────────────────────────────────────────────

    /** Stores a proposed containment action; returns its id (0 when offline). */
    public synchronized long insertResponseAction(ResponsePlaybook.Action a) {
        if (!isConnected()) return 0;
        ensureConnected();
        if (connection == null) return 0;
        try (PreparedStatement ps = connection.prepareStatement(
                SQL_INSERT_RESPONSE, Statement.RETURN_GENERATED_KEYS)) {
            ps.setString(1, a.time);
            ps.setString(2, truncate(a.username, 64));
            ps.setString(3, truncate(a.userKey, 160));
            ps.setString(4, truncate(a.type, 32));
            ps.setString(5, truncate(a.resource, 64));
            ps.setString(6, truncate(a.reason, 512));
            ps.setString(7, truncate(a.state, 16));
            ps.executeUpdate();
            try (ResultSet keys = ps.getGeneratedKeys()) {
                if (keys.next()) return keys.getLong(1);
            }
        } catch (SQLException e) {
            LOG.log(Level.WARNING, "Failed to insert response action: " + e.getMessage(), e);
        }
        return 0;
    }

    /** Records the administrator's decision on an action. */
    public synchronized void updateResponseAction(ResponsePlaybook.Action a) {
        if (!isConnected() || a.id <= 0) return;
        ensureConnected();
        if (connection == null) return;
        try (PreparedStatement ps = connection.prepareStatement(SQL_UPDATE_RESPONSE)) {
            ps.setString(1, truncate(a.state, 16));
            ps.setString(2, truncate(a.decidedBy, 64));
            ps.setString(3, a.decidedAt);
            ps.setLong(4, a.id);
            ps.executeUpdate();
        } catch (SQLException e) {
            LOG.log(Level.WARNING, "Failed to update response action: " + e.getMessage(), e);
        }
    }

    /**
     * Gracefully closes the database connection.
     */
    public synchronized void close() {
        if (connection != null) {
            try {
                connection.close();
                LOG.info("Database connection closed.");
            } catch (SQLException e) {
                LOG.warning("Error closing DB connection: " + e.getMessage());
            }
        }
    }

    // ──────────────────────────────────────────────────────────────
    // Utility
    // ──────────────────────────────────────────────────────────────

    /** Safely truncates a string to the given max length. */
    private String truncate(String value, int maxLen) {
        if (value == null) return "";
        return value.length() > maxLen ? value.substring(0, maxLen) : value;
    }
}
