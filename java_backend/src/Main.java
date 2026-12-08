package com.insiderthreat;

import javax.swing.*;
import java.util.logging.*;

/**
 * Main
 * ─────────────────────────────────────────────────────────────
 * Application entry point.
 *
 * Boot sequence:
 *   1. Connect to MySQL (standalone mode if unavailable)
 *   2. Load accounts and authenticate — ADMIN or USER
 *   3. Launch the dashboard for the signed-in account
 *   4. Wire access control, response playbooks and the hunt index
 *   5. Wire the detection engine and start the socket server
 *   6. Graceful shutdown on JVM exit
 *
 * Run:
 *   java -cp ".;lib/*" com.insiderthreat.Main
 * ─────────────────────────────────────────────────────────────
 */
public class Main {

    private static final Logger LOG = Logger.getLogger(Main.class.getName());

    public static void main(String[] args) {
        configureLogging();
        LOG.info("╔══════════════════════════════════════╗");
        LOG.info("║  AI Insider Threat Detection System  ║");
        LOG.info("║  Starting up…                        ║");
        LOG.info("╚══════════════════════════════════════╝");

        // ── 1. Database ──────────────────────────────────────────
        DatabaseManager db = new DatabaseManager();
        boolean dbOk = db.isConnected();
        if (dbOk) {
            LOG.info("Database manager ready and connected to MySQL.");
        } else {
            LOG.warning("MySQL not available. Running standalone "
                      + "(accounts and notifications are kept in memory).");
        }

        // ── 2. Accounts + authentication ─────────────────────────
        AuthManager auth = new AuthManager(db);
        final AppUser[] session = new AppUser[1];

        try {
            SwingUtilities.invokeAndWait(() -> session[0] = LoginDialog.show(null, auth));
        } catch (Exception e) {
            LOG.log(Level.SEVERE, "Login window failed: " + e.getMessage(), e);
            db.close();
            System.exit(1);
        }

        if (session[0] == null) {
            LOG.info("Login cancelled — exiting.");
            db.close();
            System.exit(0);
        }

        AppUser signedIn = session[0];
        LOG.info("Signed in as " + signedIn.display());

        // ── 3. Dashboard ─────────────────────────────────────────
        DashboardUI[] uiRef = new DashboardUI[1];
        try {
            SwingUtilities.invokeAndWait(() -> {
                DashboardUI ui = new DashboardUI();
                ui.setVisible(true);
                uiRef[0] = ui;
            });
        } catch (Exception e) {
            LOG.log(Level.SEVERE, "Failed to launch GUI: " + e.getMessage(), e);
            System.exit(1);
        }

        DashboardUI dashboard = uiRef[0];
        dashboard.setDatabaseStatus(dbOk);

        // ── 4. Access control, notifications, response, hunting ──
        PolicyEngine     policy   = new PolicyEngine();
        AdminNotifier    notifier = new AdminNotifier(db);
        ResponsePlaybook playbook = new ResponsePlaybook(db);
        HuntIndex        hunt     = new HuntIndex();

        dashboard.setAccessControl(auth, notifier, signedIn);
        dashboard.setResponseAndHunt(hunt, playbook);

        // ── 5. Detection engine ──────────────────────────────────
        ThreatDetectionEngine engine = new ThreatDetectionEngine(
            db,
            assessment -> {
                LOG.warning("ALERT FIRED | band=" + assessment.getSeverity().label()
                    + " | score=" + assessment.getRiskScore()
                    + " | " + assessment.getPrimaryReason());
                dashboard.showThreatAlert(assessment);
            }
        );
        engine.setAccessControl(auth, policy, notifier);
        engine.setResponseAndHunt(playbook, hunt);

        // ── 6. Live per-user risk board ──────────────────────────
        dashboard.setUserRiskSupplier(engine::getUserRiskSnapshot);

        // ── 7. Socket server + manual URL inspection ─────────────
        dashboard.setSiteCheckHandler(url -> {
            ActivityData probe = new ActivityData();
            probe.event_type = "activity";
            probe.active_window = "Google Chrome - Manual Site Check";
            probe.current_url = url;
            probe.user = signedIn.getUsername();
            probe.host = "LOCAL";
            ThreatDetectionEngine.EvaluationResult res = engine.analyseDetailed(probe);
            dashboard.addActivityRow(probe, res.assessment, res.siteRiskLabel);
        });

        SocketServer server = new SocketServer(data -> {
            String type = data.event_type == null ? "" : data.event_type.toLowerCase();
            ThreatDetectionEngine.EvaluationResult res = engine.analyseDetailed(data);

            if (type.startsWith("usb") || "clipboard_copy".equals(type)) {
                dashboard.addUsbRow(data, res.assessment,
                    java.time.LocalDateTime.now().format(java.time.format.DateTimeFormatter.ofPattern("HH:mm:ss.SSS")));
            } else {
                dashboard.addActivityRow(data, res.assessment, res.siteRiskLabel);
            }
        });
        server.setStatusListener(dashboard::setAgentStatus);

        server.start();
        LOG.info("System fully operational. Awaiting agent on port " + SocketServer.PORT + "…");

        // ── 8. Graceful shutdown ─────────────────────────────────
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            LOG.info("Shutdown signal received. Cleaning up…");
            server.stop();
            db.close();
            LOG.info("Shutdown complete.");
        }, "ShutdownHook"));
    }

    // ──────────────────────────────────────────────────────────────
    // Logging Configuration
    // ──────────────────────────────────────────────────────────────

    private static void configureLogging() {
        Logger root = Logger.getLogger("");
        root.setLevel(Level.INFO);

        for (Handler h : root.getHandlers()) root.removeHandler(h);

        ConsoleHandler ch = new ConsoleHandler();
        ch.setLevel(Level.ALL);
        ch.setFormatter(new SimpleFormatter() {
            private static final String FMT = "[%1$tT] [%4$-7s] %2$s — %5$s%n";
            @Override
            public synchronized String format(LogRecord lr) {
                return String.format(FMT,
                    lr.getMillis(), lr.getLoggerName().replaceAll(".*\\.", ""),
                    null, lr.getLevel().getLocalizedName(), lr.getMessage());
            }
        });
        root.addHandler(ch);
    }
}
