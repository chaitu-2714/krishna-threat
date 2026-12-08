package com.insiderthreat;

import javax.imageio.ImageIO;
import javax.swing.*;
import java.awt.*;
import java.awt.image.BufferedImage;
import java.io.File;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.List;

/**
 * DashboardSnapshot
 * ─────────────────────────────────────────────────────────────
 * Renders the real dashboard UI to PNG images, with no window and
 * no display — so screenshots for a report can be produced on any
 * machine, including a headless build server or a CI box.
 *
 * It builds the same DashboardUI the application uses (with
 * createWindow = false), feeds it the same objects the backend
 * would send, and paints the panel into a BufferedImage.
 *
 * Output (into the folder given as the first argument, default "."):
 *   01_dashboard.png      full dashboard: activity log, USB panel,
 *                         user risk board, alert history
 *   02_usb_panel.png      crop of the removable-media panel
 *   03_alert_detail.png   the alert dialog content, signal by signal
 *   04_risk_and_alerts.png  user risk board + alert history
 *   05_admin_notification.png  what the administrator is told
 *
 * Run:
 *   java -cp ".;lib/*" com.insiderthreat.DashboardSnapshot screenshots
 * ─────────────────────────────────────────────────────────────
 */
public class DashboardSnapshot {

    private static final int WIDTH  = 1350;
    private static final int HEIGHT = 800;

    public static void main(String[] args) throws Exception {
        System.setProperty("java.awt.headless", "true");

        String outDir = args.length > 0 ? args[0] : ".";
        new File(outDir).mkdirs();

        // ── An engine in offline mode: real scoring, no database ──
        DatabaseManager db = new DatabaseManager();
        List<RiskAssessment> fired = new ArrayList<>();

        // Pin the engine clock to 10:41 so time-of-day rules (OFF_HOURS)
        // behave exactly as they would during office hours.
        long pinned = LocalDateTime.of(2026, 11, 23, 10, 41, 0)
                        .atZone(ZoneId.systemDefault()).toInstant().toEpochMilli();
        ThreatDetectionEngine engine = new ThreatDetectionEngine(db, fired::add, () -> pinned);

        // Access control: sign in as the administrator and let the policy
        // engine judge each event against the account's grants.
        AuthManager auth = new AuthManager(db);
        AppUser adminSession = auth.login("admin", "Admin@123");
        AdminNotifier notifier = new AdminNotifier(db);
        ResponsePlaybook playbook = new ResponsePlaybook(db);
        HuntIndex hunt = new HuntIndex();
        engine.setAccessControl(auth, new PolicyEngine(), notifier);
        engine.setResponseAndHunt(playbook, hunt);

        // Warm the baselines so the exfiltration numbers are realistic
        for (int i = 0; i < 20; i++) {
            engine.analyse(frame("Microsoft Word - policy.docx", "", 12_000, 40_000));
        }

        // ── Fire a realistic sequence of events ──────────────────
        RiskAssessment piracy = engine.analyse(frame(
            "Google Chrome - Watch Online", "https://movierulz.example/movie", 9_000, 70_000));

        RiskAssessment mega = engine.analyse(frame(
            "Google Chrome - MEGA", "https://mega.nz/file/abc123", 40_000, 60_000));

        ActivityData usbCopy = usbFrame("usb_copy", "E:", "customer_master.xlsx",
                                        "E:\\customer_master.xlsx", 8_600_000);
        RiskAssessment usbAlert = engine.analyse(usbCopy);

        RiskAssessment phish = engine.analyse(frame(
            "Google Chrome - Net Banking", "http://icicibank.com.secure-login.top/verify", 6_000, 30_000));

        // Two more users, so the risk board shows a ranked list
        engine.analyse(withUser(frame("Google Chrome - Watch Online",
                "https://movierulz.example/a", 9_000, 70_000), "arjun", "DEV-PC-02"));
        engine.analyse(withUser(frame("Excel - salary_master_2026.xlsx", "", 3_400, 6_000), "ravi", "HR-PC-01"));

        // ── Build the dashboard headless ─────────────────────────
        DashboardUI ui = new DashboardUI(false);
        ui.setDatabaseStatus(true);
        ui.setAccessControl(auth, notifier, adminSession);
        ui.setResponseAndHunt(hunt, playbook);

        // Activity log — newest first in the table, so feed oldest first
        String[] times = {"10:39:41","10:39:48","10:39:55","10:40:02","10:40:09",
                          "10:40:16","10:40:23","10:40:30","10:40:37","10:40:44",
                          "10:40:51","10:40:58"};
        Object[][] rows = {
            {"Microsoft Word - policy.docx",            "",                                    12_400,   38_000},
            {"Outlook - Inbox (3 unread)",              "https://outlook.office.com/mail",      9_200,  120_000},
            {"Excel - payroll_march_2026.xlsx",         "",                                     3_100,    8_000},
            {"Google Chrome - ICICI Bank",              "https://www.icicibank.com/personal-banking", 5_400, 210_000},
            {"Google Chrome - Watch Online",            "https://movierulz.example/movie",       9_000,   70_000},
            {"Microsoft Teams",                         "",                                    11_000,   95_000},
            {"Google Chrome - MEGA",                    "https://mega.nz/file/abc123",          40_000,   60_000},
            {"Windows Explorer - E:",                   "",                                     2_000,    4_000},
            {"Google Chrome - Net Banking",             "http://icicibank.com.secure-login.top/verify", 6_000, 30_000},
            {"Excel - salary_master_2026.xlsx",         "",                                     3_400,    6_000},
            {"Google Chrome - Company Intranet",        "https://intranet.company.com",          8_000,   90_000},
            {"Notepad - notes.txt",                     "",                                     1_200,    2_000}
        };
        for (int i = 0; i < rows.length; i++) {
            ActivityData d = frame((String) rows[i][0], (String) rows[i][1],
                                   ((Number) rows[i][2]).longValue(), ((Number) rows[i][3]).longValue());
            ui.addActivityRow(d, times[i]);
        }

        // Removable media panel
        ui.addUsbRow(usbFrame("usb_insert", "E:", "", "", 0),                        "10:39:12");
        ui.addUsbRow(usbFrame("usb_copy", "E:", "IMG_2026.jpg", "E:\\IMG_2026.jpg", 2_400_000), "10:39:30");
        ui.addUsbRow(usbFrame("usb_copy", "E:", "customer_master.xlsx",
                              "E:\\customer_master.xlsx", 8_600_000),               "10:40:02");
        ui.addUsbRow(usbFrame("usb_copy", "E:", "kyc_scan_01.pdf", "E:\\kyc\\kyc_scan_01.pdf", 900_000), "10:40:20");
        ui.addUsbRow(usbFrame("usb_copy", "E:", "kyc_scan_02.pdf", "E:\\kyc\\kyc_scan_02.pdf", 940_000), "10:40:24");

        // Alert history (oldest first)
        if (piracy  != null) ui.showThreatAlert(piracy,  "10:40:11");
        if (mega    != null) ui.showThreatAlert(mega,    "10:40:19");
        if (usbAlert != null) ui.showThreatAlert(usbAlert, "10:40:27");
        if (phish   != null) ui.showThreatAlert(phish,   "10:40:55");

        // User risk board
        ui.updateUserRiskBoard(engine.getUserRiskSnapshot());

        // Flush the EDT queue (all row inserts are invokeLater)
        SwingUtilities.invokeAndWait(() -> { });

        // ── Render ───────────────────────────────────────────────
        JPanel root = ui.getContentPanel();
        fixDividers(root);
        BufferedImage full = render(root, WIDTH, HEIGHT);
        write(full, outDir + "/01_dashboard.png");

        // Crop: removable-media panel
        JComponent usbPanel = findPanelByHeader(root, "Removable Media");
        if (usbPanel != null) {
            writeCrop(full, root, usbPanel, outDir + "/02_usb_panel.png");
        }

        // Crop: right column (user risk board + alert history)
        JComponent riskPanel = findPanelByHeader(root, "User Risk");
        if (riskPanel != null) {
            writeCrop(full, root, riskPanel, outDir + "/04_risk_and_alerts.png");
        }

        // Alert detail card — the exact HTML the dialog shows
        if (phish != null) {
            renderAlertCard(ui.buildAlertHtml(phish, "10:40:55"), outDir + "/03_alert_detail.png");
        }

        // Administrator notification — what the admin is told, in words
        java.util.List<AdminNotifier.Notification> notes = notifier.all();
        AdminNotifier.Notification pick = null;
        for (AdminNotifier.Notification n : notes) {
            if ("priya".equals(n.username)) { pick = n; break; }   // the misuse story
        }
        if (pick == null && !notes.isEmpty()) pick = notes.get(0);
        if (pick != null) {
            AdminNotifier.Notification n = pick;
            renderTextCard(n.title + "   [" + n.mode + "]", n.narrative,
                           outDir + "/05_admin_notification.png");
        }

        db.close();
        System.out.println("Done.");
    }

    // ──────────────────────────────────────────────────────────────
    // Rendering helpers
    // ──────────────────────────────────────────────────────────────

    private static BufferedImage render(JComponent c, int w, int h) {
        c.setSize(w, h);
        c.addNotify();
        c.validate();
        c.doLayout();
        fixDividers(c);
        c.validate();

        BufferedImage img = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = img.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
        c.printAll(g);
        g.dispose();
        return img;
    }

    private static void write(BufferedImage img, String path) throws Exception {
        ImageIO.write(img, "png", new File(path));
        System.out.println("wrote " + path);
    }

    /** Crops one component out of the already-rendered dashboard image. */
    private static void writeCrop(BufferedImage full, JComponent root,
                                  Component target, String path) throws Exception {
        Rectangle r = SwingUtilities.convertRectangle(
            target.getParent(), target.getBounds(), root);
        r = r.intersection(new Rectangle(0, 0, full.getWidth(), full.getHeight()));
        if (r.width <= 0 || r.height <= 0) return;
        BufferedImage sub = full.getSubimage(r.x, r.y, r.width, r.height);
        ImageIO.write(sub, "png", new File(path));
        System.out.println("wrote " + path);
    }

    /** Renders a plain-text card (the administrator notification). */
    private static void renderTextCard(String title, String body, String path) throws Exception {
        JPanel card = new JPanel(new BorderLayout(0, 8));
        card.setBackground(new Color(0x0A, 0x0C, 0x14));
        card.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(new Color(0x2A, 0x08, 0x08), 2),
            BorderFactory.createEmptyBorder(14, 16, 14, 16)));

        JLabel head = new JLabel(title);
        head.setForeground(new Color(0xFF, 0x8C, 0x00));
        head.setFont(new Font("Segoe UI", Font.BOLD, 14));
        card.add(head, BorderLayout.NORTH);

        JTextArea area = new JTextArea(body);
        area.setEditable(false);
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        area.setBackground(new Color(0x0A, 0x0C, 0x14));
        area.setForeground(new Color(0xE8, 0xEC, 0xFF));
        area.setFont(new Font("Consolas", Font.PLAIN, 12));
        area.setColumns(78);
        area.setRows(24);
        card.add(area, BorderLayout.CENTER);

        Dimension pref = area.getPreferredSize();
        int w = Math.max(560, pref.width + 40);
        int h = Math.max(340, pref.height + 70);
        card.setSize(w, h);
        card.addNotify();
        card.validate();
        card.doLayout();

        BufferedImage img = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = img.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
        card.printAll(g);
        g.dispose();
        ImageIO.write(img, "png", new File(path));
        System.out.println("wrote " + path);
    }

    /** Renders the alert dialog HTML as a card, the way the popup shows it. */
    private static void renderAlertCard(String html, String path) throws Exception {
        JPanel card = new JPanel(new BorderLayout());
        card.setBackground(new Color(0x1A, 0x06, 0x06));
        card.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(new Color(0x2A, 0x08, 0x08), 2),
            BorderFactory.createEmptyBorder(16, 18, 16, 18)));

        JLabel label = new JLabel(html);
        label.setForeground(new Color(0xE8, 0xEC, 0xFF));
        label.setVerticalAlignment(SwingConstants.TOP);
        card.add(label, BorderLayout.CENTER);

        Dimension pref = label.getPreferredSize();
        int w = Math.max(520, pref.width + 40);
        int h = Math.max(320, pref.height + 40);
        card.setSize(w, h);
        card.addNotify();
        card.validate();
        card.doLayout();

        BufferedImage img = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = img.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
        card.printAll(g);
        g.dispose();
        ImageIO.write(img, "png", new File(path));
    }

    // ──────────────────────────────────────────────────────────────
    // Layout fixes for headless painting
    // ──────────────────────────────────────────────────────────────

    private static void fixDividers(Container root) {
        for (Component c : root.getComponents()) {
            if (c instanceof JSplitPane) {
                JSplitPane sp = (JSplitPane) c;
                if (sp.getOrientation() == JSplitPane.VERTICAL_SPLIT) {
                    sp.setDividerLocation(420);
                } else {
                    sp.setDividerLocation(900);
                }
                fixDividers(sp);
            } else if (c instanceof Container) {
                fixDividers((Container) c);
            }
        }
    }

    /** Finds the JPanel whose section header contains the given text. */
    private static JComponent findPanelByHeader(Container root, String headerText) {
        for (Component c : root.getComponents()) {
            if (c instanceof JPanel) {
                JPanel p = (JPanel) c;
                if (containsLabel(p, headerText)) return p;
            }
            if (c instanceof Container) {
                JComponent found = findPanelByHeader((Container) c, headerText);
                if (found != null) return found;
            }
        }
        return null;
    }

    private static boolean containsLabel(Container c, String text) {
        for (Component inner : c.getComponents()) {
            if (inner instanceof JLabel) {
                String t = ((JLabel) inner).getText();
                if (t != null && t.contains(text)) return true;
            }
            if (inner instanceof Container && containsLabel((Container) inner, text)) return true;
        }
        return false;
    }

    // ──────────────────────────────────────────────────────────────
    // Synthetic frames
    // ──────────────────────────────────────────────────────────────

    private static ActivityData withUser(ActivityData d, String user, String host) {
        d.user = user;
        d.host = host;
        return d;
    }

    private static ActivityData frame(String window, String url, long sent, long recv) {
        ActivityData d = new ActivityData();
        d.active_window  = window;
        d.current_url    = url;
        d.bytes_sent     = sent;
        d.bytes_received = recv;
        d.event_type     = "activity";
        d.user           = "priya";
        d.host           = "FIN-PC-07";
        return d;
    }

    private static ActivityData usbFrame(String type, String drive, String name, String path, long size) {
        ActivityData d = new ActivityData();
        d.event_type = type;
        d.drive      = drive;
        d.file_name  = name;
        d.file_path  = path;
        d.file_size  = size;
        d.user       = "priya";
        d.host       = "FIN-PC-07";
        return d;
    }
}
