package com.insiderthreat;

import javax.swing.*;
import javax.swing.border.*;
import javax.swing.table.*;
import java.awt.*;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;

/**
 * DashboardUI
 * ─────────────────────────────────────────────────────────────
 * Real-time Java Swing dashboard for the Insider Threat
 * Detection System with 4 integrated operational modules:
 *
 *   1. User Monitor (Continuous) — live laptop activity, SAFE /
 *      severity status, Chrome/Edge Site Risk, Continuous Line
 *      Chart & Scoring Donut Chart (visible to USER & ADMIN).
 *   2. Threat Severity Module — Scoring Donut Chart, 5 severity
 *      band counters, live decaying User Risk board & signal rules.
 *   3. Incident & Copy Audit (Admin) — USB & clipboard copy log,
 *      Admin IncidentNarrator explanations, Hunt, Actions & PDF/CSV.
 *   4. Alerts & Phishing Module — live threat alerts, HTML
 *      breakdown inspector, and Chrome/Edge Site Risk log.
 * ─────────────────────────────────────────────────────────────
 */
public class DashboardUI {

    // ── Palette ─────────────────────────────────────────────────
    private static final Color BG_DARK        = new Color(0x0D, 0x0F, 0x17);
    private static final Color BG_PANEL       = new Color(0x13, 0x17, 0x22);
    private static final Color BG_CARD        = new Color(0x0E, 0x12, 0x1D);
    private static final Color BG_TABLE       = new Color(0x0A, 0x0C, 0x14);
    private static final Color BG_ROW_ALT     = new Color(0x11, 0x15, 0x1F);
    private static final Color BG_HEADER      = new Color(0x17, 0x1C, 0x2E);
    private static final Color ACCENT_BLUE    = new Color(0x00, 0xA8, 0xFF);
    private static final Color ACCENT_GREEN   = new Color(0x00, 0xFF, 0x9C);
    private static final Color ACCENT_RED     = new Color(0xFF, 0x27, 0x27);
    private static final Color ACCENT_ORANGE  = new Color(0xFF, 0x8C, 0x00);
    private static final Color ACCENT_YELLOW  = new Color(0xFF, 0xD1, 0x66);
    private static final Color TEXT_PRIMARY   = new Color(0xE8, 0xEC, 0xFF);
    private static final Color TEXT_SECONDARY = new Color(0x7A, 0x85, 0xAA);
    private static final Color BORDER_COLOR   = new Color(0x1E, 0x26, 0x3F);

    // ── Fonts ────────────────────────────────────────────────────
    private static final Font FONT_HEADER  = new Font("Segoe UI", Font.BOLD, 13);
    private static final Font FONT_BODY    = new Font("Segoe UI", Font.PLAIN, 12);
    private static final Font FONT_MONO    = new Font("Consolas",  Font.PLAIN, 12);
    private static final Font FONT_TITLE   = new Font("Segoe UI", Font.BOLD, 20);
    private static final Font FONT_LABEL   = new Font("Segoe UI", Font.BOLD, 11);

    // ── Table Columns ────────────────────────────────────────────
    private static final String[] ACTIVITY_COLS = {
        "#", "Timestamp", "Active Window", "Browser / URL", "Site Risk", "Score", "Status", "Bytes ↑", "Bytes ↓"
    };
    private static final String[] ALERT_COLS = {
        "Time", "Score", "Severity", "Technique", "Reason"
    };
    private static final String[] USER_COLS = {
        "User", "Risk", "Band", "Alerts"
    };
    private static final String[] USB_COLS = {
        "Time", "User", "Source / Drive", "Action", "Copied Item / File", "Path / Preview", "Size", "Risk"
    };
    private static final String[] SITE_COLS = {
        "Time", "Browser / Window", "URL", "Site Risk Verdict", "Score"
    };

    // ── Table Models ─────────────────────────────────────────────
    private final DefaultTableModel activityModel;
    private final DefaultTableModel alertModel;
    private final DefaultTableModel userRiskModel;
    private final DefaultTableModel usbModel;
    private final DefaultTableModel siteRiskModel;
    private final DefaultListModel<String> incidentListModel = new DefaultListModel<>();

    // ── Status Labels ────────────────────────────────────────────
    private final JLabel statusLabel;
    private final JLabel rowCountLabel;
    private final JLabel agentStatusLabel;
    private final JLabel dbStatusLabel;
    private final JLabel severityCountLabel;
    private final Map<Severity, Integer> severityCounts = new EnumMap<>(Severity.class);

    // ── Live User Monitor Hero Badges & Charts ───────────────────
    private final JLabel heroStatusPill;
    private final JLabel heroActivityValue;
    private final JLabel heroSiteRiskValue;
    private final JLabel heroScoreValue;
    private final ContinuousLineChartPanel lineChartUser;
    private final SeverityDonutChartPanel  donutChartUser;
    private final SeverityDonutChartPanel  donutChartSeverity;

    // ── Severity Module Cards ────────────────────────────────────
    private final Map<Severity, JLabel> bandCardCounts = new EnumMap<>(Severity.class);

    // ── Alert & Incident Inspectors ──────────────────────────────
    private final List<RiskAssessment> alertAssessments = new ArrayList<>();
    private final List<String>         alertTimesList   = new ArrayList<>();
    private final List<AdminNotifier.Notification> incidentItems = new ArrayList<>();
    private JEditorPane alertDetailPane;
    private JTextArea   incidentNarrativeArea;
    private JLabel      incidentTitleLabel;
    private JList<String> incidentList;
    private JTabbedPane moduleTabs;
    private JPanel      incidentTabPanel;

    private JTable userRiskTable;
    private Supplier<List<ThreatDetectionEngine.UserRisk>> userRiskSupplier;
    private java.util.function.Consumer<String> onSiteCheckRequested;

    // ── Session / access control ─────────────────────────────────
    private AppUser       session;
    private AuthManager   auth;
    private AdminNotifier notifier;
    private JLabel        sessionLabel;
    private JButton       usersBtn;
    private JButton       notifBtn;
    private JButton       huntBtn;
    private JButton       actionsBtn;
    private JButton       caseBtn;

    // Response automation, hunting and step-up authentication
    private HuntIndex        hunt;
    private ResponsePlaybook playbook;
    private RiskAssessment   lastAssessment;
    private boolean          forceReauth;
    private final Map<String, Integer> riskByUser = new ConcurrentHashMap<>();

    private static final DateTimeFormatter TS_FMT =
        DateTimeFormatter.ofPattern("HH:mm:ss.SSS");

    // ── Window ──────────────────────────────────────────────────
    private final JFrame frame;
    private final JPanel content;

    private int rowCount = 0;

    // ──────────────────────────────────────────────────────────────
    // Constructors
    // ──────────────────────────────────────────────────────────────

    public DashboardUI() {
        this(true);
    }

    /**
     * @param createWindow false builds the UI without a window, for
     *                     headless rendering into an image
     */
    public DashboardUI(boolean createWindow) {
        try {
            UIManager.setLookAndFeel(UIManager.getCrossPlatformLookAndFeelClassName());
        } catch (Exception ignored) {}
        applyGlobalTheme();

        content = new JPanel(new BorderLayout(0, 0));
        content.setBackground(BG_DARK);

        // ── Table models ─────────────────────────────────────────
        activityModel = new DefaultTableModel(ACTIVITY_COLS, 0) {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };
        alertModel = new DefaultTableModel(ALERT_COLS, 0) {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };
        userRiskModel = new DefaultTableModel(USER_COLS, 0) {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };
        usbModel = new DefaultTableModel(USB_COLS, 0) {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };
        siteRiskModel = new DefaultTableModel(SITE_COLS, 0) {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };

        // ── Status & hero labels ─────────────────────────────────
        statusLabel        = makeLabel("● CONTINUOUS MONITORING", ACCENT_GREEN, FONT_LABEL);
        rowCountLabel      = makeLabel("Logs: 0", TEXT_SECONDARY, FONT_LABEL);
        agentStatusLabel   = makeLabel("Agent: Port " + SocketServer.PORT, ACCENT_BLUE, FONT_LABEL);
        dbStatusLabel      = makeLabel("○ DB: Connecting...", TEXT_SECONDARY, FONT_LABEL);
        severityCountLabel = makeLabel("CRITICAL 0  |  HIGH 0  |  MEDIUM 0", TEXT_SECONDARY, FONT_LABEL);

        heroStatusPill    = makeLabel("  ● SYSTEM SAFE  ", ACCENT_GREEN, new Font("Segoe UI", Font.BOLD, 13));
        heroActivityValue = makeLabel("Waiting for endpoint activity...", TEXT_PRIMARY, FONT_BODY);
        heroSiteRiskValue = makeLabel("No active browser URL", ACCENT_GREEN, FONT_LABEL);
        heroScoreValue    = makeLabel("0 / 100", ACCENT_GREEN, new Font("Consolas", Font.BOLD, 16));

        lineChartUser      = new ContinuousLineChartPanel();
        donutChartUser     = new SeverityDonutChartPanel();
        donutChartSeverity = new SeverityDonutChartPanel();

        // ── Assemble layout ──────────────────────────────────────
        content.add(buildTopBar(),    BorderLayout.NORTH);
        content.add(buildMainPanel(), BorderLayout.CENTER);
        content.add(buildStatusBar(), BorderLayout.SOUTH);

        if (createWindow) {
            frame = new JFrame("AI Insider Threat Detection — Continuous UBA Dashboard");
            frame.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
            frame.setSize(1380, 840);
            frame.setMinimumSize(new Dimension(1120, 680));
            frame.setContentPane(content);
            frame.setLocationRelativeTo(null);
        } else {
            frame = null;
        }
    }

    public JFrame getFrame()        { return frame; }
    public JPanel getContentPanel() { return content; }

    public void setVisible(boolean visible) {
        if (frame != null) frame.setVisible(visible);
    }

    // ──────────────────────────────────────────────────────────────
    // Top Header Bar
    // ──────────────────────────────────────────────────────────────

    private JPanel buildTopBar() {
        JPanel bar = new JPanel(new BorderLayout(20, 0));
        bar.setBackground(BG_PANEL);
        bar.setBorder(BorderFactory.createCompoundBorder(
            new MatteBorder(0, 0, 1, 0, BORDER_COLOR),
            BorderFactory.createEmptyBorder(12, 20, 12, 20)
        ));

        JPanel left = new JPanel(new FlowLayout(FlowLayout.LEFT, 12, 0));
        left.setOpaque(false);

        JLabel icon = new JLabel("🛡");
        icon.setFont(new Font("Segoe UI Emoji", Font.PLAIN, 26));

        JLabel title = new JLabel("Insider Threat Detection System");
        title.setFont(FONT_TITLE);
        title.setForeground(TEXT_PRIMARY);

        JLabel sub = new JLabel("  |  Continuous Laptop Monitor · Site Risk · USB & Phishing");
        sub.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        sub.setForeground(TEXT_SECONDARY);

        left.add(icon);
        left.add(title);
        left.add(sub);

        JLabel clock = new JLabel(LocalDateTime.now().format(
            DateTimeFormatter.ofPattern("yyyy-MM-dd  HH:mm:ss")));
        clock.setFont(FONT_MONO);
        clock.setForeground(TEXT_SECONDARY);
        Timer clockTimer = new Timer(1000, e ->
            clock.setText(LocalDateTime.now().format(
                DateTimeFormatter.ofPattern("yyyy-MM-dd  HH:mm:ss")
            ))
        );
        clockTimer.start();

        sessionLabel = new JLabel("Not signed in");
        sessionLabel.setFont(new Font("Segoe UI", Font.BOLD, 11));
        sessionLabel.setForeground(TEXT_SECONDARY);

        usersBtn = makeHeaderButton("Users", ACCENT_BLUE);
        usersBtn.setVisible(false);
        usersBtn.addActionListener(e -> {
            if (auth != null && session != null && frame != null) {
                UserAdminDialog.show(frame, auth, session);
            }
        });

        notifBtn = makeHeaderButton("Notifications", ACCENT_ORANGE);
        notifBtn.setVisible(false);
        notifBtn.addActionListener(e -> {
            if (notifier != null && frame != null) {
                NotificationsDialog.show(frame, notifier);
                refreshNotificationButton();
            }
        });

        huntBtn = makeHeaderButton("Hunt", ACCENT_GREEN);
        huntBtn.setVisible(false);
        huntBtn.addActionListener(e -> {
            if (hunt != null && frame != null) {
                HuntDialog.show(frame, hunt, session == null ? "admin" : session.getUsername());
            }
        });

        actionsBtn = makeHeaderButton("Actions", ACCENT_RED);
        actionsBtn.setVisible(false);
        actionsBtn.addActionListener(e -> {
            if (playbook != null && auth != null && frame != null && session != null) {
                ResponseDialog.show(frame, playbook, auth, session, this::requireStepUp);
                refreshActionButton();
            }
        });

        caseBtn = makeHeaderButton("Case report", TEXT_SECONDARY);
        caseBtn.setVisible(false);
        caseBtn.addActionListener(e -> exportCaseReport());

        JPanel east = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 0));
        east.setOpaque(false);
        east.add(huntBtn);
        east.add(actionsBtn);
        east.add(caseBtn);
        east.add(usersBtn);
        east.add(notifBtn);
        east.add(clock);

        bar.add(left, BorderLayout.WEST);
        bar.add(east, BorderLayout.EAST);
        return bar;
    }

    // ──────────────────────────────────────────────────────────────
    // 4-Module Tabbed Workspace
    // ──────────────────────────────────────────────────────────────

    private JComponent buildMainPanel() {
        moduleTabs = new JTabbedPane(JTabbedPane.TOP);
        moduleTabs.setBackground(BG_PANEL);
        moduleTabs.setForeground(TEXT_PRIMARY);
        moduleTabs.setFont(new Font("Segoe UI", Font.BOLD, 12));
        moduleTabs.setBorder(BorderFactory.createEmptyBorder(6, 8, 6, 8));

        JPanel userMonitorTab = buildUserMonitorModule();
        JPanel severityTab    = buildSeverityModule();
        incidentTabPanel      = buildIncidentModule();
        JPanel alertsTab      = buildAlertModule();

        moduleTabs.addTab("User Monitor (Continuous)", userMonitorTab);
        moduleTabs.addTab("Threat Severity Module",    severityTab);
        moduleTabs.addTab("Incident & Copy Audit",     incidentTabPanel);
        moduleTabs.addTab("Alert & Phishing Module",   alertsTab);

        return moduleTabs;
    }

    // ── Module 1: User Monitor (Continuous) ─────────────────────

    private JPanel buildUserMonitorModule() {
        JPanel root = new JPanel(new BorderLayout(0, 10));
        root.setBackground(BG_DARK);
        root.setBorder(BorderFactory.createEmptyBorder(10, 10, 8, 10));

        // Top hero strip: Live status (SAFE vs Risk), Active App, Chrome/Edge Site Risk, Score
        JPanel hero = new JPanel(new GridBagLayout());
        hero.setBackground(BG_CARD);
        hero.setBorder(new CompoundBorder(
            new LineBorder(BORDER_COLOR, 1),
            new EmptyBorder(10, 14, 10, 14)
        ));

        GridBagConstraints gc = new GridBagConstraints();
        gc.gridy = 0; gc.insets = new Insets(0, 6, 0, 14); gc.anchor = GridBagConstraints.WEST;

        heroStatusPill.setOpaque(true);
        heroStatusPill.setBackground(new Color(0x05, 0x26, 0x1A));
        heroStatusPill.setBorder(new CompoundBorder(
            new LineBorder(ACCENT_GREEN, 1),
            new EmptyBorder(4, 10, 4, 10)
        ));
        gc.gridx = 0; gc.weightx = 0;
        hero.add(heroStatusPill, gc);

        gc.gridx = 1; gc.weightx = 0.45; gc.fill = GridBagConstraints.HORIZONTAL;
        hero.add(labelledCardValue("CURRENT LAPTOP ACTIVITY", heroActivityValue), gc);

        gc.gridx = 2; gc.weightx = 0.40;
        hero.add(labelledCardValue("CHROME / EDGE SITE RISK", heroSiteRiskValue), gc);

        gc.gridx = 3; gc.weightx = 0.15; gc.insets = new Insets(0, 6, 0, 0);
        hero.add(labelledCardValue("RISK SCORE", heroScoreValue), gc);

        // Charts row: Continuous Line Chart + Scoring Donut Chart
        JPanel chartsRow = new JPanel(new GridBagLayout());
        chartsRow.setOpaque(false);
        GridBagConstraints cc = new GridBagConstraints();
        cc.gridy = 0; cc.fill = GridBagConstraints.BOTH; cc.weighty = 1.0;

        cc.gridx = 0; cc.weightx = 0.63; cc.insets = new Insets(0, 0, 0, 10);
        chartsRow.add(lineChartUser, cc);

        cc.gridx = 1; cc.weightx = 0.37; cc.insets = new Insets(0, 0, 0, 0);
        chartsRow.add(donutChartUser, cc);

        JPanel topStack = new JPanel(new BorderLayout(0, 10));
        topStack.setOpaque(false);
        topStack.add(hero, BorderLayout.NORTH);
        topStack.add(chartsRow, BorderLayout.CENTER);

        // Bottom: Live Activity Log Table with SAFE / Risk Status & Site Risk
        JPanel activityPanel = buildActivityPanel();

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, topStack, activityPanel);
        split.setDividerLocation(295);
        split.setDividerSize(4);
        split.setBackground(BG_DARK);
        split.setBorder(null);
        split.setContinuousLayout(true);

        root.add(split, BorderLayout.CENTER);
        return root;
    }

    private JPanel labelledCardValue(String caption, JLabel valueLabel) {
        JPanel p = new JPanel(new BorderLayout(0, 2));
        p.setOpaque(false);
        JLabel cap = new JLabel(caption);
        cap.setFont(new Font("Segoe UI", Font.BOLD, 10));
        cap.setForeground(TEXT_SECONDARY);
        p.add(cap, BorderLayout.NORTH);
        p.add(valueLabel, BorderLayout.CENTER);
        return p;
    }

    private JPanel buildActivityPanel() {
        JPanel panel = new JPanel(new BorderLayout(0, 0));
        panel.setBackground(BG_DARK);

        panel.add(buildSectionHeader("Live Activity Log (Continuous SAFE / Risk Evaluation)", ACCENT_BLUE),
                  BorderLayout.NORTH);

        JTable table = new JTable(activityModel);
        styleTable(table);

        table.setDefaultRenderer(Object.class, new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(
                    JTable t, Object val, boolean sel, boolean foc, int row, int col) {
                super.getTableCellRendererComponent(t, val, sel, foc, row, col);
                setFont(FONT_MONO);
                setForeground(TEXT_PRIMARY);
                setBorder(BorderFactory.createEmptyBorder(0, 6, 0, 6));
                setBackground(sel ? new Color(0x1A, 0x26, 0x4A)
                                  : (row % 2 == 0 ? BG_TABLE : BG_ROW_ALT));

                String status = String.valueOf(activityModel.getValueAt(row, 6));
                if (col == 6 || col == 5) {
                    setFont(FONT_LABEL);
                    if ("SAFE".equalsIgnoreCase(status)) {
                        setForeground(ACCENT_GREEN);
                    } else if ("CRITICAL".equalsIgnoreCase(status)) {
                        setForeground(ACCENT_RED);
                    } else if ("HIGH".equalsIgnoreCase(status)) {
                        setForeground(ACCENT_ORANGE);
                    } else if ("MEDIUM".equalsIgnoreCase(status)) {
                        setForeground(ACCENT_YELLOW);
                    } else {
                        setForeground(ACCENT_BLUE);
                    }
                } else if (col == 4) {
                    String sr = String.valueOf(val);
                    if (sr.startsWith("SAFE")) setForeground(ACCENT_GREEN);
                    else if (sr.startsWith("CRITICAL") || sr.startsWith("HIGH")) setForeground(ACCENT_RED);
                    else if (sr.startsWith("MEDIUM") || sr.startsWith("LOW")) setForeground(ACCENT_ORANGE);
                    else setForeground(TEXT_SECONDARY);
                }
                return this;
            }
        });

        int[] widths = {38, 92, 230, 220, 145, 52, 78, 74, 74};
        for (int i = 0; i < widths.length; i++) {
            table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        }

        panel.add(buildScrollPane(table), BorderLayout.CENTER);
        return panel;
    }

    // ── Module 2: Threat Severity Module ────────────────────────

    private JPanel buildSeverityModule() {
        JPanel root = new JPanel(new BorderLayout(10, 10));
        root.setBackground(BG_DARK);
        root.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        // Top row: 5 severity band cards
        JPanel cards = new JPanel(new GridLayout(1, 5, 10, 0));
        cards.setOpaque(false);
        cards.add(makeBandCard(Severity.NORMAL,   "SAFE (0)",          "Baseline safe activity", ACCENT_GREEN));
        cards.add(makeBandCard(Severity.LOW,      "LOW (1–29)",        "Log & weekly review",    ACCENT_BLUE));
        cards.add(makeBandCard(Severity.MEDIUM,   "MEDIUM (30–54)",    "Review within 24h",      ACCENT_YELLOW));
        cards.add(makeBandCard(Severity.HIGH,     "HIGH (55–79)",      "Investigate within 4h",  ACCENT_ORANGE));
        cards.add(makeBandCard(Severity.CRITICAL, "CRITICAL (80–100)", "SOC Priority 1",         ACCENT_RED));

        // Middle: Scoring Donut Chart + Live Decaying User Risk Board
        JPanel middle = new JPanel(new GridBagLayout());
        middle.setOpaque(false);
        GridBagConstraints mc = new GridBagConstraints();
        mc.gridy = 0; mc.fill = GridBagConstraints.BOTH; mc.weighty = 1.0;

        mc.gridx = 0; mc.weightx = 0.42; mc.insets = new Insets(0, 0, 0, 10);
        middle.add(donutChartSeverity, mc);

        mc.gridx = 1; mc.weightx = 0.58; mc.insets = new Insets(0, 0, 0, 0);
        middle.add(buildUserRiskPanel(), mc);

        // Bottom: Scoring rules summary
        JPanel rulesBox = new JPanel(new BorderLayout());
        rulesBox.setBackground(BG_CARD);
        rulesBox.setBorder(new CompoundBorder(
            new LineBorder(BORDER_COLOR, 1),
            new EmptyBorder(10, 14, 10, 14)
        ));
        rulesBox.add(buildSectionHeader("Active Threat Scoring Rules & Context Modifiers", ACCENT_BLUE),
                     BorderLayout.NORTH);
        JTextArea rulesText = new JTextArea(
            "• Browser / Site Risk (Chrome & Edge): Brand Impersonation (+80), Punycode Homograph (+75), IP Literal (+70), "
            + "@ Trick (+60), Suspicious Site (+55), Bad TLD (+45), Shortener (+40), Credential Path (+35), Deep Subdomains (+30), "
            + "Insecure HTTP (+20), Urgent Mail Lure (+25)\n"
            + "• Web Blacklists: Leak Channel (+90), Anonymiser / Cloud Share (+85), Piracy (+65)\n"
            + "• Endpoint & Exfiltration: Honeytoken Canary (+88), Exfil Spike (+60..100), Slow-and-Low Drip (+70)\n"
            + "• Copy & Removable Media: USB Copy (+25), Sensitive File (+45), Large ≥50MB (+15), Bulk ≥10 files (+15), "
            + "Clipboard Copy (+10), Sensitive Clipboard (+50)\n"
            + "• Context Modifiers: Off-Hours (+8), Sensitive Window (+7), Recidivism (+5 each, max +15), High Volume (+10), Policy Misuse (+60)"
        );
        rulesText.setEditable(false);
        rulesText.setLineWrap(true);
        rulesText.setWrapStyleWord(true);
        rulesText.setBackground(BG_CARD);
        rulesText.setForeground(TEXT_PRIMARY);
        rulesText.setFont(FONT_BODY);
        rulesBox.add(rulesText, BorderLayout.CENTER);

        root.add(cards, BorderLayout.NORTH);
        root.add(middle, BorderLayout.CENTER);
        root.add(rulesBox, BorderLayout.SOUTH);
        return root;
    }

    private JPanel makeBandCard(Severity sev, String title, String sla, Color accent) {
        JPanel card = new JPanel(new BorderLayout(0, 4));
        card.setBackground(BG_CARD);
        card.setBorder(new CompoundBorder(
            new LineBorder(BORDER_COLOR, 1),
            new EmptyBorder(10, 12, 10, 12)
        ));
        JLabel t = new JLabel(title);
        t.setFont(FONT_LABEL);
        t.setForeground(accent);

        JLabel count = new JLabel("0");
        count.setFont(new Font("Segoe UI", Font.BOLD, 24));
        count.setForeground(TEXT_PRIMARY);
        bandCardCounts.put(sev, count);

        JLabel sub = new JLabel(sla);
        sub.setFont(new Font("Segoe UI", Font.PLAIN, 10));
        sub.setForeground(TEXT_SECONDARY);

        card.add(t, BorderLayout.NORTH);
        card.add(count, BorderLayout.CENTER);
        card.add(sub, BorderLayout.SOUTH);
        return card;
    }

    private JPanel buildUserRiskPanel() {
        JPanel panel = new JPanel(new BorderLayout(0, 0));
        panel.setBackground(BG_DARK);

        panel.add(buildSectionHeader("User Risk (live, decaying)", ACCENT_BLUE), BorderLayout.NORTH);

        userRiskTable = new JTable(userRiskModel);
        styleTable(userRiskTable);
        userRiskTable.setDefaultRenderer(Object.class, new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(
                    JTable t, Object val, boolean sel, boolean foc, int row, int col) {
                super.getTableCellRendererComponent(t, val, sel, foc, row, col);
                setFont(FONT_MONO);
                setForeground(TEXT_PRIMARY);
                setBorder(BorderFactory.createEmptyBorder(0, 6, 0, 6));
                Object band = userRiskModel.getValueAt(row, 2);
                Severity sev = band instanceof Severity ? (Severity) band : Severity.LOW;
                setBackground(severityRowBg(sev, sel));
                if (col == 2 || col == 1) setForeground(severityFg(sev));
                return this;
            }
        });
        int[] w = {170, 55, 85, 65};
        for (int i = 0; i < w.length; i++) {
            userRiskTable.getColumnModel().getColumn(i).setPreferredWidth(w[i]);
        }

        panel.add(buildScrollPane(userRiskTable), BorderLayout.CENTER);
        return panel;
    }

    // ── Module 3: Incident & Copy Audit (Admin) ─────────────────

    private JPanel buildIncidentModule() {
        JPanel root = new JPanel(new BorderLayout(10, 10));
        root.setBackground(BG_DARK);
        root.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        // Top: USB & Clipboard Copy Audit Table (what the user copied)
        JPanel usbPanel = buildUsbPanel();

        // Bottom: Admin Explanation Viewer (IncidentNarrator output)
        JPanel explainPanel = new JPanel(new BorderLayout(8, 8));
        explainPanel.setBackground(BG_DARK);
        explainPanel.add(buildSectionHeader("Admin Incident Explanations (What User Copied / Browsed & Why)", ACCENT_BLUE),
                         BorderLayout.NORTH);

        incidentList = new JList<>(incidentListModel);
        incidentList.setBackground(BG_TABLE);
        incidentList.setForeground(TEXT_PRIMARY);
        incidentList.setSelectionBackground(new Color(0x1A, 0x26, 0x4A));
        incidentList.setFont(FONT_MONO);
        incidentList.setFixedCellHeight(26);
        incidentList.addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                int idx = incidentList.getSelectedIndex();
                showIncidentAt(idx);
            }
        });

        JScrollPane listScroll = new JScrollPane(incidentList);
        listScroll.setBorder(new LineBorder(BORDER_COLOR, 1));
        listScroll.setPreferredSize(new Dimension(360, 220));

        JPanel rightDetail = new JPanel(new BorderLayout(0, 6));
        rightDetail.setBackground(BG_TABLE);
        rightDetail.setBorder(new CompoundBorder(
            new LineBorder(BORDER_COLOR, 1),
            new EmptyBorder(8, 12, 8, 12)
        ));

        incidentTitleLabel = new JLabel("Select an incident or copy event to inspect the Admin explanation");
        incidentTitleLabel.setFont(FONT_HEADER);
        incidentTitleLabel.setForeground(ACCENT_ORANGE);

        incidentNarrativeArea = new JTextArea(
            "When a user copies files to USB, copies sensitive data to the clipboard, "
            + "visits a risky/phishing website, or breaks a permission grant, the full "
            + "explanation appears here automatically."
        );
        incidentNarrativeArea.setEditable(false);
        incidentNarrativeArea.setLineWrap(true);
        incidentNarrativeArea.setWrapStyleWord(true);
        incidentNarrativeArea.setBackground(BG_TABLE);
        incidentNarrativeArea.setForeground(TEXT_PRIMARY);
        incidentNarrativeArea.setFont(FONT_MONO);

        JScrollPane narScroll = new JScrollPane(incidentNarrativeArea);
        narScroll.setBorder(null);

        rightDetail.add(incidentTitleLabel, BorderLayout.NORTH);
        rightDetail.add(narScroll, BorderLayout.CENTER);

        JSplitPane explainSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, listScroll, rightDetail);
        explainSplit.setDividerLocation(390);
        explainSplit.setDividerSize(4);
        explainSplit.setBackground(BG_DARK);
        explainSplit.setBorder(null);
        explainPanel.add(explainSplit, BorderLayout.CENTER);

        JSplitPane mainSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, usbPanel, explainPanel);
        mainSplit.setDividerLocation(260);
        mainSplit.setDividerSize(4);
        mainSplit.setBackground(BG_DARK);
        mainSplit.setBorder(null);
        mainSplit.setContinuousLayout(true);

        root.add(mainSplit, BorderLayout.CENTER);
        return root;
    }

    private JPanel buildUsbPanel() {
        JPanel panel = new JPanel(new BorderLayout(0, 0));
        panel.setBackground(BG_DARK);

        panel.add(buildSectionHeader("Removable Media (USB) & Clipboard Copy Audit — what was copied", ACCENT_ORANGE),
                  BorderLayout.NORTH);

        JTable table = new JTable(usbModel);
        styleTable(table);
        table.setDefaultRenderer(Object.class, new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(
                    JTable t, Object val, boolean sel, boolean foc, int row, int col) {
                super.getTableCellRendererComponent(t, val, sel, foc, row, col);
                setFont(FONT_MONO);
                setForeground(TEXT_PRIMARY);
                setBorder(BorderFactory.createEmptyBorder(0, 6, 0, 6));
                setBackground(sel ? new Color(0x1A, 0x26, 0x4A)
                                  : (row % 2 == 0 ? BG_TABLE : BG_ROW_ALT));
                String a = String.valueOf(usbModel.getValueAt(row, 3));
                if (col == 3) {
                    if (a.contains("COPY"))        setForeground(ACCENT_ORANGE);
                    else if (a.contains("INSERT")) setForeground(ACCENT_GREEN);
                    else                           setForeground(TEXT_SECONDARY);
                } else if (col == 7) {
                    String risk = String.valueOf(val);
                    if (risk.contains("CRITICAL") || risk.contains("HIGH")) setForeground(ACCENT_RED);
                    else if (risk.contains("MEDIUM") || risk.contains("LOW")) setForeground(ACCENT_ORANGE);
                    else setForeground(ACCENT_GREEN);
                }
                return this;
            }
        });
        int[] w = {85, 110, 85, 115, 220, 260, 75, 95};
        for (int i = 0; i < w.length; i++) {
            table.getColumnModel().getColumn(i).setPreferredWidth(w[i]);
        }

        panel.add(buildScrollPane(table), BorderLayout.CENTER);
        return panel;
    }

    // ── Module 4: Alert & Phishing Module ───────────────────────

    private JPanel buildAlertModule() {
        JPanel root = new JPanel(new BorderLayout(10, 10));
        root.setBackground(BG_DARK);
        root.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        JPanel alertTablePanel = buildAlertPanel();

        // Right: Alert detail inspector
        JPanel detailPanel = new JPanel(new BorderLayout());
        detailPanel.setBackground(BG_TABLE);
        detailPanel.add(buildSectionHeader("Selected Alert Signal Breakdown", ACCENT_ORANGE),
                        BorderLayout.NORTH);

        alertDetailPane = new JEditorPane();
        alertDetailPane.setContentType("text/html");
        alertDetailPane.setEditable(false);
        alertDetailPane.setBackground(BG_TABLE);
        alertDetailPane.setForeground(TEXT_PRIMARY);
        alertDetailPane.setText("<html><body style='font-family:Segoe UI;color:#7A85AA;padding:12px;'>"
            + "No alerts fired yet. Select any alert row to view its score, MITRE technique, "
            + "and signal breakdown.</body></html>");
        JScrollPane detailScroll = new JScrollPane(alertDetailPane);
        detailScroll.setBorder(new LineBorder(BORDER_COLOR, 1));
        detailPanel.add(detailScroll, BorderLayout.CENTER);

        JSplitPane topSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, alertTablePanel, detailPanel);
        topSplit.setDividerLocation(740);
        topSplit.setDividerSize(4);
        topSplit.setBackground(BG_DARK);
        topSplit.setBorder(null);

        // Bottom: Chrome / Edge Browser Site Risk Log + Interactive URL Checker
        JPanel sitePanel = new JPanel(new BorderLayout(0, 6));
        sitePanel.setBackground(BG_DARK);

        JPanel siteTop = new JPanel(new BorderLayout(10, 0));
        siteTop.setOpaque(false);
        siteTop.add(buildSectionHeader("Chrome & Edge Site Risk Feed (Phishing & URL Inspection)", ACCENT_BLUE),
                    BorderLayout.WEST);

        JPanel checkBar = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 2));
        checkBar.setOpaque(false);
        JTextField urlInput = new JTextField(28);
        urlInput.setBackground(BG_TABLE);
        urlInput.setForeground(TEXT_PRIMARY);
        urlInput.setCaretColor(ACCENT_BLUE);
        urlInput.setFont(FONT_MONO);
        urlInput.setBorder(new CompoundBorder(
            new LineBorder(BORDER_COLOR, 1), new EmptyBorder(3, 6, 3, 6)));
        urlInput.setToolTipText("Enter a URL to inspect Site Risk (e.g. http://icicibank.com.secure-login.top/verify)");
        JButton checkBtn = makeHeaderButton("Inspect URL", ACCENT_BLUE);
        Runnable runCheck = () -> {
            String u = urlInput.getText().trim();
            if (!u.isEmpty() && onSiteCheckRequested != null) {
                onSiteCheckRequested.accept(u);
                urlInput.setText("");
            }
        };
        checkBtn.addActionListener(e -> runCheck.run());
        urlInput.addActionListener(e -> runCheck.run());
        checkBar.add(makeLabel("Test URL:", TEXT_SECONDARY, FONT_LABEL));
        checkBar.add(urlInput);
        checkBar.add(checkBtn);
        siteTop.add(checkBar, BorderLayout.EAST);

        sitePanel.add(siteTop, BorderLayout.NORTH);
        JTable siteTable = new JTable(siteRiskModel);
        styleTable(siteTable);
        siteTable.setDefaultRenderer(Object.class, new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(
                    JTable t, Object val, boolean sel, boolean foc, int row, int col) {
                super.getTableCellRendererComponent(t, val, sel, foc, row, col);
                setFont(FONT_MONO);
                setForeground(TEXT_PRIMARY);
                setBorder(BorderFactory.createEmptyBorder(0, 6, 0, 6));
                setBackground(sel ? new Color(0x1A, 0x26, 0x4A)
                                  : (row % 2 == 0 ? BG_TABLE : BG_ROW_ALT));
                if (col == 3) {
                    String verdict = String.valueOf(val);
                    setFont(FONT_LABEL);
                    if (verdict.startsWith("SAFE")) setForeground(ACCENT_GREEN);
                    else if (verdict.startsWith("CRITICAL") || verdict.startsWith("HIGH")) setForeground(ACCENT_RED);
                    else setForeground(ACCENT_ORANGE);
                }
                return this;
            }
        });
        int[] sw = {90, 260, 360, 190, 60};
        for (int i = 0; i < sw.length; i++) {
            siteTable.getColumnModel().getColumn(i).setPreferredWidth(sw[i]);
        }
        sitePanel.add(buildScrollPane(siteTable), BorderLayout.CENTER);

        JSplitPane vSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, topSplit, sitePanel);
        vSplit.setDividerLocation(370);
        vSplit.setDividerSize(4);
        vSplit.setBackground(BG_DARK);
        vSplit.setBorder(null);

        root.add(vSplit, BorderLayout.CENTER);
        return root;
    }

    private JPanel buildAlertPanel() {
        JPanel panel = new JPanel(new BorderLayout(0, 0));
        panel.setBackground(BG_DARK);

        panel.add(buildSectionHeader("Threat Alerts", ACCENT_RED), BorderLayout.NORTH);

        JTable table = new JTable(alertModel);
        styleTable(table);

        table.setDefaultRenderer(Object.class, new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(
                    JTable t, Object val, boolean sel, boolean foc, int row, int col) {
                super.getTableCellRendererComponent(t, val, sel, foc, row, col);
                setFont(FONT_MONO);
                setForeground(TEXT_PRIMARY);
                setBorder(BorderFactory.createEmptyBorder(0, 6, 0, 6));
                Object sevCell = alertModel.getValueAt(row, 2);
                Severity band = sevCell instanceof Severity
                                ? (Severity) sevCell : Severity.HIGH;

                setBackground(severityRowBg(band, sel));
                if (col == 2 || col == 1) {
                    setForeground(severityFg(band));
                    if (col == 2) setFont(FONT_LABEL);
                }
                return this;
            }
        });

        table.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                int r = table.getSelectedRow();
                if (r >= 0 && r < alertAssessments.size()) {
                    alertDetailPane.setText(buildAlertHtml(alertAssessments.get(r), alertTimesList.get(r)));
                    alertDetailPane.setCaretPosition(0);
                }
            }
        });

        int[] widths = {85, 50, 82, 95, 220};
        for (int i = 0; i < widths.length; i++) {
            table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        }
        table.setAutoResizeMode(JTable.AUTO_RESIZE_LAST_COLUMN);

        panel.add(buildScrollPane(table), BorderLayout.CENTER);
        return panel;
    }

    // ──────────────────────────────────────────────────────────────
    // Bottom Status Bar
    // ──────────────────────────────────────────────────────────────

    private JPanel buildStatusBar() {
        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT, 16, 6));
        bar.setBackground(BG_PANEL);

        bar.add(statusLabel);
        bar.add(makeSep());
        bar.add(agentStatusLabel);
        bar.add(makeSep());
        bar.add(dbStatusLabel);
        bar.add(makeSep());
        bar.add(rowCountLabel);
        bar.add(makeSep());
        bar.add(severityCountLabel);

        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 12, 6));
        right.setOpaque(false);
        right.add(sessionLabel);
        right.add(makeSep());
        right.add(makeLabel("v2.0  |  Port " + SocketServer.PORT + "  |  MySQL", TEXT_SECONDARY, FONT_LABEL));

        JPanel wrapper = new JPanel(new BorderLayout());
        wrapper.setOpaque(false);
        wrapper.add(bar, BorderLayout.WEST);
        wrapper.add(right, BorderLayout.EAST);

        JPanel outer = new JPanel(new BorderLayout());
        outer.setBackground(BG_PANEL);
        outer.setBorder(new MatteBorder(1, 0, 0, 0, BORDER_COLOR));
        outer.add(wrapper);
        return outer;
    }

    public void setDatabaseStatus(boolean connected) {
        SwingUtilities.invokeLater(() -> {
            if (connected) {
                dbStatusLabel.setText("● DB: Connected");
                dbStatusLabel.setForeground(ACCENT_GREEN);
            } else {
                dbStatusLabel.setText("○ DB: Offline (UI Active)");
                dbStatusLabel.setForeground(ACCENT_ORANGE);
            }
        });
    }

    public void setSiteCheckHandler(java.util.function.Consumer<String> handler) {
        this.onSiteCheckRequested = handler;
    }

    public void setAgentStatus(String status) {
        if (status == null) return;
        SwingUtilities.invokeLater(() -> {
            if (status.startsWith("CONNECTED:")) {
                String ip = status.substring("CONNECTED:".length());
                agentStatusLabel.setText("● Agent: Connected (" + ip + ":" + SocketServer.PORT + ")");
                agentStatusLabel.setForeground(ACCENT_GREEN);
            } else if (status.startsWith("LISTENING:")) {
                agentStatusLabel.setText("○ Agent: Waiting (Port " + SocketServer.PORT + ")");
                agentStatusLabel.setForeground(ACCENT_BLUE);
            } else if (status.startsWith("ERROR:")) {
                agentStatusLabel.setText("✖ " + status.substring("ERROR:".length()));
                agentStatusLabel.setForeground(ACCENT_RED);
            }
        });
    }

    // ──────────────────────────────────────────────────────────────
    // Public Telemetry API (thread-safe)
    // ──────────────────────────────────────────────────────────────

    public void addActivityRow(ActivityData data) {
        addActivityRow(data, LocalDateTime.now().format(TS_FMT));
    }

    public void addActivityRow(ActivityData data, String time) {
        addActivityRow(data, null, PhishingDetector.classifySite(data.current_url, data.active_window, null), time);
    }

    public void addActivityRow(ActivityData data, RiskAssessment assessment, String siteRiskLabel) {
        addActivityRow(data, assessment, siteRiskLabel, LocalDateTime.now().format(TS_FMT));
    }

    public void addActivityRow(ActivityData data, RiskAssessment assessment, String siteRiskLabel, String time) {
        SwingUtilities.invokeLater(() -> {
            rowCount++;
            int score = assessment == null ? 0 : assessment.getRiskScore();
            Severity sev = assessment == null ? Severity.NORMAL : assessment.getSeverity();
            String statusText = score <= 0 ? "SAFE" : sev.label();
            String sr = (siteRiskLabel == null || siteRiskLabel.isEmpty()) ? "—" : siteRiskLabel;

            activityModel.insertRow(0, new Object[]{
                rowCount,
                time,
                ellipsis(data.active_window, 36),
                ellipsis(data.current_url,   34),
                sr,
                score,
                statusText,
                formatBytes(data.bytes_sent),
                formatBytes(data.bytes_received)
            });

            if (activityModel.getRowCount() > 500) {
                activityModel.removeRow(activityModel.getRowCount() - 1);
            }

            rowCountLabel.setText("Logs: " + rowCount);

            // Update charts & hero banner
            lineChartUser.addSample(score, time, data.active_window);
            donutChartUser.record(sev, score);
            donutChartSeverity.record(sev, score);
            if (sev == Severity.NORMAL) {
                severityCounts.merge(Severity.NORMAL, 1, Integer::sum);
                refreshSeverityCounts();
            }
            updateHeroBanner(data, score, sev, sr);

            // Track Chrome/Edge/browser site risk feed
            boolean hasUrl = data.current_url != null && !data.current_url.trim().isEmpty();
            if (hasUrl || PhishingDetector.isBrowserWindow(data.active_window)) {
                if (hasUrl) {
                    siteRiskModel.insertRow(0, new Object[]{
                        time,
                        ellipsis(data.active_window, 34),
                        ellipsis(data.current_url, 48),
                        sr,
                        score
                    });
                    if (siteRiskModel.getRowCount() > 250) {
                        siteRiskModel.removeRow(siteRiskModel.getRowCount() - 1);
                    }
                }
            }

            // Fast non-blocking toast for risky sites visited in Chrome/Edge
            if (frame != null && score > 0 && hasUrl) {
                ToastNotification.show(
                    frame, sev, score,
                    "Site Risk Detected (" + sr + ")",
                    ellipsis(data.current_url, 90)
                );
            }
        });
    }

    private void updateHeroBanner(ActivityData data, int score, Severity sev, String siteRisk) {
        if (score <= 0) {
            heroStatusPill.setText("  ● SYSTEM SAFE  ");
            heroStatusPill.setForeground(ACCENT_GREEN);
            heroStatusPill.setBackground(new Color(0x05, 0x26, 0x1A));
            heroStatusPill.setBorder(new CompoundBorder(
                new LineBorder(ACCENT_GREEN, 1), new EmptyBorder(4, 10, 4, 10)));
            heroScoreValue.setForeground(ACCENT_GREEN);
        } else {
            Color c = severityFg(sev);
            heroStatusPill.setText("  ▲ " + sev.label() + " RISK  ");
            heroStatusPill.setForeground(c);
            heroStatusPill.setBackground(severityRowBg(sev, false));
            heroStatusPill.setBorder(new CompoundBorder(
                new LineBorder(c, 1), new EmptyBorder(4, 10, 4, 10)));
            heroScoreValue.setForeground(c);
        }
        heroScoreValue.setText(score + " / 100");
        String win = (data.active_window == null || data.active_window.isEmpty())
            ? "Idle / Desktop" : ellipsis(data.active_window, 48);
        heroActivityValue.setText(win);

        if (data.current_url != null && !data.current_url.isEmpty()) {
            heroSiteRiskValue.setText(siteRisk + " — " + ellipsis(data.current_url, 38));
        } else {
            heroSiteRiskValue.setText(siteRisk);
        }
        heroSiteRiskValue.setForeground(
            siteRisk.startsWith("SAFE") ? ACCENT_GREEN
            : (siteRisk.equals("—") ? TEXT_SECONDARY
            : (score >= 55 ? ACCENT_RED : ACCENT_ORANGE))
        );
    }

    public void showThreatAlert(RiskAssessment assessment) {
        showThreatAlert(assessment, LocalDateTime.now().format(TS_FMT));
    }

    public void showThreatAlert(RiskAssessment assessment, String time) {
        SwingUtilities.invokeLater(() -> {
            try {
                Toolkit.getDefaultToolkit().beep();
            } catch (RuntimeException ignored) { }

            lastAssessment = assessment;
            int      riskScore = assessment.getRiskScore();
            Severity severity  = assessment.getSeverity();
            String   reason    = assessment.getPrimaryReason();

            alertModel.insertRow(0, new Object[]{
                time, riskScore, severity, techniqueId(assessment.getTechnique()),
                ellipsis(reason, 52)
            });
            alertAssessments.add(0, assessment);
            alertTimesList.add(0, time);

            if (alertDetailPane != null) {
                alertDetailPane.setText(buildAlertHtml(assessment, time));
                alertDetailPane.setCaretPosition(0);
            }

            severityCounts.merge(severity, 1, Integer::sum);
            refreshSeverityCounts();

            if (frame == null) return;

            String headline = !assessment.getMaliciousUrl().isEmpty()
                ? "Site Risk: " + ellipsis(assessment.getMaliciousUrl(), 50)
                : (!assessment.getFileName().isEmpty()
                    ? "Copy / File Risk: " + assessment.getFileName()
                    : severity.label() + " Threat Detected");
            ToastNotification.show(frame, severity, riskScore, headline, ellipsis(reason, 110));
        });
    }

    public String buildAlertHtml(RiskAssessment assessment, String time) {
        int      riskScore = assessment.getRiskScore();
        Severity severity  = assessment.getSeverity();
        String   reason    = assessment.getPrimaryReason();
        String   hex       = severityHex(severity);
        String   title     = severityTitle(severity);

        StringBuilder breakdown = new StringBuilder();
        for (RiskSignal sig : assessment.getSignals()) {
            breakdown.append("<tr><td style='padding-right:10px;color:#7A85AA;'>")
                     .append(escapeHtml(sig.name()))
                     .append("</td><td style='color:").append(hex)
                     .append(";'>&nbsp;+").append(sig.points()).append("</td>")
                     .append("<td style='color:#7A85AA;'>&nbsp;")
                     .append(escapeHtml(ellipsis(sig.detail(), 86))).append("</td></tr>");
        }

        return "<html><body style='width:470px; font-family:Segoe UI; color:#E8ECFF;'>"
            + "<h2 style='color:" + hex + ";'>" + title + "</h2>"
            + "<hr style='border-color:#2A0808;'/>"
            + "<table>"
            + "<tr><td><b>Severity score:</b></td><td style='color:" + hex + ";'>&nbsp;"
                + riskScore + " / 100</td></tr>"
            + "<tr><td><b>Severity band:</b></td><td style='color:" + hex + ";'>&nbsp;"
                + severity.label() + "</td></tr>"
            + (assessment.getTechnique().isEmpty() ? "" :
                "<tr><td><b>MITRE ATT&amp;CK:</b></td><td>&nbsp;"
                + escapeHtml(assessment.getTechnique()) + "</td></tr>")
            + "<tr><td><b>Response:</b></td><td>&nbsp;"
                + escapeHtml(severity.response()) + "</td></tr>"
            + "<tr><td><b>Reason:</b></td><td>&nbsp;"
                + escapeHtml(reason) + "</td></tr>"
            + (assessment.getMaliciousUrl().isEmpty() ? "" :
                "<tr><td><b>URL:</b></td><td>&nbsp;"
                + escapeHtml(ellipsis(assessment.getMaliciousUrl(), 60)) + "</td></tr>")
            + "<tr><td><b>Time:</b></td><td>&nbsp;" + time + "</td></tr>"
            + "</table>"
            + "<br><b style='color:#E8ECFF;'>Score breakdown</b>"
            + "<table>" + breakdown + "</table>"
            + "<br><i style='color:#7A85AA;'>Investigate immediately. "
            + "Score, band and breakdown have been recorded to the database.</i>"
            + "</body></html>";
    }

    private void refreshSeverityCounts() {
        int safe = severityCounts.getOrDefault(Severity.NORMAL, 0);
        int low  = severityCounts.getOrDefault(Severity.LOW, 0);
        int med  = severityCounts.getOrDefault(Severity.MEDIUM, 0);
        int high = severityCounts.getOrDefault(Severity.HIGH, 0);
        int crit = severityCounts.getOrDefault(Severity.CRITICAL, 0);

        severityCountLabel.setText(
            "CRITICAL " + crit + "  |  HIGH " + high + "  |  MEDIUM " + med);
        severityCountLabel.setForeground(crit > 0 ? ACCENT_RED
                                        : high > 0 ? ACCENT_ORANGE
                                        : TEXT_SECONDARY);

        setCardCount(Severity.NORMAL, safe);
        setCardCount(Severity.LOW, low);
        setCardCount(Severity.MEDIUM, med);
        setCardCount(Severity.HIGH, high);
        setCardCount(Severity.CRITICAL, crit);
    }

    private void setCardCount(Severity s, int v) {
        JLabel l = bandCardCounts.get(s);
        if (l != null) l.setText(String.valueOf(v));
    }

    // ──────────────────────────────────────────────────────────────
    // USB & Clipboard Copy Audit
    // ──────────────────────────────────────────────────────────────

    public void addUsbRow(ActivityData data) {
        addUsbRow(data, null, LocalDateTime.now().format(TS_FMT));
    }

    public void addUsbRow(ActivityData data, String time) {
        addUsbRow(data, null, time);
    }

    public void addUsbRow(ActivityData data, RiskAssessment assessment, String time) {
        SwingUtilities.invokeLater(() -> {
            String type = data.event_type == null ? "" : data.event_type.toLowerCase();
            String action;
            switch (type) {
                case "usb_insert":     action = "USB INSERT";     break;
                case "usb_remove":     action = "USB REMOVE";     break;
                case "usb_copy":       action = "USB COPY";       break;
                case "clipboard_copy": action = "CLIPBOARD COPY"; break;
                default:               action = type.toUpperCase();
            }
            String user = (data.user == null || data.user.isEmpty()) ? "unknown"
                        : (data.host == null || data.host.isEmpty() ? data.user : data.user + "@" + data.host);
            String file = ("usb_copy".equals(type) || "clipboard_copy".equals(type))
                        ? ellipsis(data.file_name, 42) : "—";
            String path = ("usb_copy".equals(type) || "clipboard_copy".equals(type))
                        ? ellipsis(data.file_path, 48) : "—";
            String size = ("usb_copy".equals(type) || "clipboard_copy".equals(type))
                        ? formatBytes(data.file_size) : "—";

            int score = assessment == null ? 0 : assessment.getRiskScore();
            Severity sev = assessment == null ? Severity.NORMAL : assessment.getSeverity();
            String riskStr = score <= 0 ? "SAFE (0)" : sev.label() + " (" + score + ")";

            usbModel.insertRow(0, new Object[]{
                time, user, data.drive, action, file, path, size, riskStr
            });
            if (usbModel.getRowCount() > 300) {
                usbModel.removeRow(usbModel.getRowCount() - 1);
            }

            if ("usb_copy".equals(type) || "clipboard_copy".equals(type)) {
                lineChartUser.addSample(score, time, action + ": " + file);
                donutChartUser.record(sev, score);
                donutChartSeverity.record(sev, score);
            }
        });
    }

    // ──────────────────────────────────────────────────────────────
    // User Risk board
    // ──────────────────────────────────────────────────────────────

    public void setUserRiskSupplier(Supplier<List<ThreatDetectionEngine.UserRisk>> supplier) {
        this.userRiskSupplier = supplier;
        Timer timer = new Timer(3000, e -> refreshUserRisk());
        timer.setInitialDelay(1500);
        timer.start();
    }

    private void refreshUserRisk() {
        if (userRiskSupplier == null) return;
        List<ThreatDetectionEngine.UserRisk> snapshot;
        try {
            snapshot = userRiskSupplier.get();
        } catch (RuntimeException ex) {
            return;
        }
        updateUserRiskBoard(snapshot);
    }

    public void updateUserRiskBoard(List<ThreatDetectionEngine.UserRisk> snapshot) {
        SwingUtilities.invokeLater(() -> {
            userRiskModel.setRowCount(0);
            int shown = 0;
            for (ThreatDetectionEngine.UserRisk u : snapshot) {
                String key = u.getKey();
                int at = key.indexOf('@');
                riskByUser.put(at > 0 ? key.substring(0, at) : key, u.getScore());
                if (shown++ >= 12) break;
                userRiskModel.addRow(new Object[]{
                    u.getKey(), u.getScore(), u.getSeverity(), u.getAlerts()
                });
            }
        });
    }

    // ──────────────────────────────────────────────────────────────
    // Session, RBAC & Administrator Explanations
    // ──────────────────────────────────────────────────────────────

    public void setAccessControl(AuthManager auth, AdminNotifier notifier, AppUser session) {
        this.auth     = auth;
        this.notifier = notifier;
        this.session  = session;

        boolean isAdmin = session != null && session.isAdmin();

        if (sessionLabel != null) {
            sessionLabel.setText(session == null ? "Not signed in"
                : "Signed in: " + session.display());
            sessionLabel.setForeground(isAdmin ? ACCENT_GREEN : ACCENT_BLUE);
        }
        if (usersBtn != null)   usersBtn.setVisible(isAdmin);
        if (notifBtn != null)   notifBtn.setVisible(isAdmin);
        if (huntBtn != null)    huntBtn.setVisible(isAdmin);
        if (actionsBtn != null) actionsBtn.setVisible(isAdmin);
        if (caseBtn != null)    caseBtn.setVisible(isAdmin);

        // User role sees User Monitor, Threat Severity, and Alert & Phishing;
        // Incident & Copy Audit (with Admin explanations & copy trail) is shown to Admin.
        if (moduleTabs != null && incidentTabPanel != null) {
            int idx = moduleTabs.indexOfComponent(incidentTabPanel);
            if (!isAdmin && idx >= 0) {
                moduleTabs.removeTabAt(idx);
            } else if (isAdmin && idx < 0) {
                moduleTabs.insertTab("Incident & Copy Audit", null, incidentTabPanel, null, 2);
            }
        }

        refreshActionButton();
        if (notifier != null) {
            loadExistingNotifications();
            notifier.addListener(this::onAdminNotification);
        }
        refreshNotificationButton();
    }

    private void loadExistingNotifications() {
        if (notifier == null) return;
        SwingUtilities.invokeLater(() -> {
            incidentItems.clear();
            incidentListModel.clear();
            for (AdminNotifier.Notification n : notifier.all()) {
                incidentItems.add(n);
                incidentListModel.addElement(formatIncidentRow(n));
            }
            if (!incidentItems.isEmpty() && incidentList != null) {
                incidentList.setSelectedIndex(0);
            }
        });
    }

    private void onAdminNotification(AdminNotifier.Notification n) {
        SwingUtilities.invokeLater(() -> {
            refreshNotificationButton();

            incidentItems.add(0, n);
            incidentListModel.add(0, formatIncidentRow(n));
            if (incidentList != null) {
                incidentList.setSelectedIndex(0);
            }
            showIncidentAt(0);

            if (frame == null) return;
            if (session == null || !session.isAdmin()) return;

            if (n.score >= 30) {
                try {
                    Toolkit.getDefaultToolkit().beep();
                } catch (RuntimeException ignored) { }
                Severity sev = Severity.fromScore(n.score);
                ToastNotification.show(
                    frame, sev, n.score,
                    n.title,
                    "Admin explanation ready in Incident & Copy Audit [" + n.mode + "]"
                );
            }
        });
    }

    private String formatIncidentRow(AdminNotifier.Notification n) {
        return String.format("[%s] %s (%d) — %s",
            n.severity, n.username, n.score, ellipsis(n.title, 48));
    }

    private void showIncidentAt(int idx) {
        if (idx < 0 || idx >= incidentItems.size()) return;
        AdminNotifier.Notification n = incidentItems.get(idx);
        if (incidentTitleLabel != null) {
            incidentTitleLabel.setText(n.title + "   [" + n.mode + " · " + n.time + "]");
        }
        if (incidentNarrativeArea != null) {
            incidentNarrativeArea.setText(n.narrative);
            incidentNarrativeArea.setCaretPosition(0);
        }
    }

    private void refreshNotificationButton() {
        if (notifBtn == null) return;
        int unread = notifier == null ? 0 : notifier.unreadCount();
        notifBtn.setText(unread > 0 ? "Notifications (" + unread + ")" : "Notifications");
    }

    // ──────────────────────────────────────────────────────────────
    // Response automation, hunting and case reports
    // ──────────────────────────────────────────────────────────────

    public void setResponseAndHunt(HuntIndex hunt, ResponsePlaybook playbook) {
        this.hunt = hunt;
        this.playbook = playbook;
        if (playbook != null) {
            playbook.addListener(a -> SwingUtilities.invokeLater(this::refreshActionButton));
        }
        refreshActionButton();
    }

    private void refreshActionButton() {
        if (actionsBtn == null) return;
        int n = playbook == null ? 0 : playbook.pendingCount();
        actionsBtn.setText(n > 0 ? "Actions (" + n + ")" : "Actions");
    }

    public boolean requireStepUp() {
        if (session == null || auth == null || frame == null) return true;

        int risk = riskByUser.getOrDefault(session.getUsername(), 0);
        if (!forceReauth && risk < 80) return true;

        boolean ok = LoginDialog.reauthenticate(frame, auth, session.getUsername());
        if (ok) forceReauth = false;
        return ok;
    }

    private void exportCaseReport() {
        if (lastAssessment == null) {
            JOptionPane.showMessageDialog(frame,
                "No incident yet. The case report is built from the most recent alert.",
                "Nothing to export", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        if (!requireStepUp()) return;

        try {
            String username = session == null ? "admin" : session.getUsername();
            String userKey = username;

            AppUser subject = auth == null ? null : auth.get(username);
            List<HuntIndex.Entry> evidence = hunt == null
                ? java.util.Collections.emptyList()
                : hunt.search("user=" + username, 14);

            AdminNotifier.Notification note = null;
            if (notifier != null) {
                for (AdminNotifier.Notification n : notifier.all()) {
                    if (username.equals(n.username)) { note = n; break; }
                }
            }

            java.io.File dir = new java.io.File("reports");
            java.io.File pdf = CaseReportExporter.exportPdf(
                dir, lastAssessment, subject, userKey, note, evidence, username);
            java.io.File csv = CaseReportExporter.exportCsv(
                dir, lastAssessment, subject, userKey, evidence);

            JOptionPane.showMessageDialog(frame,
                "Case report written to:\n  " + pdf.getAbsolutePath()
                + "\n  " + csv.getAbsolutePath(),
                "Case report exported", JOptionPane.INFORMATION_MESSAGE);
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(frame,
                "Export failed: " + ex.getMessage(),
                "Case report", JOptionPane.ERROR_MESSAGE);
        }
    }

    // ──────────────────────────────────────────────────────────────
    // Severity & Styling Helpers
    // ──────────────────────────────────────────────────────────────

    private static Color severityFg(Severity s) {
        switch (s) {
            case CRITICAL: return ACCENT_RED;
            case HIGH:     return ACCENT_ORANGE;
            case MEDIUM:   return ACCENT_YELLOW;
            case LOW:      return ACCENT_BLUE;
            default:       return ACCENT_GREEN;
        }
    }

    private static Color severityRowBg(Severity s, boolean selected) {
        switch (s) {
            case CRITICAL: return selected ? new Color(0x6B, 0x00, 0x00) : new Color(0x2A, 0x08, 0x08);
            case HIGH:     return selected ? new Color(0x4A, 0x30, 0x00) : new Color(0x1E, 0x14, 0x03);
            case MEDIUM:   return selected ? new Color(0x3A, 0x33, 0x00) : new Color(0x18, 0x16, 0x03);
            case LOW:      return selected ? new Color(0x0E, 0x26, 0x42) : new Color(0x0A, 0x18, 0x29);
            default:       return selected ? new Color(0x00, 0x33, 0x22) : new Color(0x05, 0x18, 0x12);
        }
    }

    private static String techniqueId(String technique) {
        if (technique == null || technique.isEmpty()) return "—";
        int cut = technique.indexOf("  ");
        String id = cut > 0 ? technique.substring(0, cut) : technique;
        return id.length() > 14 ? id.substring(0, 14) : id;
    }

    private static String severityHex(Severity s) {
        switch (s) {
            case CRITICAL: return "#FF2727";
            case HIGH:     return "#FF8C00";
            case MEDIUM:   return "#FFD166";
            case LOW:      return "#00A8FF";
            default:       return "#00FF9C";
        }
    }

    private static String severityTitle(Severity s) {
        switch (s) {
            case CRITICAL: return "🔴  CRITICAL THREAT DETECTED";
            case HIGH:     return "🟠  HIGH THREAT DETECTED";
            case MEDIUM:   return "🟡  MEDIUM THREAT DETECTED";
            case LOW:      return "🔵  LOW RISK DETECTED";
            default:       return "🟢  SAFE ACTIVITY";
        }
    }

    private void applyGlobalTheme() {
        UIManager.put("OptionPane.background",        BG_PANEL);
        UIManager.put("Panel.background",             BG_PANEL);
        UIManager.put("OptionPane.messageForeground", TEXT_PRIMARY);
        UIManager.put("Button.background",            BG_HEADER);
        UIManager.put("Button.foreground",            TEXT_PRIMARY);
        UIManager.put("ScrollPane.background",        BG_TABLE);
        UIManager.put("Viewport.background",          BG_TABLE);
        UIManager.put("TabbedPane.background",        BG_PANEL);
        UIManager.put("TabbedPane.foreground",        TEXT_PRIMARY);
        UIManager.put("TabbedPane.selected",          BG_HEADER);
        UIManager.put("TabbedPane.contentAreaColor",  BG_DARK);
    }

    private void styleTable(JTable table) {
        table.setBackground(BG_TABLE);
        table.setForeground(TEXT_PRIMARY);
        table.setFont(FONT_MONO);
        table.setRowHeight(26);
        table.setGridColor(BORDER_COLOR);
        table.setSelectionBackground(new Color(0x1A, 0x26, 0x4A));
        table.setSelectionForeground(TEXT_PRIMARY);
        table.setShowGrid(true);
        table.setIntercellSpacing(new Dimension(0, 1));
        table.setFillsViewportHeight(true);
        table.getTableHeader().setReorderingAllowed(false);

        JTableHeader header = table.getTableHeader();
        header.setBackground(BG_HEADER);
        header.setForeground(ACCENT_BLUE);
        header.setFont(FONT_HEADER);
        header.setBorder(new MatteBorder(0, 0, 1, 0, BORDER_COLOR));
        header.setPreferredSize(new Dimension(0, 32));

        DefaultTableCellRenderer cellRenderer = new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(
                    JTable t, Object v, boolean sel, boolean foc, int row, int col) {
                super.getTableCellRendererComponent(t, v, sel, foc, row, col);
                setFont(FONT_MONO);
                setForeground(TEXT_PRIMARY);
                setBorder(BorderFactory.createEmptyBorder(0, 6, 0, 6));
                setBackground(sel ? new Color(0x1A, 0x26, 0x4A)
                                  : (row % 2 == 0 ? BG_TABLE : BG_ROW_ALT));
                return this;
            }
        };
        table.setDefaultRenderer(Object.class, cellRenderer);
    }

    private JScrollPane buildScrollPane(JTable table) {
        JScrollPane scroll = new JScrollPane(table);
        scroll.setBackground(BG_TABLE);
        scroll.getViewport().setBackground(BG_TABLE);
        scroll.setBorder(BorderFactory.createLineBorder(BORDER_COLOR, 1));
        scroll.getVerticalScrollBar().setUnitIncrement(16);
        return scroll;
    }

    private JPanel buildSectionHeader(String text, Color accentColor) {
        JPanel panel = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 6));
        panel.setOpaque(false);

        JPanel bar = new JPanel();
        bar.setPreferredSize(new Dimension(3, 20));
        bar.setBackground(accentColor);
        panel.add(bar);

        JLabel label = new JLabel(text);
        label.setFont(FONT_HEADER);
        label.setForeground(TEXT_PRIMARY);
        panel.add(label);

        JPanel outer = new JPanel(new BorderLayout());
        outer.setOpaque(false);
        outer.setBorder(BorderFactory.createEmptyBorder(0, 0, 6, 0));
        outer.add(panel);
        return outer;
    }

    private JButton makeHeaderButton(String text, Color accent) {
        JButton b = new JButton(text);
        b.setFont(FONT_LABEL);
        b.setForeground(accent);
        b.setBackground(BG_HEADER);
        b.setBorder(new CompoundBorder(
            new LineBorder(BORDER_COLOR, 1),
            new EmptyBorder(3, 10, 3, 10)));
        b.setFocusPainted(false);
        b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        return b;
    }

    private JLabel makeLabel(String text, Color color, Font font) {
        JLabel l = new JLabel(text);
        l.setForeground(color);
        l.setFont(font);
        return l;
    }

    private JLabel makeSep() {
        JLabel sep = new JLabel("|");
        sep.setForeground(BORDER_COLOR);
        sep.setFont(FONT_LABEL);
        return sep;
    }

    private String ellipsis(String s, int max) {
        if (s == null || s.length() <= max) return s == null ? "" : s;
        return s.substring(0, max - 1) + "…";
    }

    private String formatBytes(long b) {
        if (b < 1_024)         return b + " B";
        if (b < 1_048_576)     return String.format("%.1f KB", b / 1_024.0);
        if (b < 1_073_741_824) return String.format("%.1f MB", b / 1_048_576.0);
        return String.format("%.2f GB", b / 1_073_741_824.0);
    }

    private String escapeHtml(String s) {
        return s == null ? "" : s.replace("&","&amp;").replace("<","&lt;").replace(">","&gt;");
    }
}
