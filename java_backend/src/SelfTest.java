package com.insiderthreat;

import java.time.LocalDateTime;
import java.util.List;

/**
 * SelfTest
 * ─────────────────────────────────────────────────────────────
 * Offline demonstration / verification of the scoring model.
 * Runs the engine against synthetic telemetry frames and prints
 * the score, the band, the MITRE technique and the per-signal
 * breakdown for each one. Needs no MySQL, no Swing and no Python
 * agent, so it is safe to run during a viva or to paste into a
 * report.
 *
 * Each scenario uses a fresh engine (so recidivism and the
 * long-term baseline start clean) except where escalation or a
 * sustained-rate rule is the point.
 *
 * Run:
 *   java -cp ".;lib/*" com.insiderthreat.SelfTest
 * ─────────────────────────────────────────────────────────────
 */
public class SelfTest {

    public static void main(String[] args) {
        System.out.println("Severity scoring self-test  —  " + LocalDateTime.now());
        System.out.println("Bands: LOW 1-29 | MEDIUM 30-54 | HIGH 55-79 | CRITICAL 80-100");
        System.out.println();

        scenario("1. Clean browsing (no signal)",
                frame("Google Chrome - Company Intranet", "https://intranet.company.com", 8_000, 90_000));

        scenario("2. Piracy site  → expect HIGH",
                frame("Google Chrome - Watch Online", "https://movierulz.example/movie", 9_000, 70_000));

        scenario("3. Anonymous file-share (MEGA)  → expect CRITICAL",
                frame("Google Chrome - MEGA", "https://mega.nz/file/abc123", 40_000, 60_000));

        scenario("4. Raw paste channel  → expect CRITICAL",
                frame("Google Chrome - paste", "https://pastebin.com/raw/XyZ", 5_000, 20_000));

        scenario("5. Moderate upload spike  → expect HIGH",
                frame("Google Chrome - mail", "https://mail.company.com", 520_000, 30_000));

        scenario("6. Spike while a payroll file is open  → modifiers add up",
                frame("Excel - payroll_march_2026.xlsx (Confidential)", "https://drive.example/upload",
                      5_000_000, 25_000));

        scenario("7. Honeytoken file opened  → expect CRITICAL (T1005)",
                frame("Excel - salary_master_2026.xlsx", "", 4_000, 12_000));

        // ── Scenario 8: slow-and-low drip ────────────────────────
        System.out.println("── 8. Slow-and-low upload: 20 KB/frame for 25 min, then 120 KB/frame");
        System.out.println("      → no single frame is a spike, but the sustained rate is");
        // A virtual clock lets the test simulate 25 minutes of history and
        // then 10 minutes of drip without actually waiting.
        long[] vclock = { System.currentTimeMillis() };
        DatabaseManager dripDb = new DatabaseManager();
        ThreatDetectionEngine drip = new ThreatDetectionEngine(dripDb, a -> { }, () -> vclock[0]);

        for (int i = 0; i < 500; i++) {          // 25 min of normal 20 KB uploads
            drip.analyse(frame("Google Chrome - Company Wiki", "https://wiki.company.com", 20_000, 50_000));
            vclock[0] += 3_000;
        }
        RiskAssessment dripHit = null;
        for (int i = 0; i < 200; i++) {          // 10 min of steady 120 KB uploads
            RiskAssessment r = drip.analyse(
                frame("Google Chrome - Drive", "https://drive.example/upload", 120_000, 40_000));
            vclock[0] += 3_000;
            if (r != null) dripHit = r;
        }
        if (dripHit == null) {
            System.out.println("   no signal — the drip rule did not fire");
        } else {
            System.out.print(dripHit.getExplanation());
        }
        System.out.println();

        // ── Scenario 9: recidivism on one engine ─────────────────
        ThreatDetectionEngine repeat = newEngine();
        System.out.println("── 9. Same violation 3× in a row on one engine → recidivism escalates");
        for (int i = 1; i <= 3; i++) {
            RiskAssessment r = repeat.analyse(
                frame("Google Chrome - Watch Online", "https://movierulz.example/movie", 9_000, 70_000));
            System.out.println("   attempt " + i + ": score=" + r.getRiskScore()
                + "  band=" + r.getSeverity().label()
                + "  signals=[" + r.getBreakdown() + "]");
        }
        System.out.println();

        // ── Scenario 10: per-user risk board ─────────────────────
        System.out.println("── 10. User Risk board (decaying per-user score)");
        ThreatDetectionEngine multi = newEngine();
        multi.analyse(withUser(frame("Chrome - MEGA", "https://mega.nz/x", 40_000, 10_000), "priya", "FIN-PC-07"));
        multi.analyse(withUser(frame("Chrome - Watch Online", "https://movierulz.example/a", 9_000, 70_000), "arjun", "DEV-PC-02"));
        multi.analyse(withUser(frame("Excel - salary_master_2026.xlsx", "", 4_000, 9_000), "priya", "FIN-PC-07"));
        multi.analyse(withUser(frame("Chrome - wiki", "https://wiki.company.com", 8_000, 40_000), "ravi", "HR-PC-01"));

        List<ThreatDetectionEngine.UserRisk> board = multi.getUserRiskSnapshot();
        System.out.printf("   %-22s %6s  %-9s %s%n", "USER", "RISK", "BAND", "ALERTS");
        for (ThreatDetectionEngine.UserRisk u : board) {
            System.out.printf("   %-22s %6d  %-9s %d%n",
                u.getKey(), u.getScore(), u.getSeverity().label(), u.getAlerts());
        }
        System.out.println();

        // ── Scenario 11: phishing heuristics ─────────────────────
        System.out.println("── 11. Phishing heuristics (URL + mail-window title)");
        phishScenario("a) lookalike bank domain",
                "http://icicibank.com.secure-login.top/verify", "Google Chrome - Net Banking");
        phishScenario("b) login page on a raw IP",
                "http://185.42.13.9/login", "Google Chrome");
        phishScenario("c) @ trick hides the real host",
                "http://icicibank.com@evil.tk/account", "Google Chrome");
        phishScenario("d) punycode homograph",
                "http://xn--pypal-4ve.com/signin", "Google Chrome");
        phishScenario("e) genuine bank domain (should stay clean)",
                "https://www.icicibank.com/personal-banking", "Google Chrome - ICICI Bank");
        phishScenario("f) urgency lure in a mail window",
                "", "Gmail - URGENT: your account will be closed, verify your account");
        System.out.println();

        // ── Scenario 12: removable media ─────────────────────────
        System.out.println("── 12. Removable media: insert, plain copy, sensitive copy, bulk");
        ThreatDetectionEngine usb = newEngine();
        usbScenario("a) pendrive inserted (E:)",
                usb.analyse(usbFrame("usb_insert", "E:", "", "", 0)));
        usbScenario("b) holiday photo copied (not data)",
                usb.analyse(usbFrame("usb_copy", "E:", "IMG_2026.jpg", "E:\\photos\\IMG_2026.jpg", 2_400_000)));
        usbScenario("c) customer_master.xlsx copied",
                usb.analyse(usbFrame("usb_copy", "E:", "customer_master.xlsx", "E:\\customer_master.xlsx", 8_600_000)));

        RiskAssessment bulk = null;
        for (int i = 1; i <= 12; i++) {
            bulk = usb.analyse(usbFrame("usb_copy", "E:", "kyc_scan_" + i + ".pdf",
                                        "E:\\kyc\\kyc_scan_" + i + ".pdf", 900_000));
        }
        usbScenario("d) 12th KYC PDF copied in one session", bulk);

        System.out.println();
        System.out.println("Done. No database connection was required.");
    }

    /** Builds an engine with a disconnected DatabaseManager and a no-op listener. */
    private static ThreatDetectionEngine newEngine() {
        DatabaseManager db = new DatabaseManager();   // offline mode if MySQL is absent
        ThreatDetectionEngine engine = new ThreatDetectionEngine(db, a -> { });

        // Warm up the exfiltration baseline with 20 normal frames.
        // The values vary on purpose: a flat baseline would make any
        // upload an infinite Z-score. Here mean ≈ 300 KB, σ ≈ 60 KB.
        for (int i = 0; i < 20; i++) {
            long normal = 300_000L + (i % 2 == 0 ? -60_000L : 60_000L);
            engine.analyse(frame("Microsoft Word - report.docx", "", normal, 40_000));
        }
        return engine;
    }

    private static ActivityData frame(String window, String url, long sent, long recv) {
        ActivityData d = new ActivityData();
        d.active_window  = window;
        d.current_url    = url;
        d.bytes_sent     = sent;
        d.bytes_received = recv;
        d.timestamp      = LocalDateTime.now().toString();
        d.user           = "unknown";
        d.host           = "";
        return d;
    }

    private static ActivityData withUser(ActivityData d, String user, String host) {
        d.user = user;
        d.host = host;
        return d;
    }

    private static void scenario(String label, ActivityData data) {
        System.out.println("── " + label);
        RiskAssessment r = newEngine().analyse(data);
        if (r == null) {
            System.out.println("   no signal — logged as normal activity");
        } else {
            System.out.print(r.getExplanation());
        }
        System.out.println();
    }

    private static ActivityData usbFrame(String type, String drive, String name, String path, long size) {
        ActivityData d = new ActivityData();
        d.event_type = type;
        d.drive      = drive;
        d.file_name  = name;
        d.file_path  = path;
        d.file_size  = size;
        d.user       = "tej";
        d.host       = "FIN-PC-07";
        d.timestamp  = LocalDateTime.now().toString();
        return d;
    }

    private static void phishScenario(String label, String url, String title) {
        System.out.println("   " + label + "  →  " + (url.isEmpty() ? "(no URL)" : url));
        RiskAssessment r = newEngine().analyse(frame(title, url, 8_000, 40_000));
        if (r == null) {
            System.out.println("      no signal — clean");
        } else {
            for (String line : r.getExplanation().split("\n")) {
                System.out.println("      " + line);
            }
        }
    }

    private static void usbScenario(String label, RiskAssessment r) {
        System.out.println("   " + label);
        if (r == null) {
            System.out.println("      displayed on the USB panel, no alert (below MEDIUM)");
        } else {
            for (String line : r.getExplanation().split("\n")) {
                System.out.println("      " + line);
            }
        }
    }
}
