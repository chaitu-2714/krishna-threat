package com.insiderthreat;

import java.io.File;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.List;

/**
 * FeaturesSelfTest
 * ─────────────────────────────────────────────────────────────
 * Offline proof of the three features added in v7:
 *
 *   1. Threat hunting — run queries against the index and print
 *      the matches.
 *   2. Response playbooks — a violation proposes a containment
 *      action; the administrator approves it; the grant is gone.
 *   3. Case report — a PDF + CSV dossier is written to disk.
 *
 * No MySQL, no GUI and no agent required.
 * ─────────────────────────────────────────────────────────────
 */
public class FeaturesSelfTest {

    public static void main(String[] args) throws Exception {
        System.out.println("Response / hunting / case-report self-test  —  " + LocalDateTime.now());
        System.out.println();

        DatabaseManager db = new DatabaseManager();          // offline
        AuthManager auth = new AuthManager(db);

        AdminNotifier    notifier = new AdminNotifier(db);
        ResponsePlaybook playbook = new ResponsePlaybook(db);
        HuntIndex        hunt     = new HuntIndex();
        PolicyEngine     policy   = new PolicyEngine();

        long pinned = LocalDateTime.of(2026, 11, 23, 10, 41, 0)
                        .atZone(ZoneId.systemDefault()).toInstant().toEpochMilli();
        ThreatDetectionEngine engine = new ThreatDetectionEngine(db, a -> { }, () -> pinned);
        engine.setAccessControl(auth, policy, notifier);
        engine.setResponseAndHunt(playbook, hunt);

        // ── 1. Feed a realistic session ─────────────────────────
        System.out.println("── 1. Session telemetry");
        engine.analyse(frame("priya", "FIN-PC-07", "Microsoft Word - policy.docx", "", 12_000));
        engine.analyse(frame("arjun", "DEV-PC-02", "Google Chrome - Watch Online",
                             "https://movierulz.example/movie", 9_000));
        RiskAssessment usb = engine.analyse(usbFrame("priya", "FIN-PC-07",
                                                     "customer_master.xlsx", 8_600_000));
        engine.analyse(frame("priya", "FIN-PC-07", "Google Chrome - MEGA",
                             "https://mega.nz/file/abc123", 40_000));
        System.out.println("   indexed events: " + hunt.size());
        System.out.println();

        // ── 2. Threat hunting ───────────────────────────────────
        System.out.println("── 2. Threat hunting queries");
        hunt("user=priya", hunt);
        hunt("signal=POLICY", hunt);
        hunt("type=usb_copy", hunt);
        hunt("score>70", hunt);
        hunt("user=arjun AND band=CRITICAL", hunt);
        hunt("url contains mega", hunt);
        System.out.println();

        // ── 3. Response playbook ────────────────────────────────
        System.out.println("── 3. Response playbook");
        List<ResponsePlaybook.Action> pending = playbook.pending();
        System.out.println("   proposed actions: " + pending.size());
        for (ResponsePlaybook.Action a : pending) {
            System.out.println("     [" + a.state + "] " + ResponsePlaybook.describe(a)
                             + "  (" + a.username + ")");
            System.out.println("        " + a.reason);
        }

        AppUser priyaBefore = auth.get("priya");
        System.out.println("   priya grants before: [" + priyaBefore.grantsCsv() + "]");

        // Case report is produced at incident time, before containment
        File dir = new File("/scratch/work/reports");
        AdminNotifier.Notification note = pickNotification(notifier, "customer_master");
        List<HuntIndex.Entry> evidence = hunt.search("user=priya", 14);
        File pdf = CaseReportExporter.exportPdf(dir, usb, priyaBefore, "priya@FIN-PC-07",
                                               note, evidence, auth.get("admin").getUsername());
        File csv = CaseReportExporter.exportCsv(dir, usb, priyaBefore, "priya@FIN-PC-07", evidence);

        AppUser admin = auth.get("admin");
        for (ResponsePlaybook.Action a : pending) {
            if (ResponsePlaybook.REVOKE_GRANT.equals(a.type)) {
                boolean applied = playbook.approve(a, auth, admin.getUsername());
                System.out.println("   approved " + ResponsePlaybook.describe(a)
                                 + " → applied=" + applied);
            }
        }
        System.out.println("   priya grants after:  [" + auth.get("priya").grantsCsv() + "]");
        System.out.println();

        // ── 4. Case report ──────────────────────────────────────
        System.out.println("── 4. Case report export");
        System.out.println("   PDF: " + pdf.getAbsolutePath() + "  (" + pdf.length() + " bytes)");
        System.out.println("   CSV: " + csv.getAbsolutePath() + "  (" + csv.length() + " bytes)");
        System.out.println();

        db.close();
        System.out.println("Done. No database connection was required.");
    }

    /** The notification whose narrative mentions the given file, else the newest. */
    private static AdminNotifier.Notification pickNotification(AdminNotifier notifier, String fileHint) {
        List<AdminNotifier.Notification> all = notifier.all();
        if (all.isEmpty()) return null;
        for (AdminNotifier.Notification n : all) {
            if (n.narrative != null && n.narrative.contains(fileHint)) return n;
        }
        return all.get(0);
    }

    private static void hunt(String query, HuntIndex hunt) {
        List<HuntIndex.Entry> hits = hunt.search(query, 20);
        System.out.println("   query: " + query + "  →  " + hits.size() + " match(es)");
        int n = 0;
        for (HuntIndex.Entry e : hits) {
            if (n++ >= 3) { System.out.println("      …"); break; }
            System.out.println("      " + e.oneLine());
        }
    }

    private static ActivityData frame(String user, String host, String window,
                                      String url, long sent) {
        ActivityData d = new ActivityData();
        d.event_type = "activity";
        d.active_window = window;
        d.current_url = url;
        d.bytes_sent = sent;
        d.bytes_received = 40_000;
        d.user = user;
        d.host = host;
        return d;
    }

    private static ActivityData usbFrame(String user, String host, String fileName, long size) {
        ActivityData d = new ActivityData();
        d.event_type = "usb_copy";
        d.drive = "E:";
        d.file_name = fileName;
        d.file_path = "E:\\" + fileName;
        d.file_size = size;
        d.user = user;
        d.host = host;
        return d;
    }
}
