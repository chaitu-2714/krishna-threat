package com.insiderthreat;

import java.time.DayOfWeek;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;
import java.util.logging.Logger;

/**
 * ThreatDetectionEngine
 * ─────────────────────────────────────────────────────────────
 * User Behaviour Analytics (UBA) engine — v3.
 *
 * DETECTION RULES
 *   R1  URL_BLACKLIST   category-weighted (piracy 65, anonymiser 85,
 *                       leak channel 90)
 *   R2  EXFIL_SPIKE     deviation-scaled: 60 at 3.5σ, +6/σ, max 100
 *   R3  SLOW_DRIP       sustained upload far above the long-term
 *                       baseline while never tripping the spike rule
 *                       (data transfer size limits, T1030)
 *   R4  CANARY_HIT      a honeytoken file name appears in the active
 *                       window — near-zero false-positive detection
 *   R5  USB_COPY        file copied onto a removable drive; graded by
 *                       file sensitivity, size and bulk behaviour
 *   R6  PHISH_*         offline phishing heuristics on the URL and the
 *                       mail-window title (brand impersonation, punycode,
 *                       IP literal, @ trick, bad TLD, shortener, lure)
 *
 * CONTEXT MODIFIERS (only when a rule fired — they never invent alerts)
 *   OFF_HOURS +8 · SENSITIVE_WINDOW +7 · RECIDIVISM +5 each (max 15)
 *   · HIGH_VOLUME +10
 *
 * ACCESS CONTROL (v6)
 *   Every detection is also checked against the grants the
 *   administrator gave that account (PolicyEngine). Acting without
 *   the matching grant adds a POLICY_* signal and notifies the
 *   administrator with an explained incident (AdminNotifier →
 *   IncidentNarrator: LLM, or an offline template when no model is
 *   configured).
 *
 * OUTPUT
 *   • 0–100 risk score → Severity band (LOW/MEDIUM/HIGH/CRITICAL)
 *   • per-signal breakdown, so every alert is explainable
 *   • MITRE ATT&CK technique mapped from the dominant signal
 *   • per-user risk score with exponential time decay, exposed as a
 *     live snapshot for the dashboard "User Risk" board
 * ─────────────────────────────────────────────────────────────
 */
public class ThreatDetectionEngine {

    private static final Logger LOG = Logger.getLogger(ThreatDetectionEngine.class.getName());

    // ── R1: URL blacklist, grouped by risk category ─────────────
    private static final List<String> PIRACY_KEYWORDS = Arrays.asList(
        "movierulz", "torrentz", "piratebay", "1337x", "rarbg",
        "putlocker", "tamilrockers"
    );
    private static final List<String> ANONYMISER_KEYWORDS = Arrays.asList(
        "mega.nz", "anonfiles", "zippyshare", "uploadhaven", "filecrypt"
    );
    private static final List<String> LEAK_CHANNEL_KEYWORDS = Arrays.asList(
        "darkweb", "pastebin.com/raw"
    );

    private static final int SCORE_PIRACY       = 65;
    private static final int SCORE_ANONYMISER   = 85;
    private static final int SCORE_LEAK_CHANNEL = 90;

    // ── R2: exfiltration spike ──────────────────────────────────
    private static final int    ROLLING_WINDOW_SIZE     = 20;
    private static final double EXFILTRATION_MULTIPLIER = 3.5;
    private static final long   MIN_EXFIL_BYTES         = 500_000L;
    private static final int    SCORE_EXFIL_BASE        = 60;
    private static final int    SCORE_EXFIL_MAX_BONUS   = 40;
    private static final double EXFIL_Z_STEP            = 6.0;
    private static final double EXFIL_Z_CAP             = 15.0;
    private static final double STDDEV_NOISE_FLOOR      = 0.10;

    // ── R3: slow-and-low drip ───────────────────────────────────
    private static final int    DRIP_WINDOW_MIN      = 10;      // recent window
    private static final int    DRIP_MIN_FRAMES      = 100;     // ~5 min of frames
    private static final double DRIP_RATIO           = 3.0;     // vs long-term rate
    private static final long   DRIP_MIN_TOTAL       = 2_000_000L;
    private static final double DRIP_EMA_ALPHA       = 0.0005;  // ≈100 min time constant
    private static final int    SCORE_SLOW_DRIP      = 70;
    private static final long   DRIP_COOLDOWN_MS     = 15 * 60_000L;

    // ── R4: honeytoken / canary files ───────────────────────────
    private static final List<String> CANARY_KEYWORDS = Arrays.asList(
        "salary_master", "client_master.csv", "aadhaar_dump",
        "honeytoken", "canary", "do_not_open", "credential_vault"
    );
    private static final int SCORE_CANARY = 88;

    // ── R5: removable media (USB / pendrive) ────────────────────
    private static final int  SCORE_USB_COPY      = 25;   // any copy
    private static final int  SCORE_USB_SENSITIVE = 45;   // data-looking file
    private static final int  SCORE_USB_LARGE     = 15;   // >= 50 MB
    private static final int  SCORE_USB_BULK      = 15;   // >= 10 files / 5 min
    private static final long USB_LARGE_BYTES     = 50L * 1024 * 1024;
    private static final int  USB_BULK_FILES      = 10;
    private static final int  USB_BULK_WINDOW_MIN = 5;

    private static final List<String> USB_SENSITIVE_EXTENSIONS = Arrays.asList(
        "sql", "bak", "mdb", "accdb", "pst", "ost", "csv", "xlsx", "xls",
        "pdf", "docx", "doc", "pptx", "zip", "rar", "7z", "kdbx", "pem", "pfx"
    );
    private static final List<String> USB_SENSITIVE_KEYWORDS = Arrays.asList(
        "salary", "payroll", "aadhaar", "aadhar", "kyc", "customer", "client",
        "confidential", "credential", "password", "master", "backup", "invoice",
        "bank", "statement", "pan", "employee", "hr_", "finance"
    );

    // ── Context modifiers ───────────────────────────────────────
    private static final int  MOD_OFF_HOURS        = 8;
    private static final int  MOD_SENSITIVE_WINDOW = 7;
    private static final int  MOD_RECIDIVISM       = 5;
    private static final int  MOD_RECIDIVISM_CAP   = 15;
    private static final int  MOD_HIGH_VOLUME      = 10;

    private static final int  BUSINESS_START_HOUR = 9;
    private static final int  BUSINESS_END_HOUR   = 19;
    private static final int  RECIDIVISM_MINUTES  = 60;
    private static final int  VOLUME_WINDOW_MIN   = 10;
    private static final long HIGH_VOLUME_BYTES   = 25_000_000L;

    private static final List<String> SENSITIVE_TITLE_KEYWORDS = Arrays.asList(
        "salary", "payroll", "confidential", "aadhaar", "aadhar", "kyc",
        "credential", "password", "passwd", "restricted", "nda",
        "customer data", "customer_data", "secret", "bank statement"
    );

    // ── Per-user risk decay ─────────────────────────────────────
    private static final double RISK_DECAY_HALF_LIFE_MS = 2 * 60 * 60_000.0;  // 2 hours
    private static final double RISK_ALERT_WEIGHT       = 0.5;

    // ── MITRE ATT&CK mapping (signal → technique) ───────────────
    private static final Map<String, String> MITRE = new LinkedHashMap<>();
    static {
        MITRE.put("CANARY_HIT",        "T1005   Data from Local System");
        MITRE.put("SLOW_DRIP",         "T1030   Data Transfer Size Limits");
        MITRE.put("EXFIL_SPIKE",       "T1048   Exfiltration Over Alternative Protocol");
        MITRE.put("URL_LEAK_CHANNEL",  "T1567   Exfiltration Over Web Service");
        MITRE.put("URL_ANONYMISER",    "T1567.002  Exfiltration to Cloud Storage");
        MITRE.put("URL_PIRACY",        "T1204   User Execution");
        MITRE.put("SENSITIVE_WINDOW",  "T1005   Data from Local System");
        MITRE.put("OFF_HOURS",         "T1078   Valid Accounts");
        MITRE.put("USB_COPY",           "T1052.001  Exfiltration Over USB");
        MITRE.put("USB_SENSITIVE_FILE", "T1052.001  Exfiltration Over USB");
        MITRE.put("USB_LARGE_COPY",     "T1052.001  Exfiltration Over USB");
        MITRE.put("USB_BULK_COPY",      "T1052.001  Exfiltration Over USB");
        MITRE.put("PHISH_BRAND_IMPERSONATION", "T1566.002  Phishing: Spearphishing Link");
        MITRE.put("PHISH_PUNYCODE",            "T1566.002  Phishing: Spearphishing Link");
        MITRE.put("PHISH_IP_LITERAL",          "T1566.002  Phishing: Spearphishing Link");
        MITRE.put("PHISH_AT_TRICK",            "T1566.002  Phishing: Spearphishing Link");
        MITRE.put("PHISH_SUSPICIOUS_TLD",      "T1566.002  Phishing: Spearphishing Link");
        MITRE.put("PHISH_URL_SHORTENER",       "T1566.002  Phishing: Spearphishing Link");
        MITRE.put("PHISH_CREDENTIAL_PATH",     "T1566.002  Phishing: Spearphishing Link");
        MITRE.put("PHISH_DEEP_SUBDOMAINS",     "T1566.002  Phishing: Spearphishing Link");
        MITRE.put("PHISH_URGENT_LURE",         "T1566   Phishing");
        MITRE.put("PHISH_SUSPICIOUS_SITE",     "T1566.002  Phishing: Spearphishing Link");
        MITRE.put("PHISH_INSECURE_HTTP",       "T1040   Cleartext / Insecure Web");
        MITRE.put("CLIPBOARD_COPY",            "T1115   Clipboard Data");
        MITRE.put("CLIPBOARD_SENSITIVE",       "T1115   Clipboard Data");
    }

    // ── Legacy constants ────────────────────────────────────────
    public static final int RISK_HIGH     = 75;
    public static final int RISK_CRITICAL = 95;

    // ── Dependencies ────────────────────────────────────────────
    private final DatabaseManager db;
    private final ThreatListener  listener;
    private final LongSupplier    clock;   // injectable for deterministic tests

    // Access control (optional — set by Main)
    private AuthManager      auth;
    private PolicyEngine     policy;
    private AdminNotifier    notifier;
    private ResponsePlaybook playbook;
    private HuntIndex        hunt;

    /** violation timestamps per account, for the 24-hour playbook rule */
    private final Map<String, Deque<Long>> violationTimes = new ConcurrentHashMap<>();

    // ── Rolling state ───────────────────────────────────────────
    private final Deque<Long>   sentWindow   = new ArrayDeque<>(ROLLING_WINDOW_SIZE);
    private final Deque<long[]> volumeWindow = new ArrayDeque<>();   // {epochMs, bytes} 10 min
    private final Deque<long[]> dripWindow   = new ArrayDeque<>();   // {epochMs, bytes} 10 min
    private final Deque<Long>   alertTimes   = new ArrayDeque<>();

    private final Deque<Long>   usbCopyTimes = new ArrayDeque<>();   // bulk detection

    private double emaBytes        = -1;     // long-term upload rate baseline
    private long   lastDripAlertMs = 0;

    /** Live per-user risk state, keyed by "user@host". */
    private final Map<String, UserRisk> userRisk = new ConcurrentHashMap<>();
    private final Map<String, Long> siteExplainCooldown = new ConcurrentHashMap<>();

    /** Full evaluation output for every frame (including SAFE score=0 frames). */
    public static class EvaluationResult {
        public final ActivityData   data;
        public final RiskAssessment assessment;
        public final boolean        alerted;
        public final String         siteRiskLabel;

        public EvaluationResult(ActivityData data, RiskAssessment assessment,
                                boolean alerted, String siteRiskLabel) {
            this.data          = data;
            this.assessment    = assessment;
            this.alerted       = alerted;
            this.siteRiskLabel = siteRiskLabel;
        }
    }

    // ──────────────────────────────────────────────────────────────
    // Public types
    // ──────────────────────────────────────────────────────────────

    /** Callback fired when a threat is detected. */
    @FunctionalInterface
    public interface ThreatListener {
        void onThreatDetected(RiskAssessment assessment);
    }

    /** One row of the dashboard "User Risk" board. */
    public static class UserRisk {
        private final String key;
        private double score;
        private int    alerts;
        private long   lastUpdateMs;

        UserRisk(String key, long nowMs) {
            this.key = key;
            this.lastUpdateMs = nowMs;
        }

        public String getKey()    { return key; }
        public int    getScore()  { return (int) Math.round(Math.max(0, Math.min(100, score))); }
        public int    getAlerts() { return alerts; }
        public Severity getSeverity() { return Severity.fromScore(getScore()); }
        public long   getLastUpdateMs() { return lastUpdateMs; }

        /** Applies exponential decay for the time elapsed since the last touch. */
        synchronized void decay(long nowMs) {
            double elapsed = Math.max(0, nowMs - lastUpdateMs);
            double factor  = Math.pow(0.5, elapsed / RISK_DECAY_HALF_LIFE_MS);
            score *= factor;
            if (score < 0.5) score = 0;          // below noise, drop to zero
            lastUpdateMs = nowMs;
        }

        /** Raises the user's risk asymptotically toward 100. */
        synchronized void addAlert(int alertScore, long nowMs) {
            decay(nowMs);
            score += RISK_ALERT_WEIGHT * alertScore * (1.0 - score / 100.0);
            if (score > 100) score = 100;
            alerts++;
            lastUpdateMs = nowMs;
        }
    }

    // ──────────────────────────────────────────────────────────────
    // Constructor
    // ──────────────────────────────────────────────────────────────

    public ThreatDetectionEngine(DatabaseManager db, ThreatListener listener) {
        this(db, listener, System::currentTimeMillis);
    }

    /** Test constructor: lets a caller supply a virtual clock. */
    public ThreatDetectionEngine(DatabaseManager db, ThreatListener listener, LongSupplier clock) {
        this.db       = db;
        this.listener = listener;
        this.clock    = clock;
    }

    /** Wires authentication + policy + administrator notifications. */
    public void setAccessControl(AuthManager auth, PolicyEngine policy, AdminNotifier notifier) {
        this.auth     = auth;
        this.policy   = policy;
        this.notifier = notifier;
    }

    /** Wires automatic response and the threat-hunting index. */
    public void setResponseAndHunt(ResponsePlaybook playbook, HuntIndex hunt) {
        this.playbook = playbook;
        this.hunt     = hunt;
    }

    // ──────────────────────────────────────────────────────────────
    // Public API
    // ──────────────────────────────────────────────────────────────

    /**
     * Analyses one telemetry snapshot from the endpoint agent.
     *
     * @return the RiskAssessment if anything fired, otherwise null
     */
    public RiskAssessment analyse(ActivityData data) {
        EvaluationResult res = analyseDetailed(data);
        return res.alerted ? res.assessment : null;
    }

    /**
     * Analyses any frame (activity, USB, or clipboard copy) and ALWAYS returns
     * an EvaluationResult (with score 0 / NORMAL when SAFE) for continuous UI display.
     */
    public EvaluationResult analyseDetailed(ActivityData data) {
        String userKey = userKey(data);
        String type = data.event_type == null ? "" : data.event_type.toLowerCase();

        // ── Removable-media & clipboard frames take their own path ──
        if (type.startsWith("usb")) {
            RiskAssessment usbA = handleUsbEvent(data, type, userKey);
            RiskAssessment safeOrHit = usbA != null ? usbA : new RiskAssessment("", data.file_name);
            String label = usbA != null ? usbA.getSeverity().label() + " USB" : "SAFE (USB)";
            return new EvaluationResult(data, safeOrHit, usbA != null, label);
        }
        if ("clipboard_copy".equals(type)) {
            RiskAssessment clipA = handleClipboardCopy(data, userKey);
            RiskAssessment safeOrHit = clipA != null ? clipA : new RiskAssessment("", data.file_name);
            String label = clipA != null ? clipA.getSeverity().label() + " COPY" : "SAFE (Copy)";
            return new EvaluationResult(data, safeOrHit, clipA != null && clipA.getRiskScore() >= 30, label);
        }

        RiskAssessment assessment = new RiskAssessment(data.current_url, data.active_window);

        // ── R1: blacklist URL ───────────────────────────────────
        applyUrlRule(assessment, data.current_url);

        // ── R2: exfiltration spike ──────────────────────────────
        applyExfiltrationRule(assessment, data.bytes_sent);

        // ── R3: slow-and-low drip ───────────────────────────────
        applySlowDripRule(assessment, data.bytes_sent);

        // ── R4: honeytoken / canary file ────────────────────────
        applyCanaryRule(assessment, data.active_window);

        // ── R6: phishing heuristics ─────────────────────────────
        applyPhishingRule(assessment, data.current_url, data.active_window);

        // ── Access policy: was the user allowed to do this? ─────
        AppUser account = resolveUser(userKey);
        List<PolicyEngine.Violation> violations = evaluatePolicy(userKey, account, assessment);

        // ── Context modifiers ───────────────────────────────────
        if (assessment.isThreat()) {
            applyContextModifiers(assessment, data.active_window);
            assessment.setTechnique(dominantTechnique(assessment));
        }

        // ── Persist + notify ────────────────────────────────────
        if (assessment.isThreat()) {
            Severity severity = assessment.getSeverity();
            String   reason   = assessment.getPrimaryReason();

            LOG.warning(String.format(
                "%s THREAT | user=%s | score=%d (%s) | %s | %s | signals=[%s]",
                severity.label(), userKey, assessment.getRiskScore(), severity.label(),
                assessment.getTechnique(), reason, assessment.getBreakdown()));

            db.insertThreatAlert(
                assessment.getRiskScore(),
                severity.label(),
                reason,
                data.current_url,
                assessment.getBreakdown(),
                assessment.getTechnique(),
                userKey
            );

            recordAlertTime();
            raiseUserRisk(userKey, assessment.getRiskScore());
            listener.onThreatDetected(assessment);

            if (notifier != null) {
                if (!violations.isEmpty()) {
                    notifier.raise(account, userKey, assessment, violations, alertTimes.size());
                } else if (assessment.getRiskScore() >= 30 && data.current_url != null && !data.current_url.isEmpty()) {
                    String coolKey = userKey + "|" + data.current_url;
                    long now = clock.getAsLong();
                    long prev = siteExplainCooldown.getOrDefault(coolKey, 0L);
                    if (now - prev >= 30_000L) {
                        siteExplainCooldown.put(coolKey, now);
                        notifier.raise(account, userKey, assessment, violations, alertTimes.size(),
                            "Site Risk Alert (" + severity.label() + ") — " + data.current_url);
                    }
                }
            }
            if (playbook != null && !violations.isEmpty()) {
                playbook.evaluate(account, userKey, assessment, violations,
                                  countViolations(userKey));
            }
        } else {
            db.insertActivityLog(
                data.active_window,
                data.current_url,
                data.bytes_sent,
                data.bytes_received,
                data.user,
                data.host
            );
            touchUser(userKey);
        }

        // ── Baselines ───────────────────────────────────────────
        updateSentWindow(data.bytes_sent);
        updateVolumeWindow(data.bytes_sent);
        updateDripWindow(data.bytes_sent);
        updateEma(data.bytes_sent);

        if (hunt != null) hunt.add(hunt.fromFrame(data, assessment));

        String siteRisk = PhishingDetector.classifySite(data.current_url, data.active_window, assessment);
        return new EvaluationResult(data, assessment, assessment.isThreat(), siteRisk);
    }

    /** Snapshot of all users, riskiest first — used by the dashboard board. */
    public List<UserRisk> getUserRiskSnapshot() {
        long now = clock.getAsLong();
        List<UserRisk> list = new ArrayList<>(userRisk.values());
        for (UserRisk u : list) u.decay(now);
        list.removeIf(u -> u.getScore() <= 0 && u.getAlerts() == 0);
        list.sort(Comparator.comparingInt(UserRisk::getScore).reversed());
        return list;
    }

    // ──────────────────────────────────────────────────────────────
    // R1 — URL blacklist
    // ──────────────────────────────────────────────────────────────

    private void applyUrlRule(RiskAssessment a, String url) {
        if (url == null || url.isEmpty()) return;
        String lower = url.toLowerCase();

        String kw = firstMatch(lower, LEAK_CHANNEL_KEYWORDS);
        if (kw != null) {
            a.addSignal("URL_LEAK_CHANNEL", SCORE_LEAK_CHANNEL,
                "Blacklisted URL — leak/dark-web channel, keyword: [" + kw + "]");
            return;
        }
        kw = firstMatch(lower, ANONYMISER_KEYWORDS);
        if (kw != null) {
            a.addSignal("URL_ANONYMISER", SCORE_ANONYMISER,
                "Blacklisted URL — anonymous file-share/anonymiser, keyword: [" + kw + "]");
            return;
        }
        kw = firstMatch(lower, PIRACY_KEYWORDS);
        if (kw != null) {
            a.addSignal("URL_PIRACY", SCORE_PIRACY,
                "Blacklisted URL — piracy site, keyword: [" + kw + "]");
        }
    }

    private String firstMatch(String haystack, List<String> needles) {
        for (String n : needles) if (haystack.contains(n)) return n;
        return null;
    }

    // ──────────────────────────────────────────────────────────────
    // R2 — exfiltration spike
    // ──────────────────────────────────────────────────────────────

    private synchronized void applyExfiltrationRule(RiskAssessment a, long bytesSent) {
        if (sentWindow.size() < ROLLING_WINDOW_SIZE / 2) return;
        if (bytesSent < MIN_EXFIL_BYTES) return;

        double mean   = rollingMean();
        double stddev = rollingStdDev(mean);

        double floor = Math.max(1.0, Math.abs(mean) * STDDEV_NOISE_FLOOR);
        if (stddev < floor) stddev = floor;

        double zRaw = (bytesSent - mean) / stddev;
        if (zRaw <= EXFILTRATION_MULTIPLIER) return;

        double zScore = Math.min(zRaw, EXFIL_Z_CAP);
        int bonus = (int) Math.min(SCORE_EXFIL_MAX_BONUS,
                        Math.round((zScore - EXFILTRATION_MULTIPLIER) * EXFIL_Z_STEP));
        int points = SCORE_EXFIL_BASE + bonus;

        String zLabel = (zRaw > EXFIL_Z_CAP ? "\u2265" : "=") + String.format("%.1f", zScore);
        a.addSignal("EXFIL_SPIKE", points, String.format(
            "Data exfiltration spike \u2014 %,d bytes (Z%s, baseline mean %,d)",
            bytesSent, zLabel, Math.round(mean)));

        LOG.warning(String.format(
            "Exfiltration Z=%.2f%s (threshold=%.1f) | sent=%,d | mean=%.0f | stddev=%.0f",
            zScore, zRaw > EXFIL_Z_CAP ? "+" : "", EXFILTRATION_MULTIPLIER,
            bytesSent, mean, stddev));
    }

    // ──────────────────────────────────────────────────────────────
    // R3 — slow-and-low drip
    // ──────────────────────────────────────────────────────────────

    /**
     * A steady upload that never crosses the spike threshold is exactly
     * how an attacker avoids a Z-score rule: the short rolling baseline
     * follows the new rate within minutes, so nothing looks anomalous.
     *
     * The long-term EMA (≈100 minute time constant) does NOT follow it
     * quickly, so the gap between the recent 10-minute rate and the
     * long-term rate is the signal. Reported as T1030.
     */
    private synchronized void applySlowDripRule(RiskAssessment a, long bytesSent) {
        long now = clock.getAsLong();
        if (now - lastDripAlertMs < DRIP_COOLDOWN_MS) return;
        if (emaBytes <= 0) return;

        long cutoff = now - DRIP_WINDOW_MIN * 60_000L;
        long total = 0;
        int  frames = 0;
        long maxFrame = 0;
        for (long[] e : dripWindow) {
            if (e[0] >= cutoff) {
                total += e[1];
                frames++;
                maxFrame = Math.max(maxFrame, e[1]);
            }
        }
        if (frames < DRIP_MIN_FRAMES) return;
        if (total < DRIP_MIN_TOTAL) return;
        if (maxFrame >= MIN_EXFIL_BYTES) return;      // that is a spike, not a drip

        double recentRate = (double) total / frames;
        double ratio      = recentRate / Math.max(1.0, emaBytes);
        if (ratio < DRIP_RATIO) return;

        lastDripAlertMs = now;
        a.addSignal("SLOW_DRIP", SCORE_SLOW_DRIP, String.format(
            "Sustained upload \u2014 %.1f MB over %d min at %.0fx the long-term rate, no single spike",
            total / 1_048_576.0, DRIP_WINDOW_MIN, ratio));
    }

    private synchronized void updateDripWindow(long bytesSent) {
        long now = clock.getAsLong();
        dripWindow.addLast(new long[]{now, bytesSent});
        long cutoff = now - DRIP_WINDOW_MIN * 60_000L;
        while (!dripWindow.isEmpty() && dripWindow.peekFirst()[0] < cutoff) {
            dripWindow.pollFirst();
        }
    }

    private synchronized void updateEma(long bytesSent) {
        if (emaBytes < 0) emaBytes = bytesSent;
        else emaBytes = (1 - DRIP_EMA_ALPHA) * emaBytes + DRIP_EMA_ALPHA * bytesSent;
    }

    // ──────────────────────────────────────────────────────────────
    // R4 — honeytoken / canary
    // ──────────────────────────────────────────────────────────────

    /**
     * Honeytokens are decoy files nobody has a business reason to open.
     * A hit is therefore almost a certain indicator of intent, which is
     * why it scores high on its own.
     */
    private void applyCanaryRule(RiskAssessment a, String windowTitle) {
        if (windowTitle == null || windowTitle.isEmpty()) return;
        String kw = firstMatch(windowTitle.toLowerCase(), CANARY_KEYWORDS);
        if (kw != null) {
            a.addSignal("CANARY_HIT", SCORE_CANARY,
                "Honeytoken file touched in active window, keyword: [" + kw + "]");
        }
    }

    // ──────────────────────────────────────────────────────────────
    // R6 — phishing heuristics
    // ──────────────────────────────────────────────────────────────

    /** Folds every phishing indicator into the same severity score. */
    private void applyPhishingRule(RiskAssessment a, String url, String windowTitle) {
        for (PhishingDetector.Hit hit : PhishingDetector.analyse(url, windowTitle)) {
            a.addSignal(hit.name, hit.points, hit.detail);
        }
    }

    // ──────────────────────────────────────────────────────────────
    // R5 — removable media (USB / pendrive)
    // ──────────────────────────────────────────────────────────────

    /**
     * Handles usb_insert / usb_remove / usb_copy frames.
     *
     * Every frame is written to usb_events so the dashboard can show
     * exactly which file was copied, even when nothing is suspicious.
     * A copy only becomes an alert when it carries data (extension or
     * keyword), is large, or is part of a bulk copy.
     */
    private RiskAssessment handleUsbEvent(ActivityData data, String type, String userKey) {
        String fileName = data.file_name == null ? "" : data.file_name;
        String filePath = data.file_path == null ? "" : data.file_path;
        String drive    = data.drive == null ? "" : data.drive;

        // Insertion / removal is evidence, not a threat on its own
        if (!"usb_copy".equals(type)) {
            db.insertUsbEvent(type, drive, fileName, filePath, data.file_size, userKey, 0);
            LOG.info("USB " + type + " | drive=" + drive + " | user=" + userKey);
            return null;
        }

        String lower = fileName.toLowerCase();
        RiskAssessment a = new RiskAssessment("", fileName);
        a.setFileName(fileName);

        a.addSignal("USB_COPY", SCORE_USB_COPY,
            "File written to removable drive " + drive + " \u2014 " + fileName);

        String ext = lower.contains(".")
                   ? lower.substring(lower.lastIndexOf('.') + 1) : "";
        String sensitiveKw = firstMatch(lower, USB_SENSITIVE_KEYWORDS);
        if (USB_SENSITIVE_EXTENSIONS.contains(ext) || sensitiveKw != null) {
            a.addSignal("USB_SENSITIVE_FILE", SCORE_USB_SENSITIVE,
                "Data-bearing file copied to " + drive + " ("
                + (sensitiveKw != null ? "keyword: " + sensitiveKw : "." + ext) + ")");
        }

        if (data.file_size >= USB_LARGE_BYTES) {
            a.addSignal("USB_LARGE_COPY", SCORE_USB_LARGE,
                String.format("%.1f MB in a single file", data.file_size / 1_048_576.0));
        }

        int recent = recordUsbCopy();
        if (recent >= USB_BULK_FILES) {
            a.addSignal("USB_BULK_COPY", SCORE_USB_BULK,
                recent + " files copied to removable media in " + USB_BULK_WINDOW_MIN + " min");
        }

        // ── Access policy: is this account allowed to export? ───
        AppUser account = resolveUser(userKey);
        List<PolicyEngine.Violation> violations = evaluatePolicy(userKey, account, a);

        // A plain, small, non-sensitive copy is displayed but not alerted
        boolean displayOnly = a.getRiskScore() < Severity.MEDIUM.minScore();
        if (!displayOnly) {
            applyContextModifiers(a, fileName);
            a.setTechnique(dominantTechnique(a));
        }

        db.insertUsbEvent(type, drive, fileName, filePath, data.file_size,
                          userKey, a.getRiskScore());

        if (displayOnly) {
            LOG.info("USB copy logged | " + fileName + " | score=" + a.getRiskScore());
            if (notifier != null) {
                notifier.raise(account, userKey, a, violations, alertTimes.size(),
                    "USB Copy by " + userKey + " — " + fileName);
            }
            if (hunt != null) hunt.add(hunt.fromFrame(data, a));
            return null;
        }

        Severity severity = a.getSeverity();
        String   reason   = a.getPrimaryReason();
        LOG.warning(String.format(
            "%s USB THREAT | user=%s | %s | score=%d | %s | signals=[%s]",
            severity.label(), userKey, drive, a.getRiskScore(), a.getTechnique(), a.getBreakdown()));

        db.insertThreatAlert(a.getRiskScore(), severity.label(), reason, "",
                             a.getBreakdown(), a.getTechnique(), userKey);
        recordAlertTime();
        raiseUserRisk(userKey, a.getRiskScore());
        listener.onThreatDetected(a);

        if (notifier != null) {
            String title = !violations.isEmpty() ? null
                : "USB Export Alert (" + severity.label() + ") by " + userKey + " — " + fileName;
            notifier.raise(account, userKey, a, violations, alertTimes.size(), title);
        }
        if (playbook != null && !violations.isEmpty()) {
            playbook.evaluate(account, userKey, a, violations, countViolations(userKey));
        }
        if (hunt != null) hunt.add(hunt.fromFrame(data, a));
        return a;
    }

    /**
     * Handles clipboard_copy frames: records every user copy (files or text)
     * in usb_events and alerts/explains to the admin when sensitive or large.
     */
    private RiskAssessment handleClipboardCopy(ActivityData data, String userKey) {
        String fileName = data.file_name == null ? "" : data.file_name;
        String filePath = data.file_path == null ? "" : data.file_path;
        String winTitle = data.active_window == null ? "" : data.active_window;
        String combined = (fileName + " " + filePath + " " + winTitle).toLowerCase();

        RiskAssessment a = new RiskAssessment("", winTitle);
        a.setFileName(fileName);
        a.addSignal("CLIPBOARD_COPY", 10,
            "User copied content via clipboard" + (winTitle.isEmpty() ? "" : " in [" + winTitle + "]"));

        String kw = firstMatch(combined, USB_SENSITIVE_KEYWORDS);
        boolean sensitiveExt = false;
        for (String ext : USB_SENSITIVE_EXTENSIONS) {
            if (combined.contains("." + ext)) { sensitiveExt = true; break; }
        }
        if (kw != null || sensitiveExt || data.file_size >= 10_000) {
            a.addSignal("CLIPBOARD_SENSITIVE", 50,
                "Sensitive or bulk content copied ("
                + (kw != null ? "keyword: " + kw : sensitiveExt ? "data file" : data.file_size + " bytes") + ")");
        }

        a.setTechnique(dominantTechnique(a));
        db.insertUsbEvent("clipboard_copy", "CLIPBOARD", fileName, filePath,
                          data.file_size, userKey, a.getRiskScore());

        AppUser account = resolveUser(userKey);
        List<PolicyEngine.Violation> violations = Collections.emptyList();

        if (a.getRiskScore() >= 30) {
            applyContextModifiers(a, winTitle);
            violations = evaluatePolicy(userKey, account, a);
            a.setTechnique(dominantTechnique(a));

            Severity sev = a.getSeverity();
            db.insertThreatAlert(a.getRiskScore(), sev.label(), a.getPrimaryReason(), "",
                                 a.getBreakdown(), a.getTechnique(), userKey);
            recordAlertTime();
            raiseUserRisk(userKey, a.getRiskScore());
            listener.onThreatDetected(a);

            if (notifier != null) {
                notifier.raise(account, userKey, a, violations, alertTimes.size(),
                    "Sensitive Copy by " + userKey + " — " + fileName);
            }
            if (playbook != null && !violations.isEmpty()) {
                playbook.evaluate(account, userKey, a, violations, countViolations(userKey));
            }
        } else if (notifier != null) {
            notifier.raise(account, userKey, a, violations, alertTimes.size(),
                "Clipboard Copy by " + userKey + " — " + fileName);
        }
        if (hunt != null) hunt.add(hunt.fromFrame(data, a));
        return a;
    }

    /** Counts copies in the bulk window and returns the current count. */
    private synchronized int recordUsbCopy() {
        long now = clock.getAsLong();
        usbCopyTimes.addLast(now);
        long cutoff = now - USB_BULK_WINDOW_MIN * 60_000L;
        while (!usbCopyTimes.isEmpty() && usbCopyTimes.peekFirst() < cutoff) {
            usbCopyTimes.pollFirst();
        }
        return usbCopyTimes.size();
    }

    // ──────────────────────────────────────────────────────────────
    // Access policy helpers
    // ──────────────────────────────────────────────────────────────

    /** "priya@FIN-PC-07" → the account "priya" (null when not registered). */
    private AppUser resolveUser(String userKey) {
        if (auth == null || userKey == null) return null;
        int at = userKey.indexOf('@');
        String username = at > 0 ? userKey.substring(0, at) : userKey;
        return auth.get(username);
    }

    /** Records one violation and returns how many this account had in 24 h. */
    private int countViolations(String userKey) {
        long now = clock.getAsLong();
        Deque<Long> times = violationTimes.computeIfAbsent(userKey, k -> new ArrayDeque<>());
        synchronized (times) {
            times.addLast(now);
            long cutoff = now - 24 * 60 * 60_000L;
            while (!times.isEmpty() && times.peekFirst() < cutoff) times.pollFirst();
            return times.size();
        }
    }

    private List<PolicyEngine.Violation> evaluatePolicy(String userKey, AppUser account,
                                                        RiskAssessment a) {
        if (policy == null || a == null || !a.isThreat()) {
            return java.util.Collections.emptyList();
        }
        List<PolicyEngine.Violation> violations =
            policy.evaluate(userKey, account, a, clock.getAsLong());
        policy.apply(a, violations);
        if (!violations.isEmpty()) a.setPolicyViolation(true);
        return violations;
    }

    // ──────────────────────────────────────────────────────────────
    // Context modifiers
    // ──────────────────────────────────────────────────────────────

    private synchronized void applyContextModifiers(RiskAssessment a, String windowTitleIn) {
        // Time of day comes from the injected clock, so a test or a
        // screenshot run can pin the timeline deterministically.
        LocalDateTime now = LocalDateTime.ofInstant(
            Instant.ofEpochMilli(clock.getAsLong()), ZoneId.systemDefault());

        DayOfWeek dow = now.getDayOfWeek();
        boolean weekend  = dow == DayOfWeek.SATURDAY || dow == DayOfWeek.SUNDAY;
        boolean offHours = now.getHour() < BUSINESS_START_HOUR || now.getHour() >= BUSINESS_END_HOUR;
        if (weekend || offHours) {
            a.addSignal("OFF_HOURS", MOD_OFF_HOURS, "Outside business hours (" + dow + " "
                + String.format("%02d:%02d", now.getHour(), now.getMinute()) + ")");
        }

        String title = windowTitleIn == null ? "" : windowTitleIn.toLowerCase();
        String sensitive = firstMatch(title, SENSITIVE_TITLE_KEYWORDS);
        if (sensitive != null) {
            a.addSignal("SENSITIVE_WINDOW", MOD_SENSITIVE_WINDOW,
                "Sensitive data class in active window, keyword: [" + sensitive + "]");
        }

        pruneAlertTimes();
        if (!alertTimes.isEmpty()) {
            int bonus = Math.min(MOD_RECIDIVISM_CAP, alertTimes.size() * MOD_RECIDIVISM);
            a.addSignal("RECIDIVISM", bonus,
                alertTimes.size() + " earlier alert(s) in the last " + RECIDIVISM_MINUTES + " min");
        }

        long recentUpload = recentUploadBytes();
        if (recentUpload >= HIGH_VOLUME_BYTES) {
            a.addSignal("HIGH_VOLUME", MOD_HIGH_VOLUME, String.format(
                "%,.1f MB uploaded in the last %d min", recentUpload / 1_048_576.0, VOLUME_WINDOW_MIN));
        }
    }

    /** Technique of the highest-weight signal that has a mapping. */
    private String dominantTechnique(RiskAssessment a) {
        RiskSignal best = null;
        String bestTechnique = "";
        for (RiskSignal s : a.getSignals()) {
            String t = MITRE.get(s.name());
            if (t == null) continue;
            if (best == null || s.points() > best.points()) {
                best = s;
                bestTechnique = t;
            }
        }
        return bestTechnique;
    }

    // ──────────────────────────────────────────────────────────────
    // Per-user risk
    // ──────────────────────────────────────────────────────────────

    private String userKey(ActivityData data) {
        String user = (data.user == null || data.user.isEmpty()) ? "unknown" : data.user;
        String host = (data.host == null || data.host.isEmpty()) ? "" : data.host;
        return host.isEmpty() ? user : user + "@" + host;
    }

    private void raiseUserRisk(String userKey, int alertScore) {
        long now = clock.getAsLong();
        UserRisk u = userRisk.computeIfAbsent(userKey, k -> new UserRisk(k, now));
        u.addAlert(alertScore, now);
        db.upsertUserRisk(userKey, u.getScore(), u.getSeverity().label(), u.getAlerts());
    }

    private void touchUser(String userKey) {
        long now = clock.getAsLong();
        userRisk.computeIfAbsent(userKey, k -> new UserRisk(k, now)).decay(now);
    }

    // ──────────────────────────────────────────────────────────────
    // Rolling helpers
    // ──────────────────────────────────────────────────────────────

    private synchronized void recordAlertTime() {
        alertTimes.addLast(clock.getAsLong());
    }

    private void pruneAlertTimes() {
        long cutoff = clock.getAsLong() - RECIDIVISM_MINUTES * 60_000L;
        while (!alertTimes.isEmpty() && alertTimes.peekFirst() < cutoff) alertTimes.pollFirst();
    }

    private long recentUploadBytes() {
        long cutoff = clock.getAsLong() - VOLUME_WINDOW_MIN * 60_000L;
        long total = 0;
        for (long[] e : volumeWindow) if (e[0] >= cutoff) total += e[1];
        return total;
    }

    private synchronized void updateVolumeWindow(long bytesSent) {
        long now = clock.getAsLong();
        volumeWindow.addLast(new long[]{now, bytesSent});
        long cutoff = now - VOLUME_WINDOW_MIN * 60_000L;
        while (!volumeWindow.isEmpty() && volumeWindow.peekFirst()[0] < cutoff) {
            volumeWindow.pollFirst();
        }
    }

    private synchronized void updateSentWindow(long bytesSent) {
        if (sentWindow.size() >= ROLLING_WINDOW_SIZE) sentWindow.pollFirst();
        sentWindow.addLast(bytesSent);
    }

    private double rollingMean() {
        return sentWindow.stream().mapToLong(Long::longValue).average().orElse(0.0);
    }

    private double rollingStdDev(double mean) {
        return Math.sqrt(sentWindow.stream()
            .mapToDouble(v -> Math.pow(v - mean, 2)).average().orElse(0.0));
    }
}
