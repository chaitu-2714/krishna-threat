package com.insiderthreat;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * RiskAssessment
 * ─────────────────────────────────────────────────────────────
 * The result of analysing one telemetry frame.
 *
 * Holds every signal that fired, the raw sum of their points,
 * the capped 0–100 risk score and the resulting Severity band.
 *
 * Design notes
 *  • Additive scoring: independent signals add up, so two weak
 *    signals can raise the band without any single rule being
 *    "critical". This is the correlation behaviour the original
 *    two-rule engine could not express.
 *  • Capped at 100 so the score always maps cleanly to a band.
 *  • Fully explainable: getBreakdown() reconstructs the number
 *    for the analyst, and the same string is stored in MySQL.
 * ─────────────────────────────────────────────────────────────
 */
public class RiskAssessment {

    public static final int MAX_SCORE = 100;

    private final String            maliciousUrl;
    private final String            activeWindow;
    private final List<RiskSignal>  signals = new ArrayList<>();

    private int    rawScore  = 0;
    private String  technique = "";
    private boolean policyViolation;
    private String  fileName = "";

    public RiskAssessment(String maliciousUrl, String activeWindow) {
        this.maliciousUrl = maliciousUrl == null ? "" : maliciousUrl;
        this.activeWindow = activeWindow == null ? "" : activeWindow;
    }

    /** Records one contributing factor and adds its points. */
    public void addSignal(String name, int points, String detail) {
        if (points <= 0) return;
        signals.add(new RiskSignal(name, points, detail));
        rawScore += points;
    }

    /** MITRE ATT&CK technique id + name for this alert (may be empty). */
    public void setTechnique(String technique) {
        this.technique = technique == null ? "" : technique;
    }

    public String getTechnique() { return technique; }

    /** True when the account was not granted what it just did. */
    public void setPolicyViolation(boolean v) { this.policyViolation = v; }
    public boolean isPolicyViolation()        { return policyViolation; }

    /** The file involved, when the event was a removable-media copy. */
    public void setFileName(String name) { this.fileName = name == null ? "" : name; }
    public String getFileName()          { return fileName; }

    /** Sum of all signal points before the 100 cap. */
    public int getRawScore() { return rawScore; }

    /** Final 0–100 risk score. */
    public int getRiskScore() {
        return Math.max(0, Math.min(MAX_SCORE, rawScore));
    }

    public Severity getSeverity() {
        return Severity.fromScore(getRiskScore());
    }

    public boolean isThreat() {
        return !signals.isEmpty() && getRiskScore() > 0;
    }

    public String getMaliciousUrl() { return maliciousUrl; }
    public String getActiveWindow() { return activeWindow; }

    public List<RiskSignal> getSignals() {
        return Collections.unmodifiableList(signals);
    }

    /**
     * Highest-weight signal's detail — the headline reason shown in
     * the alert popup and stored in threat_alerts.threat_reason.
     */
    public String getPrimaryReason() {
        RiskSignal best = null;
        for (RiskSignal s : signals) {
            if (best == null || s.points() > best.points()) best = s;
        }
        return best == null ? "" : best.detail();
    }

    /** "URL_BLACKLIST +85 · OFF_HOURS +8" — stored in the signals column. */
    public String getBreakdown() {
        StringBuilder sb = new StringBuilder();
        for (RiskSignal s : signals) {
            if (sb.length() > 0) sb.append(" · ");
            sb.append(s.shortForm());
        }
        return sb.toString();
    }

    /** Full multi-line explanation, used by the dashboard popup and the self-test. */
    public String getExplanation() {
        StringBuilder sb = new StringBuilder();
        for (RiskSignal s : signals) {
            sb.append(String.format("%-18s +%2d   %s%n", s.name(), s.points(), s.detail()));
        }
        if (rawScore > MAX_SCORE) {
            sb.append(String.format("%-18s      raw %d capped to %d%n", "(cap)", rawScore, MAX_SCORE));
        }
        sb.append(String.format("%-18s  %d / 100  →  %s%n", "TOTAL", getRiskScore(), getSeverity().label()));
        if (!technique.isEmpty()) {
            sb.append(String.format("%-18s  %s%n", "MITRE ATT&CK", technique));
        }
        return sb.toString();
    }

    @Override
    public String toString() {
        return "RiskAssessment{score=" + getRiskScore()
             + ", severity=" + getSeverity().label()
             + ", signals=[" + getBreakdown() + "]}";
    }
}
