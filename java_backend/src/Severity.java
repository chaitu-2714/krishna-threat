package com.insiderthreat;

/**
 * Severity
 * ─────────────────────────────────────────────────────────────
 * Graded severity bands for the UBA engine.
 *
 * The old engine only ever produced two hard-coded risk scores
 * (75 / 95) and the dashboard turned them into a binary
 * HIGH / CRITICAL label. That is a *label*, not a severity
 * score: nothing in between, nothing stored, nothing graded.
 *
 * This enum defines five ordered bands. Every detection is now
 * scored 0–100 by the RiskAssessment object and mapped to one
 * of these bands, and the band carries the response action
 * (SLA) the analyst should follow. Both the band name and the
 * numeric score are persisted to MySQL and shown on the
 * dashboard, so severity is auditable after the fact.
 *
 * Bands:
 *    NORMAL     0        no signal
 *    LOW        1 – 29   log & review
 *    MEDIUM    30 – 54   review within 24 h
 *    HIGH      55 – 79   investigate within 4 h
 *    CRITICAL  80 – 100  escalate now
 * ─────────────────────────────────────────────────────────────
 */
public enum Severity {

    NORMAL  (0,   0, "NORMAL",   "No action — baseline activity"),
    LOW     (1,  29, "LOW",      "Log and review in weekly report"),
    MEDIUM  (30, 54, "MEDIUM",   "Analyst review within 24 hours"),
    HIGH    (55, 79, "HIGH",     "Investigate within 4 hours"),
    CRITICAL(80, 100,"CRITICAL", "Escalate immediately — SOC priority 1");

    private final int    minScore;
    private final int    maxScore;
    private final String label;
    private final String response;

    Severity(int minScore, int maxScore, String label, String response) {
        this.minScore = minScore;
        this.maxScore = maxScore;
        this.label    = label;
        this.response = response;
    }

    /** Maps a 0–100 risk score to its band. Values outside 0–100 are clamped. */
    public static Severity fromScore(int score) {
        if (score <= 0)   return NORMAL;
        if (score < 30)   return LOW;
        if (score < 55)   return MEDIUM;
        if (score < 80)   return HIGH;
        return CRITICAL;
    }

    public int    minScore() { return minScore; }
    public int    maxScore() { return maxScore; }
    public String label()    { return label; }
    public String response() { return response; }

    /** True for bands that must reach the dashboard and the database. */
    public boolean isAlert() {
        return this != NORMAL;
    }

    @Override
    public String toString() { return label; }
}
