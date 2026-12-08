package com.insiderthreat;

/**
 * RiskSignal
 * ─────────────────────────────────────────────────────────────
 * One contributing factor inside a RiskAssessment.
 *
 * Every detection is no longer a single number out of nowhere:
 * it is the sum of named signals, each carrying the points it
 * added and a human-readable detail string. This is what makes
 * the severity score explainable on the dashboard and in the
 * database (the signals column), instead of a black-box 95.
 * ─────────────────────────────────────────────────────────────
 */
public class RiskSignal {

    private final String name;     // e.g. "URL_BLACKLIST", "OFF_HOURS"
    private final int    points;   // points contributed to the total
    private final String detail;   // why it fired

    public RiskSignal(String name, int points, String detail) {
        this.name   = name;
        this.points = points;
        this.detail = detail == null ? "" : detail;
    }

    public String name()   { return name; }
    public int    points() { return points; }
    public String detail() { return detail; }

    /** Compact form used in the database signals column: "URL_BLACKLIST +85". */
    public String shortForm() {
        return name + " +" + points;
    }

    @Override
    public String toString() {
        return shortForm() + " (" + detail + ")";
    }
}
