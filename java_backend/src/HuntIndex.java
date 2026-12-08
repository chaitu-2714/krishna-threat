package com.insiderthreat;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * HuntIndex
 * ─────────────────────────────────────────────────────────────
 * The storage the threat-hunting search bar queries.
 *
 * Every analysed frame and every removable-media event is kept in a
 * bounded in-memory index (newest first). It can also be seeded from
 * MySQL at start-up, so a hunt covers stored telemetry as well as
 * the live session.
 *
 * Query syntax — terms joined by AND (case-insensitive):
 *
 *   user=priya
 *   signal=USB_SENSITIVE          (substring match on the signal list)
 *   url contains mega.nz
 *   file contains kyc
 *   type=usb_copy | activity | alert
 *   score>80          band=CRITICAL
 *   after=2026-11-01  before=2026-11-30
 *
 * Example: user=priya AND signal=USB AND score>70
 * ─────────────────────────────────────────────────────────────
 */
public class HuntIndex {

    /** One searchable event. */
    public static class Entry {
        public String type      = "activity";   // activity | alert | usb
        public long   epochMs;
        public String time      = "";
        public String user      = "";
        public String host      = "";
        public String window    = "";
        public String url       = "";
        public String file      = "";
        public String signals   = "";
        public int    score;
        public String band      = "";
        public String technique = "";

        public String userKey() {
            return host == null || host.isEmpty() ? user : user + "@" + host;
        }

        public String oneLine() {
            String what = file != null && !file.isEmpty() ? file
                        : (url != null && !url.isEmpty() ? url : window);
            return time + "  " + type.toUpperCase(Locale.ROOT)
                 + (band.isEmpty() ? "" : " " + band + " " + score)
                 + "  " + userKey() + "  " + what;
        }
    }

    private static final int MAX_ENTRIES = 20_000;

    private final Deque<Entry> entries = new ArrayDeque<>();
    private final Pattern TERM = Pattern.compile(
        "^\\s*(\\w+)\\s*(>=|<=|=|>|<|contains)?\\s*(.+?)\\s*$", Pattern.CASE_INSENSITIVE);

    public synchronized void add(Entry e) {
        if (e == null) return;
        if (e.epochMs == 0) e.epochMs = System.currentTimeMillis();
        entries.addFirst(e);
        while (entries.size() > MAX_ENTRIES) entries.removeLast();
    }

    public synchronized int size() { return entries.size(); }

    public synchronized List<Entry> recent(int n) {
        List<Entry> out = new ArrayList<>();
        int i = 0;
        for (Entry e : entries) {
            if (i++ >= n) break;
            out.add(e);
        }
        return out;
    }

    /**
     * Runs one query.
     *
     * @param query terms joined by AND; an empty query returns the newest events
     * @param limit maximum rows to return
     */
    public synchronized List<Entry> search(String query, int limit) {
        List<Entry> out = new ArrayList<>();
        if (query == null || query.trim().isEmpty()) {
            for (Entry e : entries) {
                if (out.size() >= limit) break;
                out.add(e);
            }
            return out;
        }

        String[] terms = query.split("(?i)\\s+AND\\s+");
        for (Entry e : entries) {
            boolean all = true;
            for (String t : terms) {
                if (!matches(e, t.trim())) { all = false; break; }
            }
            if (all) {
                out.add(e);
                if (out.size() >= limit) break;
            }
        }
        return out;
    }

    private boolean matches(Entry e, String term) {
        if (term.isEmpty()) return true;
        Matcher m = TERM.matcher(term);
        if (!m.matches()) return false;

        String field = m.group(1).toLowerCase(Locale.ROOT);
        String op    = m.group(2) == null ? "=" : m.group(2).toLowerCase(Locale.ROOT);
        String value = m.group(3).toLowerCase(Locale.ROOT).replace("\"", "");

        switch (field) {
            case "user":     return text(e.user, op, value);
            case "host":     return text(e.host, op, value);
            case "type":     return text(e.type, op, value);
            case "signal":   return text(e.signals, op, value);
            case "url":      return text(e.url, op, value);
            case "file":     return text(e.file, op, value);
            case "window":   return text(e.window, op, value);
            case "band":     return text(e.band, op, value);
            case "technique":return text(e.technique, op, value);
            case "score":    return number(e.score, op, value);
            case "after":    return e.time != null && e.time.compareTo(value) >= 0;
            case "before":   return e.time != null && e.time.compareTo(value) <= 0;
            default:         return false;
        }
    }

    private boolean text(String field, String op, String value) {
        if (field == null) return false;
        String f = field.toLowerCase(Locale.ROOT);
        if ("contains".equals(op) || "=".equals(op)) return f.contains(value);
        return false;
    }

    private boolean number(int field, String op, String value) {
        int v;
        try { v = Integer.parseInt(value.trim()); } catch (NumberFormatException ex) { return false; }
        switch (op) {
            case ">":  return field >  v;
            case "<":  return field <  v;
            case ">=": return field >= v;
            case "<=": return field <= v;
            default:   return field == v;
        }
    }

    // ──────────────────────────────────────────────────────────────
    // Adapters used by the engine
    // ──────────────────────────────────────────────────────────────

    public Entry fromFrame(ActivityData data, RiskAssessment a) {
        Entry e = new Entry();
        e.type    = (data.event_type == null || data.event_type.isEmpty()) ? "activity" : data.event_type;
        e.time    = java.time.LocalDateTime.now().toString().replace('T', ' ').substring(0, 19);
        e.epochMs = System.currentTimeMillis();
        e.user    = data.user == null ? "" : data.user;
        e.host    = data.host == null ? "" : data.host;
        e.window  = data.active_window == null ? "" : data.active_window;
        e.url     = data.current_url == null ? "" : data.current_url;
        e.file    = data.file_name == null ? "" : data.file_name;
        if (a != null) {
            e.score     = a.getRiskScore();
            e.band      = a.getSeverity().label();
            e.signals   = a.getBreakdown();
            e.technique = a.getTechnique();
            if (!a.getFileName().isEmpty()) e.file = a.getFileName();
        }
        return e;
    }
}
