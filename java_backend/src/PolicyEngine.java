package com.insiderthreat;

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * PolicyEngine
 * ─────────────────────────────────────────────────────────────
 * Turns "what the engine detected" into "what the user was not
 * allowed to do".
 *
 * Every detection signal maps to the AccessResource it needs. If
 * the account does not hold that grant, the action is a policy
 * violation — misuse of access — and it is worth
 * VIOLATION_POINTS on top of the behavioural score.
 *
 * Unregistered accounts (an endpoint user the administrator never
 * created) raise a single UNREGISTERED_ACCOUNT violation per hour
 * instead of one per signal, so the administrator is told once.
 * ─────────────────────────────────────────────────────────────
 */
public class PolicyEngine {

    public static final int VIOLATION_POINTS      = 60;
    public static final int UNREGISTERED_POINTS   = 50;

    /** One misuse finding. */
    public static class Violation {
        public final AccessResource resource;   // null for unregistered accounts
        public final String         signalName; // POLICY_*
        public final int            points;
        public final String         detail;

        Violation(AccessResource resource, String signalName, int points, String detail) {
            this.resource   = resource;
            this.signalName = signalName;
            this.points     = points;
            this.detail     = detail;
        }

        @Override
        public String toString() {
            return signalName + " +" + points + " — " + detail;
        }
    }

    /** signal name → the grant it requires. */
    private static final Map<String, AccessResource> REQUIRED = Map.ofEntries(
        Map.entry("USB_COPY",           AccessResource.USB_EXPORT),
        Map.entry("USB_SENSITIVE_FILE", AccessResource.SENSITIVE_FILES),
        Map.entry("USB_LARGE_COPY",     AccessResource.USB_EXPORT),
        Map.entry("USB_BULK_COPY",      AccessResource.USB_EXPORT),
        Map.entry("CANARY_HIT",         AccessResource.HONEYTOKENS),
        Map.entry("SENSITIVE_WINDOW",   AccessResource.SENSITIVE_FILES),
        Map.entry("URL_ANONYMISER",     AccessResource.CLOUD_STORAGE),
        Map.entry("URL_LEAK_CHANNEL",   AccessResource.CLOUD_STORAGE),
        Map.entry("URL_PIRACY",         AccessResource.BLACKLIST_SITES),
        Map.entry("PHISH_BRAND_IMPERSONATION", AccessResource.BLACKLIST_SITES),
        Map.entry("PHISH_IP_LITERAL",          AccessResource.BLACKLIST_SITES),
        Map.entry("PHISH_AT_TRICK",            AccessResource.BLACKLIST_SITES),
        Map.entry("PHISH_SUSPICIOUS_TLD",      AccessResource.BLACKLIST_SITES),
        Map.entry("EXFIL_SPIKE",        AccessResource.EXTERNAL_UPLOAD),
        Map.entry("SLOW_DRIP",          AccessResource.EXTERNAL_UPLOAD),
        Map.entry("OFF_HOURS",          AccessResource.AFTER_HOURS)
    );

    /** Short signal name per resource. */
    private static String policySignal(AccessResource r) {
        switch (r) {
            case USB_EXPORT:      return "POLICY_USB_NOT_GRANTED";
            case SENSITIVE_FILES: return "POLICY_SENSITIVE_NOT_GRANTED";
            case CLOUD_STORAGE:   return "POLICY_CLOUD_NOT_GRANTED";
            case BLACKLIST_SITES: return "POLICY_SITE_NOT_GRANTED";
            case AFTER_HOURS:     return "POLICY_AFTER_HOURS_NOT_GRANTED";
            case HONEYTOKENS:     return "POLICY_HONEYTOKEN_NOT_GRANTED";
            case EXTERNAL_UPLOAD: return "POLICY_UPLOAD_NOT_GRANTED";
            default:              return "POLICY_VIOLATION";
        }
    }

    // Unregistered-account throttling: username → epoch ms of last notice
    private final Map<String, Long> unregisteredNotified = new ConcurrentHashMap<>();
    private static final long UNREGISTERED_COOLDOWN_MS = 60 * 60_000L;

    /**
     * Evaluates one assessment against the account's grants.
     *
     * @param userKey the "user@host" reported by the agent
     * @param user    the account the frame belongs to (may be null = unregistered)
     * @param a       the assessment the engine just produced
     * @param nowMs   current time (injectable for tests)
     * @return every violation found; empty when the user stayed inside their grants
     */
    public List<Violation> evaluate(String userKey, AppUser user, RiskAssessment a, long nowMs) {
        List<Violation> out = new ArrayList<>();
        if (a == null || !a.isThreat()) return out;

        // Administrators are the watchers, not the watched
        if (user != null && user.isAdmin()) return out;

        if (user == null) {
            String key = userKey == null ? "unknown" : userKey;
            long last = unregisteredNotified.getOrDefault(key, 0L);
            if (nowMs - last > UNREGISTERED_COOLDOWN_MS) {
                unregisteredNotified.put(key, nowMs);
                out.add(new Violation(null, "POLICY_UNREGISTERED_ACCOUNT", UNREGISTERED_POINTS,
                    "Endpoint account is not registered with the administrator"));
            }
            return out;
        }

        Set<AccessResource> missing = EnumSet.noneOf(AccessResource.class);
        Map<AccessResource, String> firstSignal = new java.util.LinkedHashMap<>();

        for (RiskSignal s : a.getSignals()) {
            AccessResource required = REQUIRED.get(s.name());
            if (required == null) continue;
            if (user.has(required)) continue;         // allowed — no violation
            missing.add(required);
            firstSignal.putIfAbsent(required, s.name() + " — " + s.detail());
        }

        for (AccessResource r : missing) {
            out.add(new Violation(r, policySignal(r), VIOLATION_POINTS,
                "No grant for \"" + r.label() + "\" (triggered by " + firstSignal.get(r) + ")"));
        }
        return out;
    }

    /** Adds violation signals to the assessment so they show in the breakdown. */
    public void apply(RiskAssessment a, List<Violation> violations) {
        for (Violation v : violations) {
            a.addSignal(v.signalName, v.points, v.detail);
        }
    }
}
