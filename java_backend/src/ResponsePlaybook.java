package com.insiderthreat;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import java.util.logging.Logger;

/**
 * ResponsePlaybook
 * ─────────────────────────────────────────────────────────────
 * Automatic response, with the administrator in the loop.
 *
 * When a violation is confirmed by the policy engine, a playbook
 * proposes a containment action. Nothing is enforced until an
 * administrator approves it, so the system cannot lock somebody out
 * by accident — and every decision is recorded.
 *
 * Rules:
 *   CRITICAL violation          → revoke the grant that ENABLED the action
 *                                 (a copy to a pendrive takes USB_EXPORT away)
 *   3+ violations in 24 hours   → disable the account
 *   risk score 90+              → force re-authentication
 *
 * Actions are de-duplicated per user, so one incident does not
 * queue twenty identical proposals.
 * ─────────────────────────────────────────────────────────────
 */
public class ResponsePlaybook {

    private static final Logger LOG = Logger.getLogger(ResponsePlaybook.class.getName());
    private static final DateTimeFormatter TS = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    public static final String REVOKE_GRANT     = "REVOKE_GRANT";
    public static final String DISABLE_ACCOUNT  = "DISABLE_ACCOUNT";
    public static final String FORCE_REAUTH     = "FORCE_REAUTH";

    /** One proposed or decided containment action. */
    public static class Action {
        public long   id;
        public String time     = "";
        public String username = "";
        public String userKey  = "";
        public String type     = "";
        public String resource = "";          // for REVOKE_GRANT
        public String reason   = "";
        public String state    = "PENDING";   // PENDING | APPROVED | REJECTED
        public String decidedBy = "";
        public String decidedAt = "";
    }

    private final DatabaseManager db;
    private final List<Action> actions = new CopyOnWriteArrayList<>();
    private final Set<String>   queued  = ConcurrentHashMap.newKeySet();
    private final List<Consumer<Action>> listeners = new CopyOnWriteArrayList<>();

    public ResponsePlaybook(DatabaseManager db) { this.db = db; }

    public void addListener(Consumer<Action> listener) {
        if (listener != null) listeners.add(listener);
    }

    public List<Action> all() { return new ArrayList<>(actions); }

    public List<Action> pending() {
        List<Action> out = new ArrayList<>();
        for (Action a : actions) if ("PENDING".equals(a.state)) out.add(a);
        return out;
    }

    public int pendingCount() { return pending().size(); }

    // ──────────────────────────────────────────────────────────────
    // Rule evaluation
    // ──────────────────────────────────────────────────────────────

    /**
     * Proposes containment actions for one violation event.
     *
     * @param violationsLast24h how many violations this account has had today
     * @return the actions created by this call (may be empty)
     */
    public List<Action> evaluate(AppUser user, String userKey, RiskAssessment a,
                                 List<PolicyEngine.Violation> violations, int violationsLast24h) {
        List<Action> created = new ArrayList<>();
        if (user == null || user.isAdmin() || violations == null || violations.isEmpty()) return created;

        boolean critical = a.getSeverity() == Severity.CRITICAL;

        if (critical) {
            for (PolicyEngine.Violation v : violations) {
                AccessResource containment = containmentFor(v.resource);
                if (containment == null || !user.has(containment)) continue;
                String key = user.getUsername() + "|" + REVOKE_GRANT + "|" + containment.name();
                if (queued.add(key)) {
                    created.add(create(user, userKey, REVOKE_GRANT, containment.name(),
                        "Revoke \"" + containment.label() + "\" — it was used while acting "
                        + "without the \"" + v.resource.label() + "\" grant"));
                }
            }
        }

        if (violationsLast24h >= 3) {
            String key = user.getUsername() + "|" + DISABLE_ACCOUNT;
            if (queued.add(key)) {
                created.add(create(user, userKey, DISABLE_ACCOUNT, "",
                    violationsLast24h + " access violations in 24 hours — disable the account"));
            }
        }

        if (a.getRiskScore() >= 90) {
            String key = user.getUsername() + "|" + FORCE_REAUTH;
            if (queued.add(key)) {
                created.add(create(user, userKey, FORCE_REAUTH, "",
                    "Risk score " + a.getRiskScore() + "/100 — require re-authentication"));
            }
        }

        for (Action act : created) {
            actions.add(act);
            LOG.warning("PLAYBOOK PROPOSED | " + act.type + " for " + act.username + " | " + act.reason);
            if (db != null && db.isConnected()) {
                try { act.id = db.insertResponseAction(act); } catch (RuntimeException ignored) { }
            }
            for (Consumer<Action> l : listeners) {
                try { l.accept(act); } catch (RuntimeException ignored) { }
            }
        }
        return created;
    }

    /**
     * The grant to take away after a violation: the capability that made
     * the action possible. Revoking the missing grant would be a no-op.
     */
    private AccessResource containmentFor(AccessResource violated) {
        if (violated == null) return null;
        switch (violated) {
            case SENSITIVE_FILES:
            case USB_EXPORT:      return AccessResource.USB_EXPORT;
            case CLOUD_STORAGE:
            case EXTERNAL_UPLOAD: return AccessResource.CLOUD_STORAGE;
            case BLACKLIST_SITES: return AccessResource.BLACKLIST_SITES;
            case HONEYTOKENS:     return AccessResource.HONEYTOKENS;
            case AFTER_HOURS:     return AccessResource.AFTER_HOURS;
            default:              return null;
        }
    }

    private Action create(AppUser user, String userKey, String type, String resource, String reason) {
        Action a = new Action();
        a.time     = LocalDateTime.now().format(TS);
        a.username = user.getUsername();
        a.userKey  = userKey;
        a.type     = type;
        a.resource = resource;
        a.reason   = reason;
        return a;
    }

    // ──────────────────────────────────────────────────────────────
    // Decisions
    // ──────────────────────────────────────────────────────────────

    /** Applies an approved action through AuthManager. */
    public boolean approve(Action a, AuthManager auth, String decidedBy) {
        if (a == null || !"PENDING".equals(a.state)) return false;

        AppUser user = auth.get(a.username);
        boolean applied = false;

        if (user != null) {
            switch (a.type) {
                case REVOKE_GRANT: {
                    AccessResource r = AccessResource.parse(a.resource);
                    if (r != null && user.has(r)) {
                        user.revoke(r);
                        auth.update(user);
                        applied = true;
                    }
                    break;
                }
                case DISABLE_ACCOUNT: {
                    auth.setActive(user, false);
                    applied = true;
                    break;
                }
                case FORCE_REAUTH: {
                    applied = true;      // enforced by the dashboard on next action
                    break;
                }
                default:
                    break;
            }
        }

        a.state     = applied ? "APPROVED" : "REJECTED";
        a.decidedBy = decidedBy;
        a.decidedAt = LocalDateTime.now().format(TS);
        persist(a);
        LOG.warning("PLAYBOOK " + a.state + " | " + a.type + " for " + a.username + " by " + decidedBy);
        return applied;
    }

    public void reject(Action a, String decidedBy) {
        if (a == null || !"PENDING".equals(a.state)) return;
        a.state     = "REJECTED";
        a.decidedBy = decidedBy;
        a.decidedAt = LocalDateTime.now().format(TS);
        persist(a);
    }

    private void persist(Action a) {
        if (db != null && db.isConnected()) {
            try { db.updateResponseAction(a); } catch (RuntimeException ignored) { }
        }
    }

    /** Human label for the UI. */
    public static String describe(Action a) {
        switch (a.type) {
            case REVOKE_GRANT:    return "Revoke grant " + a.resource;
            case DISABLE_ACCOUNT: return "Disable account";
            case FORCE_REAUTH:    return "Force re-authentication";
            default:              return a.type.toLowerCase(Locale.ROOT);
        }
    }
}
