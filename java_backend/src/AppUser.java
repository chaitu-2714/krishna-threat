package com.insiderthreat;

import java.util.Collections;
import java.util.EnumSet;
import java.util.Set;

/**
 * AppUser
 * ─────────────────────────────────────────────────────────────
 * A login account. Two roles exist:
 *
 *   ADMIN — manages accounts and grants, receives misuse
 *           notifications and reads the explanation.
 *   USER  — a monitored account holder with a set of grants.
 *
 * Grants decide what the user is ALLOWED to do. Anything the engine
 * detects that is not covered by a grant is misuse.
 * ─────────────────────────────────────────────────────────────
 */
public class AppUser {

    public enum Role { ADMIN, USER }

    private final String username;
    private String  fullName;
    private Role    role;
    private boolean active;
    private String  passwordHash;
    private final Set<AccessResource> grants = EnumSet.noneOf(AccessResource.class);

    public AppUser(String username, String fullName, Role role) {
        this.username = username;
        this.fullName = fullName == null ? username : fullName;
        this.role     = role;
        this.active   = true;
    }

    public String  getUsername()     { return username; }
    public String  getFullName()     { return fullName; }
    public Role    getRole()         { return role; }
    public boolean isAdmin()         { return role == Role.ADMIN; }
    public boolean isActive()        { return active; }
    public String  getPasswordHash() { return passwordHash; }

    public void setFullName(String fullName)     { this.fullName = fullName; }
    public void setRole(Role role)               { this.role = role; }
    public void setActive(boolean active)        { this.active = active; }
    public void setPasswordHash(String hash)     { this.passwordHash = hash; }

    public Set<AccessResource> getGrants() {
        return Collections.unmodifiableSet(grants);
    }

    public boolean has(AccessResource r) { return grants.contains(r); }

    public void grant(AccessResource r)  { if (r != null) grants.add(r); }
    public void revoke(AccessResource r) { if (r != null) grants.remove(r); }

    /** CSV form stored in app_users.grants. */
    public String grantsCsv() {
        StringBuilder sb = new StringBuilder();
        for (AccessResource r : grants) {
            if (sb.length() > 0) sb.append(',');
            sb.append(r.name());
        }
        return sb.toString();
    }

    public void loadGrantsCsv(String csv) {
        grants.clear();
        if (csv == null || csv.trim().isEmpty()) return;
        for (String part : csv.split(",")) {
            AccessResource r = AccessResource.parse(part);
            if (r != null) grants.add(r);
        }
    }

    /** "priya (USER)" */
    public String display() {
        return username + " (" + role + ")";
    }

    @Override
    public String toString() { return display(); }
}
