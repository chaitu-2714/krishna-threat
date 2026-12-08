package com.insiderthreat;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * AuthManager
 * ─────────────────────────────────────────────────────────────
 * Authentication and account management for the two roles.
 *
 *   ADMIN — creates accounts, grants or revokes access, and
 *           receives misuse notifications.
 *   USER  — a monitored account holder. What they may do is
 *           defined entirely by their grants.
 *
 * Passwords are never stored in clear text: PBKDF2-HMAC-SHA256
 * with a per-user random salt, 20,000 iterations, stored as
 * "iterations:salt:hash" (Base64).
 *
 * Storage is an in-memory directory that is mirrored to MySQL
 * (app_users) whenever the database is connected, so the demo
 * still works on a machine without MySQL.
 * ─────────────────────────────────────────────────────────────
 */
public class AuthManager {

    private static final int    ITERATIONS = 20_000;
    private static final int    KEY_BITS   = 256;
    private static final String ALGO       = "PBKDF2WithHmacSHA256";

    private final Map<String, AppUser> users = new LinkedHashMap<>();
    private final DatabaseManager db;
    private AppUser current;

    public AuthManager(DatabaseManager db) {
        this.db = db;
        load();
    }

    // ──────────────────────────────────────────────────────────────
    // Loading / seeding
    // ──────────────────────────────────────────────────────────────

    private void load() {
        if (db != null && db.isConnected()) {
            try {
                db.loadUsers(users);
            } catch (RuntimeException ignored) { }
        }
        if (users.isEmpty()) seedDefaults();
    }

    /**
     * First-run accounts. Change the admin password before any real use.
     *   admin / Admin@123   — administrator, all grants
     *   priya / Priya@123   — user, may export to USB and work late,
     *                         but NOT touch sensitive files
     *   arjun / Arjun@123   — user, may use cloud storage, no USB
     */
    private void seedDefaults() {
        AppUser admin = new AppUser("admin", "System Administrator", AppUser.Role.ADMIN);
        admin.setPasswordHash(hash("Admin@123"));
        for (AccessResource r : AccessResource.values()) admin.grant(r);
        users.put(admin.getUsername(), admin);

        AppUser priya = new AppUser("priya", "Priya Nair (Finance)", AppUser.Role.USER);
        priya.setPasswordHash(hash("Priya@123"));
        priya.grant(AccessResource.USB_EXPORT);
        priya.grant(AccessResource.AFTER_HOURS);
        users.put(priya.getUsername(), priya);

        AppUser arjun = new AppUser("arjun", "Arjun Rao (Developer)", AppUser.Role.USER);
        arjun.setPasswordHash(hash("Arjun@123"));
        arjun.grant(AccessResource.CLOUD_STORAGE);
        users.put(arjun.getUsername(), arjun);

        for (AppUser u : users.values()) persist(u);
    }

    // ──────────────────────────────────────────────────────────────
    // Authentication
    // ──────────────────────────────────────────────────────────────

    /** @return the authenticated account, or null when the login fails. */
    public AppUser login(String username, String password) {
        if (username == null || password == null) return null;
        AppUser u = users.get(username.trim().toLowerCase());
        if (u == null || !u.isActive()) return null;
        if (!verify(password, u.getPasswordHash())) return null;
        current = u;
        return u;
    }

    public AppUser current() { return current; }

    public void logout() { current = null; }

    // ──────────────────────────────────────────────────────────────
    // Account management (administrator)
    // ──────────────────────────────────────────────────────────────

    public AppUser get(String username) {
        if (username == null) return null;
        return users.get(username.trim().toLowerCase());
    }

    public List<AppUser> listUsers() {
        return new ArrayList<>(users.values());
    }

    public AppUser createUser(String username, String fullName, String password,
                              AppUser.Role role, String createdBy) {
        String key = username == null ? "" : username.trim().toLowerCase();
        if (key.isEmpty())              throw new IllegalArgumentException("Username is required");
        if (users.containsKey(key))     throw new IllegalArgumentException("Username already exists");
        if (password == null || password.length() < 6)
            throw new IllegalArgumentException("Password must be at least 6 characters");

        AppUser u = new AppUser(key, fullName, role == null ? AppUser.Role.USER : role);
        u.setPasswordHash(hash(password));
        if (u.isAdmin()) {
            for (AccessResource r : AccessResource.values()) u.grant(r);
        }
        users.put(key, u);
        persist(u);
        return u;
    }

    /** Persists the current grants / role / active flag of an account. */
    public void update(AppUser u) {
        if (u == null) return;
        users.put(u.getUsername(), u);
        persist(u);
    }

    public void setActive(AppUser u, boolean active) {
        if (u == null) return;
        u.setActive(active);
        persist(u);
    }

    public void resetPassword(AppUser u, String newPassword) {
        if (u == null || newPassword == null || newPassword.length() < 6)
            throw new IllegalArgumentException("Password must be at least 6 characters");
        u.setPasswordHash(hash(newPassword));
        persist(u);
    }

    private void persist(AppUser u) {
        if (db == null || !db.isConnected()) return;
        try {
            db.saveUser(u);
        } catch (RuntimeException ignored) { }
    }

    // ──────────────────────────────────────────────────────────────
    // Password hashing
    // ──────────────────────────────────────────────────────────────

    public static String hash(String password) {
        try {
            byte[] salt = new byte[16];
            new SecureRandom().nextBytes(salt);
            byte[] hash = pbkdf2(password.toCharArray(), salt, ITERATIONS);
            return ITERATIONS + ":" + Base64.getEncoder().encodeToString(salt)
                 + ":" + Base64.getEncoder().encodeToString(hash);
        } catch (Exception e) {
            throw new IllegalStateException("Hashing unavailable", e);
        }
    }

    public static boolean verify(String password, String stored) {
        if (password == null || stored == null) return false;
        String[] parts = stored.split(":");
        if (parts.length != 3) return false;
        try {
            int iterations = Integer.parseInt(parts[0]);
            byte[] salt = Base64.getDecoder().decode(parts[1]);
            byte[] expected = Base64.getDecoder().decode(parts[2]);
            byte[] actual = pbkdf2(password.toCharArray(), salt, iterations);
            return java.util.Arrays.equals(expected, actual);
        } catch (Exception e) {
            return false;
        }
    }

    private static byte[] pbkdf2(char[] password, byte[] salt, int iterations) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(password, salt, iterations, KEY_BITS);
        try {
            return SecretKeyFactory.getInstance(ALGO).generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword();
        }
    }
}
