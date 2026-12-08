package com.insiderthreat;

/**
 * AccessResource
 * ─────────────────────────────────────────────────────────────
 * The things an administrator can grant to a monitored user.
 *
 * The detection engine already produces signals (USB_COPY,
 * PHISH_*, OFF_HOURS …). Each signal is mapped to the resource it
 * requires. If the user does not hold that grant, the action is a
 * POLICY VIOLATION — i.e. misuse of access — and the administrator
 * is notified.
 * ─────────────────────────────────────────────────────────────
 */
public enum AccessResource {

    USB_EXPORT     ("Removable media (USB) export"),
    SENSITIVE_FILES("Sensitive / classified files"),
    CLOUD_STORAGE  ("Cloud storage and file sharing"),
    BLACKLIST_SITES("Blacklisted / piracy sites"),
    AFTER_HOURS    ("Work outside business hours"),
    HONEYTOKENS    ("Honeytoken (canary) files"),
    EXTERNAL_UPLOAD("Large external uploads");

    private final String label;

    AccessResource(String label) { this.label = label; }

    public String label() { return label; }

    /** Safe parse used when loading grants from storage. */
    public static AccessResource parse(String name) {
        if (name == null) return null;
        for (AccessResource r : values()) {
            if (r.name().equalsIgnoreCase(name.trim())) return r;
        }
        return null;
    }
}
