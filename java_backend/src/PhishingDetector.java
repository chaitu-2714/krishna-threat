package com.insiderthreat;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * PhishingDetector
 * ─────────────────────────────────────────────────────────────
 * Heuristic, offline phishing detection for the UBA engine.
 *
 * It looks at what the endpoint can actually see — the browser URL
 * and the active window title — and returns a list of named hits
 * with points, which the engine folds into the normal severity
 * score. Nothing leaves the machine and no blacklist feed is
 * required, which is what makes it usable in a college lab.
 *
 * Checks (each becomes a PHISH_* signal):
 *   BRAND_IMPERSONATION  brand name in the host, wrong domain   +80
 *   PUNYCODE             xn-- in the host (homograph)           +75
 *   IP_LITERAL           http://185.42.3.9/login                +70
 *   AT_TRICK             http://bank.com@evil.tk/               +60
 *   SUSPICIOUS_TLD       .zip .mov .tk .xyz .top …              +45
 *   URL_SHORTENER        bit.ly, tinyurl, t.co …                +40
 *   CREDENTIAL_PATH      /login /verify /kyc on unknown domain  +35
 *   DEEP_SUBDOMAINS      4+ labels in front of the domain       +30
 *   URGENT_LURE          "account suspended", "KYC update" in
 *                        a mail client's window title           +25
 *
 * False-positive control: a known-good domain for a brand never
 * fires the impersonation check, and the engine only raises an
 * alert when the summed score crosses a severity band.
 * ─────────────────────────────────────────────────────────────
 */
public final class PhishingDetector {

    private PhishingDetector() { }

    /** One phishing indicator. */
    public static class Hit {
        public final String name;
        public final int    points;
        public final String detail;

        Hit(String name, int points, String detail) {
            this.name   = name;
            this.points = points;
            this.detail = detail;
        }
    }

    // ── Points ──────────────────────────────────────────────────
    private static final int P_BRAND      = 80;
    private static final int P_PUNYCODE   = 75;
    private static final int P_IP_LITERAL = 70;
    private static final int P_AT_TRICK   = 60;
    private static final int P_BAD_TLD    = 45;
    private static final int P_SHORTENER  = 40;
    private static final int P_CRED_PATH  = 35;
    private static final int P_SUBDOMAINS = 30;
    private static final int P_URGENT     = 25;

    // ── Data ────────────────────────────────────────────────────
    /** brand token found in a host → domains that brand actually owns. */
    private static final Map<String, List<String>> BRANDS = new LinkedHashMap<>();
    static {
        BRANDS.put("paypal",    Arrays.asList("paypal.com", "paypal.me"));
        BRANDS.put("google",    Arrays.asList("google.com", "google.co.in", "googleusercontent.com"));
        BRANDS.put("gmail",     Arrays.asList("gmail.com", "google.com"));
        BRANDS.put("facebook",  Arrays.asList("facebook.com", "fb.com"));
        BRANDS.put("instagram", Arrays.asList("instagram.com"));
        BRANDS.put("whatsapp",  Arrays.asList("whatsapp.com", "wa.me"));
        BRANDS.put("amazon",    Arrays.asList("amazon.in", "amazon.com", "amazon.co.uk"));
        BRANDS.put("flipkart",  Arrays.asList("flipkart.com"));
        BRANDS.put("myntra",    Arrays.asList("myntra.com"));
        BRANDS.put("netflix",   Arrays.asList("netflix.com"));
        BRANDS.put("microsoft", Arrays.asList("microsoft.com", "live.com", "office.com", "microsoftonline.com"));
        BRANDS.put("outlook",   Arrays.asList("outlook.com", "office.com", "microsoft.com", "live.com"));
        BRANDS.put("office365", Arrays.asList("office.com", "microsoft.com", "office365.com"));
        BRANDS.put("icloud",    Arrays.asList("icloud.com", "apple.com"));
        BRANDS.put("apple",     Arrays.asList("apple.com", "icloud.com"));
        BRANDS.put("icici",     Arrays.asList("icicibank.com", "icicibank.co.in"));
        BRANDS.put("hdfc",      Arrays.asList("hdfcbank.com", "hdfc.com", "hdfclife.com"));
        BRANDS.put("sbi",       Arrays.asList("sbi.co.in", "onlinesbi.sbi", "sbicard.com", "sbiyono.sbi"));
        BRANDS.put("axis",      Arrays.asList("axisbank.com"));
        BRANDS.put("kotak",     Arrays.asList("kotak.com"));
        BRANDS.put("paytm",     Arrays.asList("paytm.com", "paytmbank.com"));
        BRANDS.put("phonepe",   Arrays.asList("phonepe.com"));
        BRANDS.put("irctc",     Arrays.asList("irctc.co.in", "irctc.com"));
        BRANDS.put("incometax", Arrays.asList("incometax.gov.in", "incometaxindiaefiling.gov.in"));
        BRANDS.put("uidai",     Arrays.asList("uidai.gov.in"));
        BRANDS.put("aadhaar",   Arrays.asList("uidai.gov.in"));
        BRANDS.put("linkedin",  Arrays.asList("linkedin.com"));
        BRANDS.put("dropbox",   Arrays.asList("dropbox.com"));
        BRANDS.put("github",    Arrays.asList("github.com"));
        BRANDS.put("zerodha",   Arrays.asList("zerodha.com", "kite.zerodha.com"));
        BRANDS.put("groww",     Arrays.asList("groww.in"));
        BRANDS.put("swiggy",    Arrays.asList("swiggy.com"));
        BRANDS.put("zomato",    Arrays.asList("zomato.com"));
    }

    private static final List<String> BAD_TLDS = Arrays.asList(
        "zip", "mov", "tk", "ml", "ga", "cf", "gq", "top", "xyz", "work",
        "click", "link", "review", "country", "kim", "party", "gdn", "buzz",
        "cam", "rest", "surf", "quest"
    );

    private static final List<String> SHORTENERS = Arrays.asList(
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "cutt.ly",
        "is.gd", "ow.ly", "shorturl.at", "rebrand.ly", "tiny.cc"
    );

    private static final List<String> CREDENTIAL_PATHS = Arrays.asList(
        "login", "signin", "sign-in", "verify", "verification", "account",
        "update", "secure", "password", "otp", "kyc", "wallet", "refund",
        "unlock", "confirm"
    );

    private static final List<String> URGENCY_WORDS = Arrays.asList(
        "urgent", "account suspended", "account blocked", "verify your account",
        "kyc update", "kyc pending", "lottery", "prize", "claim now",
        "action required", "immediate action", "your account will be closed",
        "limited time", "click here", "payment failed", "refund pending"
    );

    private static final List<String> MAIL_CLIENTS = Arrays.asList(
        "outlook", "gmail", "mail", "inbox", "thunderbird", "yahoo mail"
    );

    private static final List<String> MULTI_PART_SUFFIXES = Arrays.asList(
        "co.in", "co.uk", "com.au", "ac.in", "gov.in", "net.in", "org.in",
        "co.jp", "com.br", "co.za", "nic.in", "res.in"
    );

    private static final List<String> RISKY_SITE_TOKENS = Arrays.asList(
        "free-gift", "claim-bonus", "crypto-airdrop", "keygen", "warez",
        "temp-mail", "tempmail", "phish", "stealer", "credential-harvest"
    );

    private static final int P_SUSPICIOUS_TOKEN = 55;
    private static final int P_INSECURE_HTTP    = 20;

    private static final Pattern IPV4 = Pattern.compile(
        "^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$");

    // ──────────────────────────────────────────────────────────────
    // Public API
    // ──────────────────────────────────────────────────────────────

    /**
     * Analyses one URL (and the active window title) for phishing signals.
     *
     * @return every hit that fired; empty list when the URL looks clean
     */
    public static List<Hit> analyse(String url, String windowTitle) {
        List<Hit> hits = new ArrayList<>();
        if (url == null) url = "";
        String raw = url.trim();
        if (raw.isEmpty()) {
            urgentLure(windowTitle, hits);
            return hits;
        }

        String lower = raw.toLowerCase(Locale.ROOT);

        // ── @ trick: everything before @ is ignored by the browser ──
        String authority = lower;
        int schemeIdx = lower.indexOf("://");
        if (schemeIdx >= 0) authority = lower.substring(schemeIdx + 3);
        int slashIdx = authority.indexOf('/');
        String hostPart = slashIdx >= 0 ? authority.substring(0, slashIdx) : authority;
        if (hostPart.contains("@")) {
            String shown = hostPart.substring(0, hostPart.indexOf('@'));
            String real  = hostPart.substring(hostPart.indexOf('@') + 1);
            hits.add(new Hit("PHISH_AT_TRICK", P_AT_TRICK,
                "URL shows '" + shown + "' but actually loads '" + real + "'"));
            hostPart = real;
        }

        String host = hostOf(hostPart);
        if (host.isEmpty()) {
            urgentLure(windowTitle, hits);
            return hits;
        }

        // ── IP literal ──────────────────────────────────────────
        boolean ipLiteral = IPV4.matcher(host).matches();
        if (ipLiteral) {
            hits.add(new Hit("PHISH_IP_LITERAL", P_IP_LITERAL,
                "Login-style URL served straight from an IP address: " + host));
        }

        // ── punycode / homograph ────────────────────────────────
        if (host.contains("xn--")) {
            hits.add(new Hit("PHISH_PUNYCODE", P_PUNYCODE,
                "Punycode host can imitate a familiar name: " + host));
        }

        // ── brand impersonation ─────────────────────────────────
        String registrable = registrableDomain(host);
        for (Map.Entry<String, List<String>> e : BRANDS.entrySet()) {
            String brand = e.getKey();
            if (!host.contains(brand)) continue;
            if (e.getValue().contains(registrable)) continue;      // genuine domain
            if (host.equals(registrable)) continue;
            hits.add(new Hit("PHISH_BRAND_IMPERSONATION", P_BRAND,
                "Brand '" + brand + "' used on a domain it does not own: " + registrable));
            break;
        }

        // ── suspicious TLD ──────────────────────────────────────
        String tld = lastLabel(host);
        if (BAD_TLDS.contains(tld)) {
            hits.add(new Hit("PHISH_SUSPICIOUS_TLD", P_BAD_TLD,
                "High-abuse top-level domain: ." + tld));
        }

        // ── shortener ───────────────────────────────────────────
        for (String s : SHORTENERS) {
            if (registrable.equals(s) || host.equals(s)) {
                hits.add(new Hit("PHISH_URL_SHORTENER", P_SHORTENER,
                    "Link shortener hides the real destination: " + s));
                break;
            }
        }

        // ── credential keywords in the path ─────────────────────
        String path = slashIdx >= 0 ? authority.substring(slashIdx) : "";
        if (!path.isEmpty() && !ipLiteral) {
            for (String k : CREDENTIAL_PATHS) {
                if (path.contains(k)) {
                    boolean knownBrandDomain = false;
                    for (List<String> domains : BRANDS.values()) {
                        if (domains.contains(registrable)) { knownBrandDomain = true; break; }
                    }
                    if (!knownBrandDomain) {
                        hits.add(new Hit("PHISH_CREDENTIAL_PATH", P_CRED_PATH,
                            "Credential-harvest path '/" + k + "' on an unknown domain: " + registrable));
                    }
                    break;
                }
            }
        }

        // ── deep subdomains ─────────────────────────────────────
        int dots = host.length() - host.replace(".", "").length();
        if (dots >= 4 && !ipLiteral) {
            hits.add(new Hit("PHISH_DEEP_SUBDOMAINS", P_SUBDOMAINS,
                dots + " subdomain levels used to look official: " + host));
        }

        // ── risky site tokens ───────────────────────────────────
        for (String tok : RISKY_SITE_TOKENS) {
            if (lower.contains(tok)) {
                hits.add(new Hit("PHISH_SUSPICIOUS_SITE", P_SUSPICIOUS_TOKEN,
                    "Suspicious web keyword detected in URL: [" + tok + "]"));
                break;
            }
        }

        // ── insecure HTTP on external site ──────────────────────
        if (hits.isEmpty() && lower.startsWith("http://")
                && !host.equals("localhost") && !host.startsWith("127.0.0.1")) {
            hits.add(new Hit("PHISH_INSECURE_HTTP", P_INSECURE_HTTP,
                "Unencrypted HTTP connection in browser: " + host));
        }

        urgentLure(windowTitle, hits);
        return hits;
    }

    /** True if the active window title belongs to a monitored web browser. */
    public static boolean isBrowserWindow(String windowTitle) {
        if (windowTitle == null) return false;
        String t = windowTitle.toLowerCase(Locale.ROOT);
        return t.contains("chrome") || t.contains("edge")
            || t.contains("firefox") || t.contains("brave");
    }

    /**
     * Produces a concise Site Risk label for Chrome / MS Edge / browser activity.
     */
    public static String classifySite(String url, String windowTitle, RiskAssessment a) {
        String raw = url == null ? "" : url.trim();
        boolean browser = isBrowserWindow(windowTitle);
        if (raw.isEmpty()) {
            if (a != null && a.isThreat() && browser) {
                return a.getSeverity().label() + " RISK";
            }
            return browser ? "SAFE (Browser Tab)" : "—";
        }

        if (a != null && a.isThreat()) {
            for (RiskSignal s : a.getSignals()) {
                if (s.name().startsWith("PHISH_") || s.name().startsWith("URL_")) {
                    return a.getSeverity().label() + " (" + s.name().replace("PHISH_", "").replace("URL_", "") + ")";
                }
            }
        }

        String lower = raw.toLowerCase(Locale.ROOT);
        String authority = lower;
        int schemeIdx = lower.indexOf("://");
        if (schemeIdx >= 0) authority = lower.substring(schemeIdx + 3);
        int slashIdx = authority.indexOf('/');
        String host = hostOf(slashIdx >= 0 ? authority.substring(0, slashIdx) : authority);
        String reg = registrableDomain(host);

        for (List<String> domains : BRANDS.values()) {
            if (domains.contains(reg) || domains.contains(host)) {
                return "SAFE (Verified)";
            }
        }
        if (lower.startsWith("http://") && !host.equals("localhost") && !host.startsWith("127.0.0.1")) {
            return "LOW (HTTP)";
        }
        return "SAFE (HTTPS)";
    }

    // ──────────────────────────────────────────────────────────────
    // Helpers
    // ──────────────────────────────────────────────────────────────

    private static void urgentLure(String windowTitle, List<Hit> hits) {
        if (windowTitle == null || windowTitle.isEmpty()) return;
        String t = windowTitle.toLowerCase(Locale.ROOT);

        boolean mailClient = false;
        for (String m : MAIL_CLIENTS) {
            if (t.contains(m)) { mailClient = true; break; }
        }
        if (!mailClient) return;

        for (String w : URGENCY_WORDS) {
            if (t.contains(w)) {
                hits.add(new Hit("PHISH_URGENT_LURE", P_URGENT,
                    "Urgency/credential lure in a mail window: \"" + w + "\""));
                return;
            }
        }
    }

    /** Host part of an authority string, lower-cased, without port. */
    private static String hostOf(String authority) {
        String h = authority;
        int at = h.lastIndexOf('@');
        if (at >= 0) h = h.substring(at + 1);
        int colon = h.indexOf(':');
        if (colon >= 0) h = h.substring(0, colon);
        int q = h.indexOf('?');
        if (q >= 0) h = h.substring(0, q);
        return h.replaceAll("^www\\.", "");
    }

    /** e.g. "login.icici.co.in" → "icici.co.in" */
    static String registrableDomain(String host) {
        String[] parts = host.split("\\.");
        if (parts.length <= 2) return host;
        String lastTwo = parts[parts.length - 2] + "." + parts[parts.length - 1];
        if (MULTI_PART_SUFFIXES.contains(lastTwo)) {
            return parts[parts.length - 3] + "." + lastTwo;
        }
        return lastTwo;
    }

    private static String lastLabel(String host) {
        int i = host.lastIndexOf('.');
        return i < 0 ? host : host.substring(i + 1);
    }
}
