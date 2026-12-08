package com.insiderthreat;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;

/**
 * IncidentNarrator
 * ─────────────────────────────────────────────────────────────
 * Explains a misuse incident to the administrator in plain English.
 *
 * Two modes:
 *
 *  1. LLM (preferred) — sends a structured incident brief to any
 *     OpenAI-compatible chat endpoint and returns the model's
 *     explanation. Works with a local Ollama server (default
 *     http://localhost:11434/v1), LM Studio, or a hosted API.
 *
 *  2. Offline template (fallback) — if no model is configured or the
 *     call fails, a deterministic summary is composed from the same
 *     evidence. It always produces a usable explanation, so the
 *     administrator is never left with an empty notification.
 *
 * Configuration — llm.properties next to the jar (or environment):
 *     llm.enabled=true
 *     llm.base_url=http://localhost:11434/v1
 *     llm.api_key=ollama
 *     llm.model=llama3.1
 *     llm.timeout_ms=15000
 *
 * Nothing is sent anywhere unless llm.enabled=true, so the default
 * build stays fully offline.
 * ─────────────────────────────────────────────────────────────
 */
public class IncidentNarrator {

    /** Everything the narrator needs to describe one incident. */
    public static class Context {
        public String time          = "";
        public String username      = "unknown";
        public String fullName      = "";
        public String role          = "USER";
        public String userKey       = "";
        public int    score;
        public String band          = "";
        public String technique     = "";
        public String headline      = "";
        public String url           = "";
        public String fileName      = "";
        public int    priorAlerts;
        public List<String> grants     = new ArrayList<>();
        public List<String> violations = new ArrayList<>();
        public List<String> signals    = new ArrayList<>();
    }

    /** The explanation plus how it was produced. */
    public static class Narrative {
        public final String text;
        public final String mode;      // "llm:llama3.1" or "offline template"

        public Narrative(String text, String mode) {
            this.text = text;
            this.mode = mode;
        }
    }

    // ──────────────────────────────────────────────────────────────
    // Public API
    // ──────────────────────────────────────────────────────────────

    public static Narrative explain(Context c) {
        Properties cfg = loadConfig();
        boolean enabled = Boolean.parseBoolean(
            cfg.getProperty("llm.enabled", System.getenv().getOrDefault("LLM_ENABLED", "false")));

        if (enabled) {
            try {
                String text = callLlm(cfg, c);
                if (text != null && !text.trim().isEmpty()) {
                    return new Narrative(text.trim(), "llm:" + cfg.getProperty("llm.model", "model"));
                }
            } catch (Exception ex) {
                // fall through to the offline summary
            }
        }
        return new Narrative(template(c), "offline template");
    }

    // ──────────────────────────────────────────────────────────────
    // Configuration
    // ──────────────────────────────────────────────────────────────

    private static Properties loadConfig() {
        Properties p = new Properties();
        File f = new File("llm.properties");
        if (f.exists()) {
            try (InputStream in = new FileInputStream(f)) {
                p.load(in);
            } catch (Exception ignored) { }
        }
        // environment overrides
        override(p, "llm.base_url", System.getenv("LLM_BASE_URL"));
        override(p, "llm.api_key",  System.getenv("LLM_API_KEY"));
        override(p, "llm.model",    System.getenv("LLM_MODEL"));
        if (!p.containsKey("llm.base_url")) p.setProperty("llm.base_url", "http://localhost:11434/v1");
        if (!p.containsKey("llm.api_key"))  p.setProperty("llm.api_key", "ollama");
        if (!p.containsKey("llm.model"))    p.setProperty("llm.model", "llama3.1");
        return p;
    }

    private static void override(Properties p, String key, String value) {
        if (value != null && !value.trim().isEmpty()) p.setProperty(key, value.trim());
    }

    // ──────────────────────────────────────────────────────────────
    // LLM call (OpenAI-compatible /chat/completions)
    // ──────────────────────────────────────────────────────────────

    private static String callLlm(Properties cfg, Context c) throws Exception {
        String baseUrl  = cfg.getProperty("llm.base_url").replaceAll("/+$", "");
        String apiKey   = cfg.getProperty("llm.api_key");
        String model    = cfg.getProperty("llm.model");
        int    timeout  = Integer.parseInt(cfg.getProperty("llm.timeout_ms", "15000"));

        JsonObject body = new JsonObject();
        body.addProperty("model", model);
        body.addProperty("temperature", 0.2);
        body.addProperty("max_tokens", 450);

        JsonArray messages = new JsonArray();
        messages.add(message("system",
            "You are a security analyst assistant inside an insider-threat monitoring system. "
          + "You are writing a short incident note for the administrator. "
          + "Explain in plain English: what the user did, which granted permission it broke, "
          + "why that matters, and what the administrator should check next. "
          + "Use only the evidence given. No speculation about motives. Max 180 words."));
        messages.add(message("user", brief(c)));
        body.add("messages", messages);

        HttpURLConnection conn = (HttpURLConnection) new URL(baseUrl + "/chat/completions").openConnection();
        conn.setRequestMethod("POST");
        conn.setConnectTimeout(timeout);
        conn.setReadTimeout(timeout);
        conn.setDoOutput(true);
        conn.setRequestProperty("Content-Type", "application/json");
        if (apiKey != null && !apiKey.isEmpty()) {
            conn.setRequestProperty("Authorization", "Bearer " + apiKey);
        }

        try (OutputStream os = conn.getOutputStream()) {
            os.write(body.toString().getBytes(StandardCharsets.UTF_8));
        }

        if (conn.getResponseCode() >= 300) return null;

        StringBuilder sb = new StringBuilder();
        try (BufferedReader r = new BufferedReader(
                new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = r.readLine()) != null) sb.append(line);
        }

        JsonObject root = JsonParser.parseString(sb.toString()).getAsJsonObject();
        return root.getAsJsonArray("choices")
                   .get(0).getAsJsonObject()
                   .getAsJsonObject("message")
                   .get("content").getAsString();
    }

    private static JsonObject message(String role, String content) {
        JsonObject m = new JsonObject();
        m.addProperty("role", role);
        m.addProperty("content", content);
        return m;
    }

    /** Structured incident brief handed to the model. */
    private static String brief(Context c) {
        StringBuilder sb = new StringBuilder();
        sb.append("INCIDENT\n");
        sb.append("time: ").append(c.time).append('\n');
        sb.append("account: ").append(c.username)
          .append(c.fullName.isEmpty() ? "" : " (" + c.fullName + ")")
          .append("  role=").append(c.role).append('\n');
        sb.append("endpoint: ").append(c.userKey).append('\n');
        sb.append("risk score: ").append(c.score).append("/100  band=").append(c.band).append('\n');
        sb.append("mitre: ").append(c.technique.isEmpty() ? "n/a" : c.technique).append('\n');
        sb.append("headline: ").append(c.headline).append('\n');
        if (!c.url.isEmpty())      sb.append("url: ").append(c.url).append('\n');
        if (!c.fileName.isEmpty()) sb.append("file: ").append(c.fileName).append('\n');
        sb.append("alerts recorded in the last hour: ").append(c.priorAlerts).append('\n');

        sb.append("\nGRANTED PERMISSIONS\n");
        if (c.grants.isEmpty()) sb.append("- none\n");
        for (String g : c.grants) sb.append("- ").append(g).append('\n');

        sb.append("\nPERMISSIONS BROKEN\n");
        if (c.violations.isEmpty()) sb.append("- none recorded\n");
        for (String v : c.violations) sb.append("- ").append(v).append('\n');

        sb.append("\nEVIDENCE (signal +points — detail)\n");
        for (String s : c.signals) sb.append("- ").append(s).append('\n');
        return sb.toString();
    }

    // ──────────────────────────────────────────────────────────────
    // Offline template
    // ──────────────────────────────────────────────────────────────

    private static String template(Context c) {
        StringBuilder sb = new StringBuilder();

        sb.append("WHAT HAPPENED\n");
        sb.append(c.username);
        if (!c.fullName.isEmpty()) sb.append(" (").append(c.fullName).append(')');
        sb.append(" triggered a ").append(c.band).append(" severity event at ")
          .append(c.time).append(" with a risk score of ")
          .append(c.score).append("/100.\n");
        sb.append(c.headline).append(".\n");
        if (!c.fileName.isEmpty()) sb.append("File involved: ").append(c.fileName).append(".\n");
        if (!c.url.isEmpty())      sb.append("Address involved: ").append(c.url).append(".\n");

        sb.append("\nWHY IT IS A MISUSE OF ACCESS\n");
        if (c.violations.isEmpty()) {
            sb.append("No permission was broken — the behaviour crossed a detection "
                    + "threshold but stayed inside the account's grants.\n");
        } else {
            sb.append("The account holds these grants: ")
              .append(c.grants.isEmpty() ? "none" : String.join(", ", c.grants)).append(".\n");
            for (String v : c.violations) sb.append("- ").append(v).append('\n');
        }

        sb.append("\nEVIDENCE\n");
        for (String s : c.signals) sb.append("- ").append(s).append('\n');
        if (c.priorAlerts > 0) {
            sb.append("- ").append(c.priorAlerts)
              .append(" earlier alert(s) for this account in the last hour\n");
        }

        sb.append("\nWHAT TO CHECK NEXT\n");
        if (!c.fileName.isEmpty()) {
            sb.append("- Where the file ").append(c.fileName)
              .append(" came from, and whether it left the organisation.\n");
        }
        if (!c.url.isEmpty()) {
            sb.append("- Whether the address was opened deliberately or from a link in mail.\n");
        }
        sb.append("- Whether the user still needs the grant involved; revoke it if not.\n");
        sb.append("- Ask the user for context before escalating to HR or legal.\n");

        sb.append("\nMITRE ATT&CK: ")
          .append(c.technique.isEmpty() ? "not mapped" : c.technique).append('.');

        return sb.toString();
    }
}
