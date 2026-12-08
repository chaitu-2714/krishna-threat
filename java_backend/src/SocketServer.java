package com.insiderthreat;

import com.google.gson.Gson;
import com.google.gson.JsonSyntaxException;

import java.io.*;
import java.net.*;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * SocketServer
 * ─────────────────────────────────────────────────────────────
 * TCP Socket Server that listens on PORT 8080 for connections
 * from the Python Endpoint Agent.
 *
 * Protocol:
 *   • Each message is a single UTF-8 JSON line terminated by \n
 *   • Multiple concurrent agents are supported via thread pool
 *
 * On each successfully parsed payload, a registered callback
 * (Consumer<ActivityData>) is invoked — this wires the server
 * to the ThreatDetectionEngine without tight coupling.
 *
 * Usage:
 *   SocketServer server = new SocketServer(data -> engine.analyse(data));
 *   server.start();
 * ─────────────────────────────────────────────────────────────
 */
public class SocketServer {

    private static final Logger LOG  = Logger.getLogger(SocketServer.class.getName());
    /**
     * Listening port. Defaults to 18080 to avoid colliding with local web servers (e.g. Apache on 8080).
     * Override with -Dinsiderthreat.port=8080 if desired.
     */
    public  static final int    PORT = Integer.getInteger("insiderthreat.port", 18080);

    private final Consumer<ActivityData> onDataReceived;
    private volatile Consumer<String>    onStatusChange;
    private final Gson                   gson;
    private final ExecutorService        clientThreadPool;
    private final AtomicBoolean          running;

    private ServerSocket serverSocket;

    // ──────────────────────────────────────────────────────────────
    // Constructor
    // ──────────────────────────────────────────────────────────────

    /**
     * @param onDataReceived Callback invoked with each parsed ActivityData frame.
     *                       Called on a background thread — ensure thread safety
     *                       in the callback implementation.
     */
    public SocketServer(Consumer<ActivityData> onDataReceived) {
        this.onDataReceived  = onDataReceived;
        this.gson            = new Gson();
        this.clientThreadPool = Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r, "AgentClientHandler");
            t.setDaemon(true);
            return t;
        });
        this.running = new AtomicBoolean(false);
    }

    // ──────────────────────────────────────────────────────────────
    // Lifecycle
    // ──────────────────────────────────────────────────────────────

    public void setStatusListener(Consumer<String> listener) {
        this.onStatusChange = listener;
    }

    private void notifyStatus(String status) {
        Consumer<String> l = this.onStatusChange;
        if (l != null) {
            try { l.accept(status); } catch (RuntimeException ignored) {}
        }
    }

    /**
     * Starts the server on a dedicated daemon thread.
     * Returns immediately; server runs in background.
     */
    public void start() {
        Thread serverThread = new Thread(this::acceptLoop, "SocketServerThread");
        serverThread.setDaemon(true);
        serverThread.start();
        LOG.info("Socket server starting on port " + PORT);
    }

    /**
     * Signals the server to stop accepting new connections.
     */
    public void stop() {
        running.set(false);
        try {
            if (serverSocket != null && !serverSocket.isClosed()) {
                serverSocket.close();
            }
        } catch (IOException e) {
            LOG.warning("Error stopping server socket: " + e.getMessage());
        }
        clientThreadPool.shutdownNow();
        LOG.info("Socket server stopped.");
    }

    // ──────────────────────────────────────────────────────────────
    // Server Accept Loop
    // ──────────────────────────────────────────────────────────────

    private void acceptLoop() {
        try {
            serverSocket = new ServerSocket(PORT);
            serverSocket.setReuseAddress(true);
            running.set(true);
            LOG.info("✔ Socket server listening on 0.0.0.0:" + PORT);
            notifyStatus("LISTENING:" + PORT);

            while (running.get()) {
                try {
                    Socket client = serverSocket.accept();
                    client.setKeepAlive(true);
                    client.setSoTimeout(30_000); // 30s read timeout
                    LOG.info("Agent connected from " + client.getInetAddress());
                    notifyStatus("CONNECTED:" + client.getInetAddress().getHostAddress());

                    // Handle each agent connection on its own thread
                    clientThreadPool.submit(() -> handleClient(client));

                } catch (SocketException e) {
                    if (running.get()) {
                        LOG.warning("Socket exception during accept: " + e.getMessage());
                    }
                    // If !running, this is intentional (server stopped)
                }
            }
        } catch (IOException e) {
            LOG.log(Level.SEVERE, "Could not bind to port " + PORT + ": " + e.getMessage(), e);
            notifyStatus("ERROR:" + PORT + " (" + e.getMessage() + ")");
        }
    }

    // ──────────────────────────────────────────────────────────────
    // Per-Client Handler
    // ──────────────────────────────────────────────────────────────

    /**
     * Reads newline-delimited JSON frames from a connected agent socket,
     * deserialises each one, and fires the callback.
     */
    private void handleClient(Socket client) {
        String remoteAddr = client.getInetAddress().getHostAddress();
        LOG.info("Handling agent @ " + remoteAddr);

        try (
            BufferedReader reader = new BufferedReader(
                new InputStreamReader(client.getInputStream(), "UTF-8"))
        ) {
            String line;
            while ((line = reader.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty()) continue;

                try {
                    ActivityData data = gson.fromJson(line, ActivityData.class);
                    if (data != null) {
                        onDataReceived.accept(data);   // → ThreatDetectionEngine
                    }
                } catch (JsonSyntaxException e) {
                    LOG.warning("Malformed JSON from agent [" + remoteAddr + "]: "
                                + line.substring(0, Math.min(line.length(), 80)));
                }
            }

        } catch (SocketTimeoutException e) {
            LOG.warning("Agent [" + remoteAddr + "] timed out (no data in 30s).");
        } catch (IOException e) {
            LOG.info("Agent [" + remoteAddr + "] disconnected: " + e.getMessage());
        } finally {
            try { client.close(); } catch (IOException ignored) {}
            LOG.info("Connection closed for agent @ " + remoteAddr);
            if (running.get()) {
                notifyStatus("LISTENING:" + PORT);
            }
        }
    }
}
