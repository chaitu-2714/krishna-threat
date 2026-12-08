package com.insiderthreat;

import javax.swing.*;
import javax.swing.border.CompoundBorder;
import javax.swing.border.EmptyBorder;
import javax.swing.border.LineBorder;
import java.awt.*;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * ToastNotification
 * ─────────────────────────────────────────────────────────────
 * Non-blocking slide-in desktop alert + optional Windows System
 * Tray balloon so Chrome/Edge site risks, phishing, and USB
 * threats notify immediately without freezing the dashboard.
 */
public final class ToastNotification {

    private static final Map<String, Long> COOLDOWN = new ConcurrentHashMap<>();
    private static final long DEDUP_MS = 10_000L;
    private static TrayIcon trayIcon;
    private static boolean trayAttempted = false;

    private ToastNotification() {}

    public static void show(Component owner, Severity severity, int score,
                            String title, String detail) {
        if (GraphicsEnvironment.isHeadless()) return;

        String key = (title == null ? "" : title) + "|" + (detail == null ? "" : detail);
        long now = System.currentTimeMillis();
        Long prev = COOLDOWN.get(key);
        if (prev != null && (now - prev) < DEDUP_MS) {
            return;
        }
        COOLDOWN.put(key, now);

        SwingUtilities.invokeLater(() -> {
            showTrayBalloon(severity, score, title, detail);
            showFloatingWindow(severity, score, title, detail);
        });
    }

    private static void showFloatingWindow(Severity severity, int score, String title, String detail) {
        Color accent = severity == Severity.CRITICAL ? new Color(0xFF, 0x27, 0x27)
                     : severity == Severity.HIGH     ? new Color(0xFF, 0x8C, 0x00)
                     : severity == Severity.MEDIUM   ? new Color(0xFF, 0xD1, 0x66)
                                                     : new Color(0x00, 0xA8, 0xFF);

        JWindow win = new JWindow();
        win.setAlwaysOnTop(true);

        JPanel card = new JPanel(new BorderLayout(8, 6));
        card.setBackground(new Color(0x13, 0x17, 0x22));
        card.setBorder(new CompoundBorder(
            new LineBorder(accent, 2),
            new EmptyBorder(10, 14, 10, 14)
        ));

        JPanel top = new JPanel(new BorderLayout(8, 0));
        top.setOpaque(false);

        JLabel hdr = new JLabel(severity.label() + " ALERT  •  Score " + score + "/100");
        hdr.setFont(new Font("Segoe UI", Font.BOLD, 12));
        hdr.setForeground(accent);

        JButton close = new JButton("✕");
        close.setFont(new Font("Segoe UI", Font.BOLD, 11));
        close.setForeground(new Color(0x7A, 0x85, 0xAA));
        close.setBackground(new Color(0x13, 0x17, 0x22));
        close.setBorder(null);
        close.setFocusPainted(false);
        close.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        close.addActionListener(e -> win.dispose());

        top.add(hdr, BorderLayout.WEST);
        top.add(close, BorderLayout.EAST);

        String bodyText = "<html><body style='width:310px;font-family:Segoe UI;color:#E8ECFF;'>"
            + "<b>" + esc(title) + "</b><br>"
            + "<span style='color:#9AA6CC;font-size:10px;'>" + esc(detail) + "</span>"
            + "</body></html>";
        JLabel body = new JLabel(bodyText);

        card.add(top, BorderLayout.NORTH);
        card.add(body, BorderLayout.CENTER);
        win.setContentPane(card);
        win.pack();

        Rectangle bounds = GraphicsEnvironment.getLocalGraphicsEnvironment().getMaximumWindowBounds();
        win.setLocation(bounds.x + bounds.width - win.getWidth() - 18,
                        bounds.y + bounds.height - win.getHeight() - 18);
        win.setVisible(true);

        Timer autoClose = new Timer(7000, e -> win.dispose());
        autoClose.setRepeats(false);
        autoClose.start();
    }

    private static void showTrayBalloon(Severity severity, int score, String title, String detail) {
        if (!SystemTray.isSupported()) return;
        if (!trayAttempted) {
            trayAttempted = true;
            try {
                java.awt.image.BufferedImage img = new java.awt.image.BufferedImage(
                    16, 16, java.awt.image.BufferedImage.TYPE_INT_ARGB);
                Graphics2D g = img.createGraphics();
                g.setColor(new Color(0x00, 0xA8, 0xFF));
                g.fillOval(1, 1, 14, 14);
                g.dispose();
                trayIcon = new TrayIcon(img, "Insider Threat Detection");
                trayIcon.setImageAutoSize(true);
                SystemTray.getSystemTray().add(trayIcon);
            } catch (Exception ignored) {
                trayIcon = null;
            }
        }
        if (trayIcon != null) {
            TrayIcon.MessageType type = severity == Severity.CRITICAL || severity == Severity.HIGH
                ? TrayIcon.MessageType.WARNING : TrayIcon.MessageType.INFO;
            trayIcon.displayMessage(
                severity.label() + " (" + score + "/100) — " + title,
                detail == null ? "" : detail,
                type
            );
        }
    }

    private static String esc(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }
}
