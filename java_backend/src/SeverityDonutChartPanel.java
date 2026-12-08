package com.insiderthreat;

import javax.swing.*;
import java.awt.*;
import java.awt.geom.Arc2D;
import java.util.EnumMap;
import java.util.Map;

/**
 * SeverityDonutChartPanel
 * ─────────────────────────────────────────────────────────────
 * Real-time Donut Chart displaying the scoring distribution
 * across SAFE (NORMAL), LOW, MEDIUM, HIGH, and CRITICAL events.
 */
public class SeverityDonutChartPanel extends JPanel {

    private static final Color BG_CARD      = new Color(0x0E, 0x12, 0x1D);
    private static final Color BORDER_COLOR = new Color(0x1E, 0x26, 0x3F);
    private static final Color TEXT_PRIMARY = new Color(0xE8, 0xEC, 0xFF);
    private static final Color TEXT_MUTED   = new Color(0x7A, 0x85, 0xAA);

    private static final Color COL_SAFE     = new Color(0x00, 0xFF, 0x9C);
    private static final Color COL_LOW      = new Color(0x00, 0xA8, 0xFF);
    private static final Color COL_MEDIUM   = new Color(0xFF, 0xD1, 0x66);
    private static final Color COL_HIGH     = new Color(0xFF, 0x8C, 0x00);
    private static final Color COL_CRITICAL = new Color(0xFF, 0x27, 0x27);

    private final Map<Severity, Integer> counts = new EnumMap<>(Severity.class);
    private int latestScore = 0;

    public SeverityDonutChartPanel() {
        for (Severity s : Severity.values()) counts.put(s, 0);
        setBackground(BG_CARD);
        setOpaque(true);
        setPreferredSize(new Dimension(340, 210));
        setMinimumSize(new Dimension(260, 175));
        setBorder(BorderFactory.createLineBorder(BORDER_COLOR, 1));
    }

    public synchronized void record(Severity sev, int score) {
        if (sev == null) sev = Severity.NORMAL;
        counts.merge(sev, 1, Integer::sum);
        latestScore = Math.max(0, Math.min(100, score));
        repaint();
    }

    public synchronized int getCount(Severity sev) {
        return counts.getOrDefault(sev, 0);
    }

    @Override
    protected synchronized void paintComponent(Graphics g) {
        super.paintComponent(g);
        Graphics2D g2 = (Graphics2D) g.create();
        try {
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);

            int w = getWidth();
            int h = getHeight();

            g2.setFont(new Font("Segoe UI", Font.BOLD, 12));
            g2.setColor(TEXT_PRIMARY);
            g2.drawString("Scoring Donut — Severity Distribution", 12, 20);

            int total = 0;
            for (int c : counts.values()) total += c;

            int ringSize = Math.min(h - 48, Math.max(96, (int) (w * 0.44)));
            int cx = 22 + ringSize / 2;
            int cy = 32 + (h - 38) / 2;
            int rx = cx - ringSize / 2;
            int ry = cy - ringSize / 2;

            if (total == 0) {
                g2.setColor(BORDER_COLOR);
                g2.setStroke(new BasicStroke(18f));
                g2.drawOval(rx + 9, ry + 9, ringSize - 18, ringSize - 18);
            } else {
                Severity[] order = {
                    Severity.NORMAL, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL
                };
                double startAngle = 90.0;
                for (Severity s : order) {
                    int cnt = counts.getOrDefault(s, 0);
                    if (cnt <= 0) continue;
                    double extent = -360.0 * cnt / total;
                    g2.setColor(colorFor(s));
                    g2.fill(new Arc2D.Double(rx, ry, ringSize, ringSize, startAngle, extent, Arc2D.PIE));
                    startAngle += extent;
                }
                // Inner cutout for donut look
                int inner = (int) (ringSize * 0.58);
                int ix = cx - inner / 2;
                int iy = cy - inner / 2;
                g2.setColor(BG_CARD);
                g2.fillOval(ix, iy, inner, inner);
            }

            // Center label inside donut
            int safeCount = counts.getOrDefault(Severity.NORMAL, 0);
            String centerTop = total == 0 ? "0" : (safeCount * 100 / Math.max(1, total)) + "%";
            String centerSub = total == 0 ? "NO DATA" : "SAFE RATE";

            g2.setFont(new Font("Segoe UI", Font.BOLD, 16));
            FontMetrics fm1 = g2.getFontMetrics();
            g2.setColor(latestScore >= 55 ? COL_RED_SAFE(latestScore) : COL_SAFE);
            g2.drawString(centerTop, cx - fm1.stringWidth(centerTop) / 2, cy + 2);

            g2.setFont(new Font("Consolas", Font.PLAIN, 9));
            FontMetrics fm2 = g2.getFontMetrics();
            g2.setColor(TEXT_MUTED);
            g2.drawString(centerSub, cx - fm2.stringWidth(centerSub) / 2, cy + 15);

            // Legend on right
            int lx = rx + ringSize + 18;
            int ly = 44;
            int step = Math.max(22, (h - 56) / 5);

            Severity[] legendOrder = {
                Severity.NORMAL, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL
            };
            String[] names = {"SAFE", "LOW", "MEDIUM", "HIGH", "CRITICAL"};

            for (int i = 0; i < legendOrder.length; i++) {
                Severity s = legendOrder[i];
                int cnt = counts.getOrDefault(s, 0);
                int pct = total == 0 ? 0 : (int) Math.round(cnt * 100.0 / total);

                g2.setColor(colorFor(s));
                g2.fillRoundRect(lx, ly - 9, 10, 10, 3, 3);

                g2.setFont(new Font("Segoe UI", Font.BOLD, 11));
                g2.setColor(TEXT_PRIMARY);
                g2.drawString(names[i], lx + 16, ly);

                String stat = cnt + " (" + pct + "%)";
                g2.setFont(new Font("Consolas", Font.PLAIN, 11));
                g2.setColor(TEXT_MUTED);
                int sw = g2.getFontMetrics().stringWidth(stat);
                g2.drawString(stat, Math.max(lx + 75, w - sw - 12), ly);

                ly += step;
            }
        } finally {
            g2.dispose();
        }
    }

    private static Color COL_RED_SAFE(int score) {
        return score >= 80 ? COL_CRITICAL : COL_HIGH;
    }

    private static Color colorFor(Severity s) {
        switch (s) {
            case CRITICAL: return COL_CRITICAL;
            case HIGH:     return COL_HIGH;
            case MEDIUM:   return COL_MEDIUM;
            case LOW:      return COL_LOW;
            default:       return COL_SAFE;
        }
    }
}
