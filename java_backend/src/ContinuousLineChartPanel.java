package com.insiderthreat;

import javax.swing.*;
import java.awt.*;
import java.awt.geom.GeneralPath;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;

/**
 * ContinuousLineChartPanel
 * ─────────────────────────────────────────────────────────────
 * Real-time continuous monitoring line chart (0–100 risk score)
 * with severity threshold guides and gradient fill.
 */
public class ContinuousLineChartPanel extends JPanel {

    private static final Color BG_CARD      = new Color(0x0E, 0x12, 0x1D);
    private static final Color GRID_COLOR   = new Color(0x1E, 0x26, 0x3F);
    private static final Color TEXT_PRIMARY = new Color(0xE8, 0xEC, 0xFF);
    private static final Color TEXT_MUTED   = new Color(0x7A, 0x85, 0xAA);
    private static final Color SAFE_GREEN   = new Color(0x00, 0xFF, 0x9C);
    private static final Color WARN_YELLOW  = new Color(0xFF, 0xD1, 0x66);
    private static final Color HIGH_ORANGE  = new Color(0xFF, 0x8C, 0x00);
    private static final Color CRIT_RED     = new Color(0xFF, 0x27, 0x27);
    private static final Color LINE_BLUE    = new Color(0x00, 0xA8, 0xFF);

    private static final int MAX_POINTS = 60;

    public static class Sample {
        public final int score;
        public final String time;
        public final String label;

        public Sample(int score, String time, String label) {
            this.score = Math.max(0, Math.min(100, score));
            this.time  = time == null ? "" : time;
            this.label = label == null ? "" : label;
        }
    }

    private final Deque<Sample> samples = new ArrayDeque<>();

    public ContinuousLineChartPanel() {
        setBackground(BG_CARD);
        setOpaque(true);
        setPreferredSize(new Dimension(560, 210));
        setMinimumSize(new Dimension(320, 175));
        setBorder(BorderFactory.createLineBorder(GRID_COLOR, 1));
    }

    public synchronized void addSample(int score, String time, String label) {
        if (samples.size() >= MAX_POINTS) {
            samples.pollFirst();
        }
        samples.addLast(new Sample(score, time, label));
        repaint();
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
            int padL = 44, padR = 16, padT = 34, padB = 26;
            int plotW = Math.max(20, w - padL - padR);
            int plotH = Math.max(20, h - padT - padB);

            // Title & live badge
            g2.setFont(new Font("Segoe UI", Font.BOLD, 12));
            g2.setColor(TEXT_PRIMARY);
            g2.drawString("Continuous Monitoring — Live Risk Timeline", 12, 20);

            Sample latest = samples.peekLast();
            int curScore = latest == null ? 0 : latest.score;
            Color curColor = colorForScore(curScore);
            String badge = latest == null
                ? "AWAITING TELEMETRY"
                : (curScore == 0 ? "SAFE (0/100)" : Severity.fromScore(curScore).label() + " (" + curScore + "/100)");
            g2.setFont(new Font("Consolas", Font.BOLD, 11));
            FontMetrics bfm = g2.getFontMetrics();
            int bw = bfm.stringWidth(badge) + 14;
            g2.setColor(new Color(curColor.getRed(), curColor.getGreen(), curColor.getBlue(), 36));
            g2.fillRoundRect(w - bw - 12, 7, bw, 19, 8, 8);
            g2.setColor(curColor);
            g2.drawRoundRect(w - bw - 12, 7, bw, 19, 8, 8);
            g2.drawString(badge, w - bw - 5, 20);

            // Horizontal grid + threshold markers (0, 30, 55, 80, 100)
            int[] levels = {0, 30, 55, 80, 100};
            Stroke solid = new BasicStroke(1f);
            Stroke dashed = new BasicStroke(1f, BasicStroke.CAP_BUTT, BasicStroke.JOIN_BEVEL,
                0, new float[]{4f, 4f}, 0);

            g2.setFont(new Font("Consolas", Font.PLAIN, 10));
            for (int lv : levels) {
                int y = padT + plotH - (int) Math.round((lv / 100.0) * plotH);
                if (lv == 30 || lv == 55 || lv == 80) {
                    g2.setStroke(dashed);
                    g2.setColor(lv == 80 ? new Color(0x55, 0x18, 0x18)
                                : lv == 55 ? new Color(0x4A, 0x2F, 0x0A)
                                           : new Color(0x3E, 0x36, 0x10));
                } else {
                    g2.setStroke(solid);
                    g2.setColor(GRID_COLOR);
                }
                g2.drawLine(padL, y, padL + plotW, y);
                g2.setColor(TEXT_MUTED);
                g2.drawString(String.valueOf(lv), 10, y + 4);
            }

            if (samples.isEmpty()) {
                g2.setFont(new Font("Segoe UI", Font.PLAIN, 12));
                g2.setColor(TEXT_MUTED);
                String emptyMsg = "Listening for continuous laptop activity...";
                int sw = g2.getFontMetrics().stringWidth(emptyMsg);
                g2.drawString(emptyMsg, padL + (plotW - sw) / 2, padT + plotH / 2);
                return;
            }

            List<Sample> list = new ArrayList<>(samples);
            int n = list.size();
            int[] xs = new int[n];
            int[] ys = new int[n];

            for (int i = 0; i < n; i++) {
                double fracX = n == 1 ? 1.0 : (double) i / (MAX_POINTS - 1);
                if (n < MAX_POINTS && n > 1) {
                    fracX = (double) i / (n - 1);
                }
                xs[i] = padL + (int) Math.round(fracX * plotW);
                ys[i] = padT + plotH - (int) Math.round((list.get(i).score / 100.0) * plotH);
            }

            // Fill gradient under curve
            if (n >= 2) {
                GeneralPath area = new GeneralPath();
                area.moveTo(xs[0], padT + plotH);
                for (int i = 0; i < n; i++) {
                    area.lineTo(xs[i], ys[i]);
                }
                area.lineTo(xs[n - 1], padT + plotH);
                area.closePath();

                GradientPaint gp = new GradientPaint(
                    0, padT, new Color(curColor.getRed(), curColor.getGreen(), curColor.getBlue(), 80),
                    0, padT + plotH, new Color(0x00, 0xA8, 0xFF, 8)
                );
                g2.setPaint(gp);
                g2.fill(area);

                // Line
                g2.setStroke(new BasicStroke(2.2f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                g2.setColor(curScore > 0 ? curColor : LINE_BLUE);
                for (int i = 1; i < n; i++) {
                    g2.drawLine(xs[i - 1], ys[i - 1], xs[i], ys[i]);
                }
            }

            // Points
            for (int i = 0; i < n; i++) {
                Color pc = colorForScore(list.get(i).score);
                int r = (i == n - 1) ? 4 : 2;
                g2.setColor(pc);
                g2.fillOval(xs[i] - r, ys[i] - r, r * 2 + 1, r * 2 + 1);
            }

            // X-axis first and latest timestamps
            g2.setFont(new Font("Consolas", Font.PLAIN, 10));
            g2.setColor(TEXT_MUTED);
            String t0 = trimSec(list.get(0).time);
            String t1 = trimSec(list.get(n - 1).time);
            g2.drawString(t0, padL, h - 8);
            int t1w = g2.getFontMetrics().stringWidth(t1);
            g2.drawString(t1, padL + plotW - t1w, h - 8);

        } finally {
            g2.dispose();
        }
    }

    private static String trimSec(String t) {
        if (t == null) return "";
        return t.length() >= 8 ? t.substring(0, 8) : t;
    }

    private static Color colorForScore(int score) {
        if (score <= 0)  return SAFE_GREEN;
        if (score < 30)  return SAFE_GREEN;
        if (score < 55)  return WARN_YELLOW;
        if (score < 80)  return HIGH_ORANGE;
        return CRIT_RED;
    }
}
