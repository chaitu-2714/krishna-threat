package com.insiderthreat;

import javax.swing.*;
import javax.swing.border.*;
import javax.swing.table.*;
import java.awt.*;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;

/**
 * HuntDialog
 * ─────────────────────────────────────────────────────────────
 * The threat-hunting search bar.
 *
 * Detection is push (the engine tells you); hunting is pull (you
 * ask). The query language is deliberately small so it can be
 * typed in front of an examiner:
 *
 *   user=priya AND signal=USB AND score>70
 *   url contains mega.nz
 *   type=usb_copy AND after=2026-11-01
 *   band=CRITICAL AND user=arjun
 *
 * Results can be exported to CSV.
 * ─────────────────────────────────────────────────────────────
 */
public class HuntDialog {

    private static final Color BG     = new Color(0x0D, 0x0F, 0x17);
    private static final Color PANEL  = new Color(0x13, 0x17, 0x22);
    private static final Color TEXT   = new Color(0xE8, 0xEC, 0xFF);
    private static final Color MUTED  = new Color(0x7A, 0x85, 0xAA);
    private static final Color ACCENT = new Color(0x00, 0xA8, 0xFF);

    private static final DateTimeFormatter TAG = DateTimeFormatter.ofPattern("yyyyMMdd_HHmmss");

    public static void show(Component parent, HuntIndex hunt, String generatedBy) {
        DefaultTableModel model = new DefaultTableModel(
            new String[]{"Time", "Type", "User", "Band", "Score", "What", "Signals"}, 0) {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };
        JTable table = new JTable(model);
        table.setBackground(new Color(0x0A, 0x0C, 0x14));
        table.setForeground(TEXT);
        table.setRowHeight(23);
        table.getTableHeader().setBackground(new Color(0x17, 0x1C, 0x2E));
        table.getTableHeader().setForeground(ACCENT);
        table.setFont(new Font("Consolas", Font.PLAIN, 11));

        JTextField query = new JTextField("user=priya AND score>70");
        query.setBackground(new Color(0x0A, 0x0C, 0x14));
        query.setForeground(TEXT);
        query.setCaretColor(ACCENT);
        query.setFont(new Font("Consolas", Font.PLAIN, 12));
        query.setBorder(new CompoundBorder(
            new LineBorder(new Color(0x1E, 0x26, 0x3F), 1),
            new EmptyBorder(6, 8, 6, 8)));

        JButton run = new JButton("Search");
        JButton export = new JButton("Export CSV");
        JLabel status = new JLabel(" ");
        status.setForeground(MUTED);
        status.setFont(new Font("Segoe UI", Font.PLAIN, 11));

        final List<HuntIndex.Entry>[] last = new List[]{java.util.Collections.emptyList()};

        Runnable doSearch = () -> {
            List<HuntIndex.Entry> hits = hunt.search(query.getText(), 500);
            last[0] = hits;
            model.setRowCount(0);
            for (HuntIndex.Entry e : hits) {
                String what = e.file != null && !e.file.isEmpty() ? e.file
                            : (e.url != null && !e.url.isEmpty() ? e.url : e.window);
                model.addRow(new Object[]{
                    e.time, e.type, e.userKey(), e.band, e.score == 0 ? "" : e.score,
                    what, e.signals
                });
            }
            status.setText(hits.size() + " event(s) matched out of " + hunt.size() + " indexed");
        };

        run.addActionListener(e -> doSearch.run());
        query.addActionListener(e -> doSearch.run());

        export.addActionListener(e -> {
            try {
                File dir = new File("reports");
                dir.mkdirs();
                File f = new File(dir, "hunt_" + LocalDateTime.now().format(TAG) + ".csv");
                try (Writer w = new OutputStreamWriter(new FileOutputStream(f), StandardCharsets.UTF_8)) {
                    w.write("time,type,user,host,band,score,url,file,window,signals\n");
                    for (HuntIndex.Entry x : last[0]) {
                        w.write(csv(x.time) + "," + csv(x.type) + "," + csv(x.user) + ","
                              + csv(x.host) + "," + csv(x.band) + "," + x.score + ","
                              + csv(x.url) + "," + csv(x.file) + "," + csv(x.window) + ","
                              + csv(x.signals) + "\n");
                    }
                }
                status.setText("Exported " + f.getAbsolutePath());
            } catch (Exception ex) {
                status.setText("Export failed: " + ex.getMessage());
            }
        });

        JPanel top = new JPanel(new BorderLayout(6, 6));
        top.setBackground(BG);
        top.add(query, BorderLayout.CENTER);
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        buttons.setBackground(BG);
        buttons.add(run);
        buttons.add(export);
        top.add(buttons, BorderLayout.EAST);

        JLabel help = new JLabel("fields: user · host · type · signal · url · file · window · "
            + "band · score · after · before   (join with AND)");
        help.setForeground(MUTED);
        help.setFont(new Font("Segoe UI", Font.PLAIN, 10));

        JPanel north = new JPanel(new BorderLayout(0, 4));
        north.setBackground(BG);
        north.add(top, BorderLayout.NORTH);
        north.add(help, BorderLayout.SOUTH);

        JPanel root = new JPanel(new BorderLayout(0, 8));
        root.setBackground(BG);
        root.setBorder(new EmptyBorder(10, 10, 10, 10));
        root.add(north, BorderLayout.NORTH);

        JScrollPane scroll = new JScrollPane(table);
        scroll.setPreferredSize(new Dimension(900, 300));
        root.add(scroll, BorderLayout.CENTER);
        root.add(status, BorderLayout.SOUTH);

        doSearch.run();
        JOptionPane.showMessageDialog(parent, root,
            "Threat hunting — signed in as " + generatedBy, JOptionPane.PLAIN_MESSAGE);
    }

    private static String csv(String s) {
        if (s == null) return "";
        String v = s.replace("\n", " ");
        return v.contains(",") ? "\"" + v.replace("\"", "\"\"") + "\"" : v;
    }
}
