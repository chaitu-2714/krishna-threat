package com.insiderthreat;

import javax.swing.*;
import javax.swing.border.*;
import javax.swing.table.*;
import java.awt.*;
import java.util.List;

/**
 * ResponseDialog
 * ─────────────────────────────────────────────────────────────
 * The administrator's containment queue.
 *
 * The playbook proposes; a human decides. Approving an action
 * applies it immediately through AuthManager (revoke a grant,
 * disable an account) or arms a forced re-authentication. Rejecting
 * keeps the proposal on record, which is what an audit trail needs.
 * ─────────────────────────────────────────────────────────────
 */
public class ResponseDialog {

    private static final Color BG     = new Color(0x0D, 0x0F, 0x17);
    private static final Color TEXT   = new Color(0xE8, 0xEC, 0xFF);
    private static final Color MUTED  = new Color(0x7A, 0x85, 0xAA);
    private static final Color ACCENT = new Color(0x00, 0xA8, 0xFF);

    public static void show(Component parent, ResponsePlaybook playbook,
                            AuthManager auth, AppUser admin, Runnable stepUp) {
        DefaultTableModel model = new DefaultTableModel(
            new String[]{"Time", "User", "Proposed action", "Why", "State"}, 0) {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };
        JTable table = new JTable(model);
        table.setBackground(new Color(0x0A, 0x0C, 0x14));
        table.setForeground(TEXT);
        table.setRowHeight(24);
        table.getTableHeader().setBackground(new Color(0x17, 0x1C, 0x2E));
        table.getTableHeader().setForeground(ACCENT);
        table.setFont(new Font("Consolas", Font.PLAIN, 11));

        final List<ResponsePlaybook.Action>[] rows = new List[]{java.util.Collections.emptyList()};

        Runnable reload = () -> {
            rows[0] = playbook.all();
            model.setRowCount(0);
            for (ResponsePlaybook.Action a : rows[0]) {
                model.addRow(new Object[]{
                    a.time, a.username, ResponsePlaybook.describe(a), a.reason, a.state
                });
            }
        };
        reload.run();

        JButton approve = new JButton("Approve and apply");
        JButton reject  = new JButton("Reject");
        JLabel status = new JLabel(playbook.pendingCount() + " action(s) awaiting a decision");
        status.setForeground(MUTED);
        status.setFont(new Font("Segoe UI", Font.PLAIN, 11));

        approve.addActionListener(e -> {
            int row = table.getSelectedRow();
            if (row < 0 || row >= rows[0].size()) return;
            ResponsePlaybook.Action a = rows[0].get(row);
            if (!"PENDING".equals(a.state)) {
                status.setText("That action was already decided.");
                return;
            }
            if (stepUp != null) stepUp.run();      // re-authentication before enforcement

            boolean ok = playbook.approve(a, auth, admin.getUsername());
            status.setText(ok
                ? "Applied: " + ResponsePlaybook.describe(a) + " for " + a.username
                : "Could not apply (the grant may already be revoked).");
            reload.run();
        });

        reject.addActionListener(e -> {
            int row = table.getSelectedRow();
            if (row < 0 || row >= rows[0].size()) return;
            ResponsePlaybook.Action a = rows[0].get(row);
            if (!"PENDING".equals(a.state)) return;
            playbook.reject(a, admin.getUsername());
            status.setText("Rejected: " + ResponsePlaybook.describe(a));
            reload.run();
        });

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 6));
        buttons.setBackground(BG);
        buttons.add(approve);
        buttons.add(reject);
        buttons.add(status);

        JScrollPane scroll = new JScrollPane(table);
        scroll.setPreferredSize(new Dimension(880, 260));

        JPanel root = new JPanel(new BorderLayout(0, 8));
        root.setBackground(BG);
        root.setBorder(new EmptyBorder(10, 10, 10, 10));
        root.add(scroll, BorderLayout.CENTER);
        root.add(buttons, BorderLayout.SOUTH);

        JOptionPane.showMessageDialog(parent, root,
            "Automatic response — approval queue", JOptionPane.PLAIN_MESSAGE);
    }
}
