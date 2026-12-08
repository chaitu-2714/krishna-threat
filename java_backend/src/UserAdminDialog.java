package com.insiderthreat;

import javax.swing.*;
import javax.swing.border.*;
import javax.swing.table.*;
import java.awt.*;
import java.util.ArrayList;
import java.util.List;

/**
 * UserAdminDialog
 * ─────────────────────────────────────────────────────────────
 * Administrator only. Creates accounts, sets the role, and grants
 * or revokes the access each user is allowed.
 *
 * Left  — the account list.
 * Right — the editor for the selected account (or a new one):
 *         username, full name, role, password and the grant list.
 * ─────────────────────────────────────────────────────────────
 */
public class UserAdminDialog {

    private static final Color BG     = new Color(0x0D, 0x0F, 0x17);
    private static final Color PANEL  = new Color(0x13, 0x17, 0x22);
    private static final Color TEXT   = new Color(0xE8, 0xEC, 0xFF);
    private static final Color MUTED  = new Color(0x7A, 0x85, 0xAA);
    private static final Color ACCENT = new Color(0x00, 0xA8, 0xFF);

    public static void show(Component parent, AuthManager auth, AppUser admin) {
        if (admin == null || !admin.isAdmin()) {
            JOptionPane.showMessageDialog(parent,
                "Only an administrator can manage accounts.",
                "Access denied", JOptionPane.WARNING_MESSAGE);
            return;
        }

        DefaultTableModel model = new DefaultTableModel(
            new String[]{"Username", "Full name", "Role", "Active", "Grants"}, 0) {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };
        JTable table = new JTable(model);
        table.setBackground(new Color(0x0A, 0x0C, 0x14));
        table.setForeground(TEXT);
        table.setRowHeight(24);
        table.getTableHeader().setBackground(new Color(0x17, 0x1C, 0x2E));
        table.getTableHeader().setForeground(ACCENT);
        table.setFont(new Font("Consolas", Font.PLAIN, 12));

        Runnable reload = () -> {
            model.setRowCount(0);
            for (AppUser u : auth.listUsers()) {
                model.addRow(new Object[]{
                    u.getUsername(), u.getFullName(), u.getRole(),
                    u.isActive() ? "yes" : "no", u.grantsCsv()
                });
            }
        };
        reload.run();

        JScrollPane tableScroll = new JScrollPane(table);
        tableScroll.setPreferredSize(new Dimension(560, 240));

        // ── Editor ──────────────────────────────────────────────
        JTextField usernameField = new JTextField();
        JTextField fullNameField = new JTextField();
        JComboBox<AppUser.Role> roleBox = new JComboBox<>(AppUser.Role.values());
        JPasswordField passwordField = new JPasswordField();
        JCheckBox[] grants = new JCheckBox[AccessResource.values().length];
        JPanel grantsPanel = new JPanel(new GridLayout(0, 1, 0, 2));
        grantsPanel.setBackground(PANEL);
        AccessResource[] resources = AccessResource.values();
        for (int i = 0; i < resources.length; i++) {
            grants[i] = new JCheckBox(resources[i].name() + " — " + resources[i].label());
            grants[i].setBackground(PANEL);
            grants[i].setForeground(TEXT);
            grants[i].setFont(new Font("Segoe UI", Font.PLAIN, 11));
            grantsPanel.add(grants[i]);
        }

        JPanel editor = new JPanel(new GridBagLayout());
        editor.setBackground(PANEL);
        editor.setBorder(new EmptyBorder(8, 10, 8, 10));
        GridBagConstraints gc = new GridBagConstraints();
        gc.gridx = 0; gc.gridy = 0; gc.weightx = 1; gc.fill = GridBagConstraints.HORIZONTAL;
        gc.insets = new Insets(2, 0, 2, 0);

        editor.add(label("Username (lowercase, no spaces)"), gc); gc.gridy++;
        editor.add(usernameField, gc); gc.gridy++;
        editor.add(label("Full name"), gc); gc.gridy++;
        editor.add(fullNameField, gc); gc.gridy++;
        editor.add(label("Role"), gc); gc.gridy++;
        editor.add(roleBox, gc); gc.gridy++;
        editor.add(label("Password (min 6 chars, leave blank to keep)"), gc); gc.gridy++;
        editor.add(passwordField, gc); gc.gridy++;
        editor.add(label("Access grants"), gc); gc.gridy++;
        editor.add(grantsPanel, gc);

        JButton newBtn      = new JButton("New");
        JButton saveBtn     = new JButton("Create / Save");
        JButton toggleBtn   = new JButton("Enable / Disable");
        JButton resetPwBtn  = new JButton("Reset password");

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 6));
        buttons.setBackground(PANEL);
        buttons.add(newBtn);
        buttons.add(saveBtn);
        buttons.add(toggleBtn);
        buttons.add(resetPwBtn);

        JPanel right = new JPanel(new BorderLayout());
        right.setBackground(PANEL);
        right.add(editor, BorderLayout.CENTER);
        right.add(buttons, BorderLayout.SOUTH);

        JPanel root = new JPanel(new BorderLayout(10, 0));
        root.setBackground(BG);
        root.setBorder(new EmptyBorder(10, 10, 10, 10));
        root.add(tableScroll, BorderLayout.CENTER);
        root.add(right, BorderLayout.EAST);

        final AppUser[] selected = {null};

        Runnable loadSelected = () -> {
            AppUser u = selected[0];
            if (u == null) return;
            usernameField.setText(u.getUsername());
            usernameField.setEditable(false);
            fullNameField.setText(u.getFullName());
            roleBox.setSelectedItem(u.getRole());
            passwordField.setText("");
            for (int i = 0; i < resources.length; i++) {
                grants[i].setSelected(u.has(resources[i]));
            }
        };

        table.getSelectionModel().addListSelectionListener(e -> {
            int row = table.getSelectedRow();
            if (row < 0) return;
            String name = String.valueOf(model.getValueAt(row, 0));
            selected[0] = auth.get(name);
            loadSelected.run();
        });

        newBtn.addActionListener(e -> {
            selected[0] = null;
            usernameField.setText("");
            usernameField.setEditable(true);
            fullNameField.setText("");
            roleBox.setSelectedItem(AppUser.Role.USER);
            passwordField.setText("");
            for (JCheckBox g : grants) g.setSelected(false);
            table.clearSelection();
        });

        saveBtn.addActionListener(e -> {
            try {
                String username = usernameField.getText().trim().toLowerCase();
                String fullName = fullNameField.getText().trim();
                AppUser.Role role = (AppUser.Role) roleBox.getSelectedItem();
                String password = new String(passwordField.getPassword());

                AppUser target = selected[0];
                if (target == null) {
                    target = auth.createUser(username, fullName, password, role, admin.getUsername());
                    selected[0] = target;
                    usernameField.setEditable(false);
                } else {
                    target.setFullName(fullName);
                    target.setRole(role);
                    if (!password.isEmpty()) auth.resetPassword(target, password);
                }
                for (int i = 0; i < resources.length; i++) {
                    if (grants[i].isSelected()) target.grant(resources[i]);
                    else                        target.revoke(resources[i]);
                }
                auth.update(target);
                passwordField.setText("");
                reload.run();
                JOptionPane.showMessageDialog(parent,
                    "Saved. " + target.getUsername() + " → role " + target.getRole()
                    + ", grants: " + (target.grantsCsv().isEmpty() ? "none" : target.grantsCsv()),
                    "Account saved", JOptionPane.INFORMATION_MESSAGE);
            } catch (IllegalArgumentException ex) {
                JOptionPane.showMessageDialog(parent, ex.getMessage(),
                    "Cannot save", JOptionPane.WARNING_MESSAGE);
            }
        });

        toggleBtn.addActionListener(e -> {
            if (selected[0] == null) return;
            AppUser u = selected[0];
            if ("admin".equals(u.getUsername())) {
                JOptionPane.showMessageDialog(parent, "The default administrator cannot be disabled.",
                    "Not allowed", JOptionPane.WARNING_MESSAGE);
                return;
            }
            auth.setActive(u, !u.isActive());
            reload.run();
        });

        resetPwBtn.addActionListener(e -> {
            if (selected[0] == null) return;
            String pw = new String(passwordField.getPassword());
            try {
                auth.resetPassword(selected[0], pw);
                passwordField.setText("");
                JOptionPane.showMessageDialog(parent, "Password updated.",
                    "Done", JOptionPane.INFORMATION_MESSAGE);
            } catch (IllegalArgumentException ex) {
                JOptionPane.showMessageDialog(parent, ex.getMessage(),
                    "Cannot reset", JOptionPane.WARNING_MESSAGE);
            }
        });

        JOptionPane.showMessageDialog(parent, root,
            "User management — " + admin.getUsername(), JOptionPane.PLAIN_MESSAGE);
    }

    private static JLabel label(String text) {
        JLabel l = new JLabel(text);
        l.setForeground(MUTED);
        l.setFont(new Font("Segoe UI", Font.BOLD, 10));
        return l;
    }
}
