package com.insiderthreat;

import javax.swing.*;
import javax.swing.border.*;
import java.awt.*;

/**
 * LoginDialog
 * ─────────────────────────────────────────────────────────────
 * Startup authentication. The role comes from the account, not
 * from a dropdown, so a user cannot claim to be an administrator.
 *
 * Default accounts on a fresh install:
 *   admin / Admin@123
 *   priya / Priya@123
 *   arjun / Arjun@123
 * ─────────────────────────────────────────────────────────────
 */
public class LoginDialog {

    private static final Color BG      = new Color(0x0D, 0x0F, 0x17);
    private static final Color PANEL   = new Color(0x13, 0x17, 0x22);
    private static final Color TEXT    = new Color(0xE8, 0xEC, 0xFF);
    private static final Color MUTED   = new Color(0x7A, 0x85, 0xAA);
    private static final Color ACCENT  = new Color(0x00, 0xA8, 0xFF);
    private static final Color RED     = new Color(0xFF, 0x27, 0x27);

    /** Shows the modal login. Returns the authenticated account, or null. */
    public static AppUser show(Component parent, AuthManager auth) {
        JPanel panel = new JPanel(new GridBagLayout());
        panel.setBackground(PANEL);
        panel.setBorder(new EmptyBorder(22, 26, 22, 26));

        GridBagConstraints gc = new GridBagConstraints();
        gc.gridx = 0; gc.gridy = 0; gc.weightx = 1; gc.fill = GridBagConstraints.HORIZONTAL;
        gc.insets = new Insets(0, 0, 14, 0);

        JLabel title = new JLabel("Sign in");
        title.setFont(new Font("Segoe UI", Font.BOLD, 20));
        title.setForeground(TEXT);
        panel.add(title, gc);

        gc.gridy++;
        JLabel sub = new JLabel("Insider Threat Detection System");
        sub.setForeground(MUTED);
        panel.add(sub, gc);

        JTextField userField = new JTextField();
        JPasswordField passField = new JPasswordField();
        styleField(userField);
        styleField(passField);

        gc.gridy++; gc.insets = new Insets(6, 0, 4, 0);
        panel.add(fieldLabel("Username"), gc);
        gc.gridy++; gc.insets = new Insets(0, 0, 12, 0);
        panel.add(userField, gc);

        gc.gridy++; gc.insets = new Insets(0, 0, 4, 0);
        panel.add(fieldLabel("Password"), gc);
        gc.gridy++; gc.insets = new Insets(0, 0, 10, 0);
        panel.add(passField, gc);

        JLabel message = new JLabel(" ");
        message.setForeground(RED);
        message.setFont(new Font("Segoe UI", Font.PLAIN, 11));
        gc.gridy++; gc.insets = new Insets(0, 0, 10, 0);
        panel.add(message, gc);

        JLabel hint = new JLabel("<html><body style='width:280px;'>"
            + "<span style='color:#7A85AA;'>First run accounts — admin / Admin@123, "
            + "priya / Priya@123, arjun / Arjun@123. Change them after first login.</span>"
            + "</body></html>");
        hint.setFont(new Font("Segoe UI", Font.PLAIN, 10));
        gc.gridy++;
        panel.add(hint, gc);

        final AppUser[] result = {null};

        Object[] options = {"Sign in", "Exit"};
        while (true) {
            int choice = JOptionPane.showOptionDialog(
                parent, panel, "Insider Threat Detection — Authentication",
                JOptionPane.YES_NO_OPTION, JOptionPane.PLAIN_MESSAGE, null,
                options, options[0]);

            if (choice != 0) return null;

            String u = userField.getText();
            String p = new String(passField.getPassword());
            AppUser account = auth.login(u, p);
            if (account == null) {
                message.setText("Invalid username or password, or the account is disabled.");
                passField.setText("");
                continue;
            }
            result[0] = account;
            return result[0];
        }
    }

    /**
     * Re-authentication for a sensitive action (risk-based step-up).
     * Returns true when the password for the signed-in account is correct.
     */
    public static boolean reauthenticate(Component parent, AuthManager auth, String username) {
        JPanel panel = new JPanel(new GridBagLayout());
        panel.setBackground(PANEL);
        panel.setBorder(new EmptyBorder(16, 20, 16, 20));

        GridBagConstraints gc = new GridBagConstraints();
        gc.gridx = 0; gc.gridy = 0; gc.weightx = 1; gc.fill = GridBagConstraints.HORIZONTAL;
        gc.insets = new Insets(0, 0, 8, 0);

        JLabel title = new JLabel("Confirm your password");
        title.setFont(new Font("Segoe UI", Font.BOLD, 16));
        title.setForeground(TEXT);
        panel.add(title, gc);

        gc.gridy++;
        JLabel sub = new JLabel("Risk is elevated for " + username + " — re-authenticate to continue.");
        sub.setForeground(MUTED);
        sub.setFont(new Font("Segoe UI", Font.PLAIN, 11));
        panel.add(sub, gc);

        JPasswordField pass = new JPasswordField();
        styleField(pass);
        gc.gridy++; gc.insets = new Insets(6, 0, 0, 0);
        panel.add(pass, gc);

        int choice = JOptionPane.showConfirmDialog(parent, panel, "Step-up authentication",
            JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE);
        if (choice != JOptionPane.OK_OPTION) return false;
        return auth.login(username, new String(pass.getPassword())) != null;
    }

    private static void styleField(JTextField f) {
        f.setBackground(BG);
        f.setForeground(TEXT);
        f.setCaretColor(ACCENT);
        f.setBorder(new CompoundBorder(
            new LineBorder(new Color(0x1E, 0x26, 0x3F), 1),
            new EmptyBorder(6, 8, 6, 8)));
        f.setPreferredSize(new Dimension(280, 30));
    }

    private static JLabel fieldLabel(String text) {
        JLabel l = new JLabel(text);
        l.setForeground(MUTED);
        l.setFont(new Font("Segoe UI", Font.BOLD, 11));
        return l;
    }
}
