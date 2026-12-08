package com.insiderthreat;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * SimplePdf
 * ─────────────────────────────────────────────────────────────
 * A small, dependency-free PDF writer: enough to produce a clean
 * multi-page text report (headings, key/value rows, rules, wrapped
 * paragraphs) using the built-in Helvetica fonts.
 *
 * Why hand-rolled: the project ships only Gson and the MySQL
 * driver, and a case report must not add a 5 MB PDF library to a
 * college submission. The output is a valid PDF 1.4 file that opens
 * in any viewer and prints on A4.
 *
 * Usage:
 *   SimplePdf pdf = new SimplePdf();
 *   pdf.heading("Case report");
 *   pdf.kv("User", "priya");
 *   pdf.para("long text that wraps automatically …");
 *   pdf.save(new File("report.pdf"));
 * ─────────────────────────────────────────────────────────────
 */
public class SimplePdf {

    private static final float PAGE_W = 595f;   // A4 in points
    private static final float PAGE_H = 842f;
    private static final float MARGIN = 44f;

    // navy, red, grey, black
    private static final float[] NAVY  = {0.07f, 0.19f, 0.31f};
    private static final float[] RED   = {0.70f, 0.15f, 0.12f};
    private static final float[] GREY  = {0.42f, 0.45f, 0.50f};
    private static final float[] BLACK = {0.11f, 0.11f, 0.11f};

    /** One drawn line of text. */
    private static class Line {
        final String text;
        final float  size;
        final boolean bold;
        final float[] color;
        final float  indent;

        Line(String text, float size, boolean bold, float[] color, float indent) {
            this.text = text; this.size = size; this.bold = bold;
            this.color = color; this.indent = indent;
        }
    }

    private final List<List<Line>> pages = new ArrayList<>();
    private List<Line> current = new ArrayList<>();
    private float cursorY = PAGE_H - MARGIN;

    public SimplePdf() { pages.add(current); }

    // ──────────────────────────────────────────────────────────────
    // Content API
    // ──────────────────────────────────────────────────────────────

    public void heading(String text) {
        ensureSpace(26);
        current.add(new Line(text, 17f, true, NAVY, 0));
        cursorY -= 22;
        rule();
    }

    public void subheading(String text) {
        ensureSpace(40);
        current.add(new Line("", 8f, false, BLACK, 0));   // real vertical gap
        cursorY -= 14;
        current.add(new Line(text, 11.5f, true, NAVY, 0));
        cursorY -= 17;
    }

    public void kv(String key, String value) {
        String head = pad(key + ":", 20);
        java.util.List<String> lines = wrap(value, 10f, head.length());
        ensureSpace(14);
        current.add(new Line(head + lines.get(0), 9.8f, false, BLACK, 0));
        cursorY -= 13;
        for (int i = 1; i < lines.size(); i++) {
            ensureSpace(14);
            current.add(new Line(indent(head.length()) + lines.get(i), 9.8f, false, BLACK, 0));
            cursorY -= 13;
        }
    }

    public void para(String text) {
        for (String line : wrap(text, 9.8f, 0)) {
            ensureSpace(14);
            current.add(new Line(line, 9.8f, false, BLACK, 0));
            cursorY -= 13;
        }
        cursorY -= 4;
    }

    public void small(String text) {
        for (String line : wrap(text, 8.5f, 0)) {
            ensureSpace(12);
            current.add(new Line(line, 8.5f, false, GREY, 0));
            cursorY -= 11;
        }
    }

    /** A monospaced-ish row used for signal tables. */
    public void row(String left, String points, String detail, boolean critical) {
        String head = pad(left, 26) + pad(points, 5);
        List<String> detailLines = wrap(detail, 9f, head.length() + 2);
        ensureSpace(13);
        current.add(new Line(head + detailLines.get(0), 9f, false,
                             critical ? RED : BLACK, 0));
        cursorY -= 12;
        for (int i = 1; i < detailLines.size(); i++) {
            ensureSpace(13);
            current.add(new Line(indent(head.length() + 2) + detailLines.get(i), 9f, false,
                                 critical ? RED : BLACK, 0));
            cursorY -= 12;
        }
    }

    public void rule() {
        ensureSpace(10);
        current.add(new Line("____________________________________________________________"
            + "________________________________________", 8f, false, GREY, 0));
        cursorY -= 12;
    }

    public void spacer(float pts) {
        if (pts > 1) {
            current.add(new Line("", pts, false, BLACK, 0));   // advances y when rendered
        }
        cursorY -= pts;
    }

    public void pageBreak() {
        current = new ArrayList<>();
        pages.add(current);
        cursorY = PAGE_H - MARGIN;
    }

    // ──────────────────────────────────────────────────────────────
    // Layout helpers
    // ──────────────────────────────────────────────────────────────

    private void ensureSpace(float needed) {
        if (cursorY - needed < MARGIN) {
            pageBreak();
        }
    }

    private static String pad(String s, int width) {
        if (s == null) s = "";
        if (s.length() >= width) return s.substring(0, width) + " ";
        StringBuilder sb = new StringBuilder(s);
        while (sb.length() < width) sb.append(' ');
        return sb.toString();
    }

    private static String indent(int n) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < n; i++) sb.append(' ');
        return sb.toString();
    }

    /** Rough word wrap using the average Helvetica character width. */
    private List<String> wrap(String text, float size, int startCol) {
        List<String> out = new ArrayList<>();
        if (text == null || text.isEmpty()) { out.add(""); return out; }

        float usable = PAGE_W - 2 * MARGIN;
        int maxCols = (int) (usable / (size * 0.50f));
        maxCols = Math.max(20, maxCols - startCol);

        String remaining = text.replace("\r", "");
        for (String paragraph : remaining.split("\n")) {
            if (paragraph.isEmpty()) { out.add(""); continue; }
            String[] words = paragraph.split(" ");
            StringBuilder line = new StringBuilder();
            for (String w : words) {
                if (line.length() == 0) {
                    line.append(w);
                } else if (line.length() + 1 + w.length() <= maxCols) {
                    line.append(' ').append(w);
                } else {
                    out.add(line.toString());
                    line.setLength(0);
                    line.append(w);
                }
            }
            if (line.length() > 0) out.add(line.toString());
        }
        return out;
    }

    // ──────────────────────────────────────────────────────────────
    // PDF serialisation
    // ──────────────────────────────────────────────────────────────

    public void save(File file) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        List<Integer> offsets = new ArrayList<>();

        // Object plan:
        // 1 catalog, 2 pages, then per page: page obj, content obj,
        // finally the two font objects.
        int pageCount = pages.size();
        int firstPageObj = 3;
        int fontsStart = firstPageObj + pageCount * 2;
        int fontRegular = fontsStart;
        int fontBold = fontsStart + 1;
        int objectCount = fontsStart + 1;

        write(out, "%PDF-1.4\n");

        offsets.add(out.size());   // obj 1
        write(out, "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");

        offsets.add(out.size());   // obj 2
        StringBuilder kids = new StringBuilder();
        for (int i = 0; i < pageCount; i++) kids.append(firstPageObj + i * 2).append(" 0 R ");
        write(out, "2 0 obj\n<< /Type /Pages /Kids [" + kids.toString().trim()
                 + "] /Count " + pageCount + " >>\nendobj\n");

        for (int i = 0; i < pageCount; i++) {
            int pageObj = firstPageObj + i * 2;
            int contentObj = pageObj + 1;

            offsets.add(out.size());
            write(out, pageObj + " 0 obj\n<< /Type /Page /Parent 2 0 R "
                     + "/MediaBox [0 0 " + (int) PAGE_W + " " + (int) PAGE_H + "] "
                     + "/Resources << /Font << /F1 " + fontRegular + " 0 R /F2 "
                     + fontBold + " 0 R >> >> /Contents " + contentObj + " 0 R >>\nendobj\n");

            byte[] content = renderPage(pages.get(i));
            offsets.add(out.size());
            write(out, contentObj + " 0 obj\n<< /Length " + content.length
                     + " >>\nstream\n");
            out.write(content);
            write(out, "\nendstream\nendobj\n");
        }

        offsets.add(out.size());
        write(out, fontRegular + " 0 obj\n<< /Type /Font /Subtype /Type1 "
                 + "/BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n");

        offsets.add(out.size());
        write(out, fontBold + " 0 obj\n<< /Type /Font /Subtype /Type1 "
                 + "/BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>\nendobj\n");

        int xrefPos = out.size();
        StringBuilder xref = new StringBuilder();
        xref.append("xref\n0 ").append(objectCount + 1).append("\n");
        xref.append("0000000000 65535 f \n");
        for (int i = 0; i < objectCount; i++) {
            xref.append(String.format("%010d 00000 n \n", offsets.get(i)));
        }
        write(out, xref.toString());
        write(out, "trailer\n<< /Size " + (objectCount + 1) + " /Root 1 0 R >>\nstartxref\n"
                 + xrefPos + "\n%%EOF\n");

        try (FileOutputStream fos = new FileOutputStream(file)) {
            out.writeTo(fos);
        }
    }

    private byte[] renderPage(List<Line> lines) {
        StringBuilder sb = new StringBuilder();
        float y = PAGE_H - MARGIN;
        for (Line l : lines) {
            float[] c = l.color == null ? BLACK : l.color;
            sb.append(String.format(java.util.Locale.US, "%.3f %.3f %.3f rg\n", c[0], c[1], c[2]));
            sb.append("BT /").append(l.bold ? "F2" : "F1").append(' ')
              .append(String.format(java.util.Locale.US, "%.1f", l.size)).append(" Tf ")
              .append(String.format(java.util.Locale.US, "%.1f", MARGIN + l.indent)).append(' ')
              .append(String.format(java.util.Locale.US, "%.1f", y)).append(" Td (")
              .append(escape(l.text)).append(") Tj ET\n");
            y -= l.size + 3.2f;
        }
        return sb.toString().getBytes(StandardCharsets.ISO_8859_1);
    }

    private static String escape(String s) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (ch == '(' || ch == ')' || ch == '\\') sb.append('\\').append(ch);
            else if (ch == '\u2014') sb.append('-');
            else if (ch == '\u2265') sb.append(">=");
            else if (ch == '\u2192') sb.append("->");
            else if (ch > 255) sb.append('?');
            else sb.append(ch);
        }
        return sb.toString();
    }

    private static void write(ByteArrayOutputStream out, String s) throws IOException {
        out.write(s.getBytes(StandardCharsets.ISO_8859_1));
    }
}
