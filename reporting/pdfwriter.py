#!/usr/bin/env python3
# ==========================================================================
# pdfwriter.py  -  A tiny, dependency-free PDF generator (pure stdlib).
#
# APTR's reporting stays stdlib-only by design (see APTR/requirements.txt), so
# rather than pull in fpdf2/reportlab we emit valid PDF 1.4 directly: pages using
# the base-14 Helvetica fonts (no font embedding needed), word-wrapped paragraphs,
# headings, key/value lines, and simple multi-column tables with wrapping and
# automatic page breaks. Enough for a clean, portable client report; not a
# general-purpose layout engine.
#
# Text width is estimated from the Helvetica AFM average-width table below, so
# wrapping is close (not sub-pixel perfect) without shipping the full metrics.
#
#   doc = PDF(title="APTR Report")
#   doc.heading("Executive summary")
#   doc.paragraph("Some text …")
#   doc.table(["Sev", "Finding"], [["HIGH", "SQL injection"]], [60, 400])
#   doc.save("out.pdf")
# ==========================================================================
import datetime as _dt

# Per-character advance widths (1000-unit em) for Helvetica / Helvetica-Bold,
# coarse-averaged into buckets. Good enough for wrapping; keeps this file small.
_W_NARROW = set("iljtfI.,:;'|!()[]{} ")
_W_WIDE = set("mwMW@")


def _char_w(ch):
    if ch in _W_NARROW:
        return 0.30
    if ch in _W_WIDE:
        return 0.82
    if ch.isupper():
        return 0.68
    return 0.52


def _text_width(s, size):
    return sum(_char_w(c) for c in s) * size


def _esc(s):
    """Escape a string for a PDF literal ( ) string, and drop non-Latin-1."""
    out = []
    for ch in str(s):
        o = ord(ch)
        if ch in "()\\":
            out.append("\\" + ch)
        elif 32 <= o < 127 or 160 <= o <= 255:
            out.append(ch)
        else:
            out.append("?")   # base-14 Helvetica is Latin-1 only
    return "".join(out).encode("latin-1", "replace")


# --- Page geometry (US Letter, points) -----------------------------------
PAGE_W, PAGE_H = 612, 792
MARGIN = 54
CONTENT_W = PAGE_W - 2 * MARGIN

SEV_RGB = {
    "CRITICAL": (0.75, 0.08, 0.17), "HIGH": (0.91, 0.35, 0.05),
    "MEDIUM": (0.91, 0.54, 0.0), "LOW": (0.18, 0.62, 0.27),
    "INFO": (0.30, 0.43, 0.85),
}


class PDF:
    def __init__(self, title="Report", subtitle=""):
        self.title = title
        self.subtitle = subtitle
        self._pages = []        # each: list of content-stream byte fragments
        self._cur = None
        self.y = 0
        self._new_page()

    # ---- Page management ------------------------------------------------
    def _new_page(self):
        self._cur = []
        self._pages.append(self._cur)
        self.y = PAGE_H - MARGIN
        self._page_header()

    def _page_header(self):
        # Thin brand rule + running title at the very top of each page.
        self._rect(MARGIN, PAGE_H - 40, CONTENT_W, 2, (0.45, 0.09, 0.72))
        self._text(MARGIN, PAGE_H - 34, self.title, 8, gray=0.5)
        self.y = PAGE_H - 64

    def _ensure(self, need):
        if self.y - need < MARGIN + 20:
            self._new_page()

    # ---- Low-level content ops -----------------------------------------
    def _text(self, x, y, s, size, bold=False, rgb=None, gray=None):
        font = "F2" if bold else "F1"
        if rgb:
            col = "%.3f %.3f %.3f rg" % rgb
        elif gray is not None:
            col = "%.3f g" % gray
        else:
            col = "0 g"
        frag = b"BT /%s %d Tf %s %d %d Td (" % (font.encode(), size,
                                                col.encode(), int(x), int(y))
        frag += _esc(s)
        frag += b") Tj ET\n"
        self._cur.append(frag)

    def _rect(self, x, y, w, h, rgb):
        self._cur.append(b"%.3f %.3f %.3f rg %d %d %d %d re f 0 g\n" % (
            rgb[0], rgb[1], rgb[2], int(x), int(y), int(w), int(h)))

    def _wrap(self, s, size, width, bold=False):
        words, lines, cur = str(s).split(), [], ""
        for w in words:
            trial = (cur + " " + w).strip()
            if _text_width(trial, size) <= width or not cur:
                cur = trial
            else:
                lines.append(cur)
                cur = w
        if cur:
            lines.append(cur)
        return lines or [""]

    # ---- Public building blocks ----------------------------------------
    def title_block(self):
        self._ensure(90)
        self.y -= 20
        self._text(MARGIN, self.y, self.title, 22, bold=True)
        self.y -= 26
        if self.subtitle:
            self._text(MARGIN, self.y, self.subtitle, 12, gray=0.4)
            self.y -= 20
        stamp = _dt.datetime.now().strftime("Generated %Y-%m-%d %H:%M")
        self._text(MARGIN, self.y, stamp, 9, gray=0.5)
        self.y -= 24

    def heading(self, text, size=14):
        self._ensure(size + 16)
        self.y -= size + 6
        self._text(MARGIN, self.y, text, size, bold=True, rgb=(0.28, 0.06, 0.45))
        self.y -= 6
        self._rect(MARGIN, self.y, CONTENT_W, 0.8, (0.8, 0.8, 0.85))
        self.y -= 10

    def paragraph(self, text, size=10, gap=4):
        for line in self._wrap(text, size, CONTENT_W):
            self._ensure(size + gap)
            self.y -= size + gap
            self._text(MARGIN, self.y, line, size)

    def kv(self, key, value, size=10):
        self._ensure(size + 5)
        self.y -= size + 5
        self._text(MARGIN, self.y, key, size, bold=True)
        self._text(MARGIN + 140, self.y, str(value), size)

    def bullet(self, text, size=10):
        for i, line in enumerate(self._wrap(text, size, CONTENT_W - 14)):
            self._ensure(size + 4)
            self.y -= size + 4
            if i == 0:
                self._text(MARGIN + 2, self.y, "-", size, bold=True)
            self._text(MARGIN + 14, self.y, line, size)

    def table(self, headers, rows, widths, size=9, sev_col=None):
        """A simple table. `widths` are point widths (should sum <= CONTENT_W).
        `sev_col`, if set, colours that column's cell text by severity value."""
        pad = 4
        # Header row.
        self._ensure(size + 10)
        self.y -= size + 8
        self._rect(MARGIN, self.y - 3, CONTENT_W, size + 8, (0.93, 0.93, 0.96))
        x = MARGIN
        for h, w in zip(headers, widths):
            self._text(x + pad, self.y, h, size, bold=True, gray=0.2)
            x += w
        self.y -= 4
        # Body rows.
        for row in rows:
            cells = [self._wrap(str(c), size, w - 2 * pad)
                     for c, w in zip(row, widths)]
            rh = max(len(c) for c in cells) * (size + 2) + 4
            self._ensure(rh)
            top = self.y
            x = MARGIN
            for ci, (lines, w) in enumerate(zip(cells, widths)):
                rgb = None
                if sev_col is not None and ci == sev_col:
                    rgb = SEV_RGB.get(str(row[ci]).upper())
                yy = top
                for ln in lines:
                    yy -= size + 2
                    self._text(x + pad, yy, ln, size, rgb=rgb,
                               bold=(sev_col is not None and ci == sev_col))
                x += w
            self.y = top - rh
            self._rect(MARGIN, self.y + 2, CONTENT_W, 0.4, (0.85, 0.85, 0.88))

    def spacer(self, h=8):
        self._ensure(h)
        self.y -= h

    # ---- Serialisation --------------------------------------------------
    def _build(self):
        objs = []   # object bodies (bytes), 1-indexed on output

        def add(b):
            objs.append(b)
            return len(objs)

        font1 = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
        font2 = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
        resources = (b"<< /Font << /F1 %d 0 R /F2 %d 0 R >> >>" % (font1, font2))

        page_ids, content_ids = [], []
        for frags in self._pages:
            stream = b"".join(frags)
            cid = add(b"<< /Length %d >>\nstream\n%s\nendstream" % (len(stream), stream))
            content_ids.append(cid)
        pages_obj_id = len(objs) + len(self._pages) + 1  # forward ref
        for cid in content_ids:
            pid = add(
                b"<< /Type /Page /Parent %d 0 R /MediaBox [0 0 %d %d] "
                b"/Resources %s /Contents %d 0 R >>" % (
                    pages_obj_id, PAGE_W, PAGE_H, resources, cid))
            page_ids.append(pid)
        kids = b" ".join(b"%d 0 R" % pid for pid in page_ids)
        pages_id = add(b"<< /Type /Pages /Kids [%s] /Count %d >>" % (kids, len(page_ids)))
        assert pages_id == pages_obj_id, (pages_id, pages_obj_id)
        catalog_id = add(b"<< /Type /Catalog /Pages %d 0 R >>" % pages_id)

        # Assemble the file with a cross-reference table.
        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = [0] * (len(objs) + 1)
        for i, body in enumerate(objs, start=1):
            offsets[i] = len(out)
            out += b"%d 0 obj\n" % i + body + b"\nendobj\n"
        xref_pos = len(out)
        out += b"xref\n0 %d\n" % (len(objs) + 1)
        out += b"0000000000 65535 f \n"
        for i in range(1, len(objs) + 1):
            out += b"%010d 00000 n \n" % offsets[i]
        out += (b"trailer\n<< /Size %d /Root %d 0 R >>\nstartxref\n%d\n%%%%EOF\n"
                % (len(objs) + 1, catalog_id, xref_pos))
        return bytes(out)

    def to_bytes(self):
        return self._build()

    def save(self, path):
        with open(path, "wb") as fh:
            fh.write(self._build())
        return path
