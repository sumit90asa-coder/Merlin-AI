from __future__ import annotations

import math
from pathlib import Path

from fpdf import FPDF, XPos, YPos

from backend.schemas import AnalysisReport, VoiceAnalysisReport

_DARK = (17, 17, 17)
_INK = (20, 20, 20)
_MUTED = (92, 92, 92)
_BORDER = (220, 218, 212)
_SURFACE = (247, 246, 242)
_WHITE = (255, 255, 255)
_HIGH = (200, 32, 44)
_HIGH_TEXT = (145, 20, 30)
_HIGH_BG = (254, 236, 236)
_MED = (186, 108, 6)
_MED_TEXT = (128, 72, 4)
_MED_BG = (255, 248, 224)
_SAFE = (14, 134, 88)
_SAFE_BG = (232, 250, 242)

_UNICODE_REPLACEMENTS = str.maketrans({
    "\u2014": "-",
    "\u2013": "-",
    "\u2018": "'",
    "\u2019": "'",
    "\u201c": '"',
    "\u201d": '"',
    "\u2022": "|",
    "\u2026": "...",
    "\u00a0": " ",
})

_SANS_PATHS = {
    "regular": Path("C:/Windows/Fonts/calibri.ttf"),
    "bold": Path("C:/Windows/Fonts/calibrib.ttf"),
    "italic": Path("C:/Windows/Fonts/calibrii.ttf"),
}
_DISPLAY_BOLD = Path("C:/Windows/Fonts/segoeuib.ttf")
_MONO_PATHS = {
    "regular": Path("C:/Windows/Fonts/consola.ttf"),
    "bold": Path("C:/Windows/Fonts/consolab.ttf"),
}

_MAX_ISSUES = 5


def _ellipsize(text: str, max_len: int) -> str:
    if len(text) <= max_len:
        return text
    cut = text[: max_len - 3]
    return (cut.rsplit(" ", 1)[0] if " " in cut else cut) + "..."


def _clean(text: str, unicode_ok: bool) -> str:
    s = (text or "").replace("\r", " ").replace("\n", " ").strip()
    if unicode_ok:
        return s
    return s.translate(_UNICODE_REPLACEMENTS).encode("latin-1", "replace").decode("latin-1")


def _status_color(status: str) -> tuple[tuple[int, int, int], tuple[int, int, int], tuple[int, int, int]]:
    s = (status or "").lower()
    if s in ("error", "fail", "critical", "high", "alert", "problem"):
        return _HIGH, _HIGH_BG, _HIGH_TEXT
    if s in ("warning", "warn", "medium", "softfail", "caution", "check"):
        return _MED, _MED_BG, _MED_TEXT
    if s in ("pass", "ok", "safe"):
        return _SAFE, _SAFE_BG, (10, 96, 62)
    return (85, 85, 92), _SURFACE, _INK


def _plain_title(raw: str) -> str:
    return (
        raw.replace("Punycode / IDN Confusable Hostname", "Fake lookalike web address")
        .replace("Anchor Text vs. Destination Mismatch", "Link text hides a different website")
        .replace("Redirect Wrapper Parameter Detected", "Link redirects to another website")
        .replace("Display-Name Spoofing", "Fake sender name")
        .replace("Sender Domain Brand Impersonation", "Fake sender website domain")
        .replace("Brand Impersonation", "Fake lookalike website")
        .replace("From vs. Return-Path Domain Mismatch", "Return address does not match sender")
        .replace("From vs. Reply-To Domain Mismatch", "Reply address goes somewhere else")
        .replace("Magic-Byte vs. Extension Mismatch", "File type disguised as something else")
        .replace("Double-Extension Attachment", "Disguised double file ending")
        .replace("HTML Smuggling / Script Lure", "Hidden script or fake login inside file")
        .replace("Prompt-Injection Directive Detected in Email Text", "Hidden text tried to trick the check")
        .replace("DistilBERT Neural Phishing Classifier Alert", "AI flagged suspicious wording")
        .replace("Psychological Cue: ", "Pressure tactic: ")
        .replace("Missing SMTP Transport Headers", "Email headers are missing")
    )


class _MerlinPDF(FPDF):
    def __init__(self, inv_id: str, generated_at: str) -> None:
        super().__init__(orientation="P", unit="mm", format="A4")
        self.inv_id = inv_id
        self.generated_at = generated_at
        self.set_margins(13, 12, 13)
        self.set_auto_page_break(auto=True, margin=13)
        self.alias_nb_pages()

        self.sans = "Helvetica"
        self.sans_unicode = False
        if all(p.exists() for p in _SANS_PATHS.values()):
            try:
                self.add_font("MerlinBody", "", str(_SANS_PATHS["regular"]))
                self.add_font("MerlinBody", "B", str(_SANS_PATHS["bold"]))
                self.add_font("MerlinBody", "I", str(_SANS_PATHS["italic"]))
                self.sans = "MerlinBody"
                self.sans_unicode = True
            except Exception:
                self.sans = "Helvetica"
                self.sans_unicode = False

        self.display = self.sans
        if _DISPLAY_BOLD.exists():
            try:
                self.add_font("MerlinDisplay", "B", str(_DISPLAY_BOLD))
                self.display = "MerlinDisplay"
            except Exception:
                self.display = self.sans

        self.mono = "Courier"
        self.mono_unicode = False
        if all(p.exists() for p in _MONO_PATHS.values()):
            try:
                self.add_font("MerlinMono", "", str(_MONO_PATHS["regular"]))
                self.add_font("MerlinMono", "B", str(_MONO_PATHS["bold"]))
                self.mono = "MerlinMono"
                self.mono_unicode = True
            except Exception:
                self.mono = "Courier"
                self.mono_unicode = False

    def t(self, text: str) -> str:
        return _clean(text, self.sans_unicode)

    def m(self, text: str) -> str:
        return _clean(text, self.mono_unicode)

    def header(self) -> None:
        if self.page_no() == 1:
            return
        self.set_fill_color(*_DARK)
        self.rect(0, 0, 210, 10, style="F")
        self.set_text_color(245, 245, 245)
        self.set_font(self.display, "B", 8.5)
        self.set_xy(13, 2.4)
        self.cell(95, 5, self.t("MERLIN-AI  |  EMAIL SAFETY REPORT"))
        self.set_text_color(185, 185, 185)
        self.set_font(self.mono, "", 8.0)
        self.cell(89, 5, self.m(self.inv_id), align="R")
        self.set_y(14.5)

    def footer(self) -> None:
        self.set_y(-10.5)
        self.set_draw_color(*_BORDER)
        self.line(13, self.get_y() - 1.2, 197, self.get_y() - 1.2)
        self.set_font(self.sans, "", 8.2)
        self.set_text_color(*_MUTED)
        self.set_x(13)
        self.cell(132, 4.8, self.t(f"Merlin-AI Email Safety Report  |  {self.inv_id}  |  {self.generated_at} UTC"))
        self.cell(52, 4.8, self.t(f"Page {self.page_no()} of {{nb}}"), align="R")

    def ensure_space(self, needed_mm: float) -> None:
        if self.get_y() + needed_mm > self.h - 14.5:
            self.add_page()

    def section_heading(self, title: str, right_note: str = "") -> None:
        self.ensure_space(15)
        y = self.get_y() + 1.5
        self.set_xy(13, y)
        self.set_font(self.display, "B", 11.5)
        self.set_text_color(*_INK)
        self.cell(124, 5.2, self.t(title))
        if right_note:
            self.set_font(self.sans, "B", 8.2)
            self.set_text_color(*_MUTED)
            self.cell(60, 5.2, self.t(right_note), align="R")
        self.set_draw_color(*_DARK)
        self.set_line_width(0.5)
        self.line(13, y + 6.2, 197, y + 6.2)
        self.set_line_width(0.2)
        self.set_y(y + 8.2)

    def draw_brand_mark(self, cx: float, cy: float, r: float) -> None:
        outer = [(cx + r * math.cos(math.radians(60 * i - 90)), cy + r * math.sin(math.radians(60 * i - 90))) for i in range(6)]
        inner = [(cx + r * 0.52 * math.cos(math.radians(60 * i - 90)), cy + r * 0.52 * math.sin(math.radians(60 * i - 90))) for i in range(6)]
        self.set_draw_color(255, 255, 255)
        self.set_line_width(0.55)
        self.polygon(outer, style="D")
        self.set_fill_color(255, 255, 255)
        self.polygon(inner, style="F")
        self.set_line_width(0.2)


def generate_pdf_report(report: AnalysisReport) -> bytes:
    """Render a short, large-type, plain-English email safety report with highlighted errors."""
    pdf = _MerlinPDF(report.investigation_id, report.analyzed_at[:19].replace("T", " "))
    pdf.add_page()
    sf = pdf.sans
    df = pdf.display
    mf = pdf.mono
    left = 13.0
    content_w = 184.0

    # --- Brand Banner ---
    pdf.set_fill_color(*_DARK)
    pdf.rect(0, 0, 210, 25, style="F")
    pdf.draw_brand_mark(19.5, 12.5, 4.9)
    pdf.set_xy(28, 5.2)
    pdf.set_font(df, "B", 17.5)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(95, 7.2, pdf.t("Merlin-AI"))
    pdf.set_xy(28, 13.2)
    pdf.set_font(sf, "", 9.8)
    pdf.set_text_color(200, 200, 200)
    pdf.cell(105, 5.0, pdf.t("Email Safety Report"))

    pdf.set_xy(130, 5.8)
    pdf.set_font(mf, "B", 9.6)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(67, 5.0, pdf.m(report.investigation_id), align="R")
    pdf.set_xy(130, 12.0)
    pdf.set_font(sf, "", 8.4)
    pdf.set_text_color(196, 196, 196)
    mode_label = ".eml file" if report.input_mode == "eml" else "Pasted text"
    pdf.cell(67, 4.4, pdf.t(f"{report.analyzed_at[:19].replace('T', ' ')} UTC  |  {mode_label}"), align="R")

    pdf.set_y(30)

    # --- Collect missing / error items (no points) ---
    auth_map = {a.mechanism: a.status.lower() for a in report.headers.auth_results}
    issues: list[tuple[str, str, str]] = []
    if not report.headers.has_transport_headers:
        issues.append((
            "MISSING",
            "Email headers are missing",
            "Only text was pasted, so the sender address and SPF/DKIM/DMARC checks could not be verified.",
        ))
    else:
        for mech in ("SPF", "DKIM", "DMARC"):
            if auth_map.get(mech, "missing") in ("missing", "none"):
                issues.append(("MISSING", f"{mech} check is missing", f"This email did not include a {mech} verification result."))
        if not report.headers.received_hops:
            issues.append(("MISSING", "Mail server path is missing", "No server routing hops were found in the headers."))

    for ev in sorted(report.evidence, key=lambda e: (-e.weight, e.id)):
        if ev.weight <= 0:
            continue
        tag = "ERROR" if ev.severity in ("critical", "high") else "WARNING"
        issues.append((tag, _plain_title(ev.title), ev.plain_english or ev.detail))

    # --- Verdict Banner ---
    verdict_key = "error" if report.risk_score >= 60 else ("warning" if report.risk_score >= 25 else "ok")
    verdict_tag = "HIGH RISK" if verdict_key == "error" else ("BE CAREFUL" if verdict_key == "warning" else "LOOKS SAFE")
    accent, accent_bg, accent_text = _status_color(verdict_key)

    cy = pdf.get_y()
    ch = 28.5
    pdf.set_fill_color(*accent_bg)
    pdf.set_draw_color(*accent)
    pdf.set_line_width(0.35)
    pdf.rect(left, cy, content_w, ch, style="DF")
    pdf.set_fill_color(*accent)
    pdf.rect(left, cy, 3.0, ch, style="F")
    pdf.set_line_width(0.2)

    # Solid status pill
    pdf.set_fill_color(*accent)
    pdf.rect(left + 6, cy + 4.0, 25, 5.4, style="F")
    pdf.set_xy(left + 6, cy + 4.5)
    pdf.set_font(df, "B", 7.8)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(25, 4.4, verdict_tag, align="C")

    pdf.set_xy(left + 100, cy + 4.5)
    pdf.set_font(sf, "B", 8.6)
    pdf.set_text_color(*accent_text)
    summary_txt = "Nothing wrong or missing" if not issues else f"{len(issues)} issue(s) or missing item(s)"
    pdf.cell(content_w - 106, 4.4, summary_txt, align="R")

    pdf.set_xy(left + 6, cy + 10.6)
    pdf.set_font(df, "B", 15.0)
    pdf.set_text_color(*_INK)
    pdf.cell(content_w - 12, 6.8, pdf.t(report.plain_verdict))

    pdf.set_xy(left + 6, cy + 18.0)
    pdf.set_font(sf, "", 9.2)
    pdf.set_text_color(45, 45, 45)
    pdf.multi_cell(content_w - 12, 4.2, pdf.t(report.recommended_action), align="L", wrapmode="WORD")
    pdf.set_y(cy + ch + 3.5)

    # --- 3 Quick Checks ---
    if report.simple_checks:
        ky = pdf.get_y()
        gap = 3.2
        cw = (content_w - gap * 2) / 3.0
        kh = 18.0
        for idx, chk in enumerate(report.simple_checks[:3]):
            cx = left + idx * (cw + gap)
            c_col, c_bg, _ = _status_color(chk.status)
            tag = "OK" if chk.status == "pass" else ("CHECK" if chk.status == "warn" else "ERROR")
            pdf.set_fill_color(*(_HIGH_BG if chk.status == "fail" else _WHITE))
            pdf.set_draw_color(*(c_col if chk.status == "fail" else _BORDER))
            pdf.rect(cx, ky, cw, kh, style="DF")
            pdf.set_fill_color(*c_bg)
            pdf.rect(cx, ky, cw, 5.8, style="F")
            pdf.set_fill_color(*c_col)
            pdf.rect(cx, ky, cw, 1.1, style="F")
            pdf.set_xy(cx + 2.6, ky + 1.5)
            pdf.set_font(sf, "B", 7.6)
            pdf.set_text_color(*_MUTED)
            pdf.cell(cw - 19, 3.6, pdf.t(chk.label.upper()))
            pdf.set_text_color(*c_col)
            pdf.cell(13.8, 3.6, tag, align="R")
            pdf.set_xy(cx + 2.6, ky + 7.5)
            pdf.set_font(df, "B", 9.0)
            pdf.set_text_color(*_INK)
            pdf.multi_cell(cw - 5.2, 4.1, _ellipsize(pdf.t(chk.headline), 34), align="L", wrapmode="WORD")
        pdf.set_y(ky + kh + 3.5)

    # --- Email Details & Auth Checks ---
    pdf.section_heading("Email Details & Sender Checks", f"VirusTotal: {'Active' if report.vt_enabled else 'Inactive'}")
    my = pdf.get_y()
    lw = 112.0
    rw2 = content_w - lw - 3.5
    mh = 29.0
    pdf.set_fill_color(*_SURFACE)
    pdf.set_draw_color(*_BORDER)
    pdf.rect(left, my, lw, mh, style="DF")
    rows = [
        ("Subject", report.headers.subject or "None"),
        ("From", f"{report.headers.from_display} <{report.headers.from_address or 'missing'}>".strip()),
        ("Return-Path", report.headers.return_path_address or "Missing"),
        ("Reply-To", report.headers.reply_to_address or "Same as From"),
        ("Date", report.headers.date or "Missing"),
    ]
    ry = my + 2.2
    for label, val in rows:
        pdf.set_xy(left + 3, ry)
        pdf.set_font(sf, "B", 8.5)
        pdf.set_text_color(*_MUTED)
        pdf.cell(21, 4.4, label)
        pdf.set_font(sf, "", 8.6)
        pdf.set_text_color(*_INK)
        pdf.cell(lw - 26, 4.4, _ellipsize(pdf.t(val), 50))
        ry += 5.1

    ax = left + lw + 3.5
    pdf.set_fill_color(*_SURFACE)
    pdf.set_draw_color(*_BORDER)
    pdf.rect(ax, my, rw2, mh, style="DF")
    pdf.set_xy(ax + 3, my + 2.1)
    pdf.set_font(sf, "B", 7.8)
    pdf.set_text_color(*_MUTED)
    pdf.cell(rw2 - 6, 3.8, "SENDER VERIFICATION")
    bw = (rw2 - 9) / 2.0
    for idx, mech in enumerate(("SPF", "DKIM", "DMARC", "ARC")):
        st = auth_map.get(mech, "missing")
        display_st = "PASS" if st == "pass" else ("MISSING" if st in ("missing", "none") else "FAILED")
        a_col, a_bg, _ = _status_color("pass" if st == "pass" else ("missing" if st in ("missing", "none") else "error"))
        bx = ax + 3 + (idx % 2) * (bw + 3)
        by = my + 6.9 + (idx // 2) * 9.0
        pdf.set_fill_color(*a_bg)
        pdf.set_draw_color(*(a_col if display_st == "FAILED" else _BORDER))
        pdf.rect(bx, by, bw, 7.6, style="DF")
        pdf.set_xy(bx + 2.2, by + 1.6)
        pdf.set_font(df, "B", 8.1)
        pdf.set_text_color(*_INK)
        pdf.cell(bw * 0.45, 4.2, mech)
        pdf.set_text_color(*a_col)
        pdf.cell(bw * 0.55 - 4.4, 4.2, display_st, align="R")
    pdf.set_xy(ax + 3, my + 24.4)
    pdf.set_font(sf, "", 7.9)
    pdf.set_text_color(*_MUTED)
    pdf.cell(rw2 - 6, 3.6, pdf.t(f"Mail server hops: {len(report.headers.received_hops)}"))
    pdf.set_y(my + mh + 3.5)

    # --- Highlighted Errors / Warnings / Missing ---
    shown_issues = issues[:_MAX_ISSUES]
    hidden_count = max(0, len(issues) - len(shown_issues))
    note = f"Showing {len(shown_issues)} of {len(issues)}" if hidden_count else f"{len(issues)} item(s)"
    pdf.section_heading("What Is Wrong or Missing", note)

    if not shown_issues:
        pdf.set_fill_color(*_SAFE_BG)
        pdf.set_draw_color(*_SAFE)
        pdf.rect(left, pdf.get_y(), content_w, 10.5, style="DF")
        pdf.set_xy(left + 4.5, pdf.get_y() + 2.8)
        pdf.set_font(df, "B", 9.4)
        pdf.set_text_color(*_SAFE)
        pdf.cell(content_w - 9, 4.8, "Nothing wrong or missing was found in this email.")
        pdf.ln(10)
    else:
        for tag, title, detail in shown_issues:
            e_col, e_bg, e_txt = _status_color(tag)
            is_err = tag == "ERROR"
            desc = _ellipsize(pdf.t(detail), 108)
            row_h = 11.4
            pdf.ensure_space(row_h)
            ry = pdf.get_y()
            pdf.set_fill_color(*(e_bg if is_err or tag == "WARNING" else _WHITE))
            pdf.set_draw_color(*(e_col if is_err else _BORDER))
            pdf.rect(left, ry, content_w, row_h, style="DF")
            pdf.set_fill_color(*e_col)
            pdf.rect(left, ry, 2.3, row_h, style="F")

            # Solid high-contrast pill
            pdf.set_fill_color(*e_col)
            pdf.rect(left + 4.4, ry + 3.0, 18.5, 5.4, style="F")
            pdf.set_xy(left + 4.4, ry + 3.5)
            pdf.set_font(df, "B", 7.1)
            pdf.set_text_color(255, 255, 255)
            pdf.cell(18.5, 4.4, tag, align="C")

            pdf.set_xy(left + 25.5, ry + 1.4)
            pdf.set_font(df, "B", 9.2)
            pdf.set_text_color(*(e_txt if is_err else _INK))
            pdf.cell(155, 4.4, _ellipsize(pdf.t(title), 68))
            pdf.set_xy(left + 25.5, ry + 6.0)
            pdf.set_font(sf, "", 8.3)
            pdf.set_text_color(55, 55, 55)
            pdf.cell(155, 4.0, desc)
            pdf.set_y(ry + row_h + 1.0)

        if hidden_count:
            pdf.set_x(left)
            pdf.set_font(sf, "I", 8.2)
            pdf.set_text_color(*_MUTED)
            pdf.cell(content_w, 5.0, pdf.t(f"+ {hidden_count} more item(s) available in the dashboard."), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(1.5)

    # --- Links & Files Checked ---
    if report.urls or report.attachments:
        pdf.ensure_space(28)
        pdf.section_heading("Links & Files Checked", f"{len(report.urls)} link(s)  |  {len(report.attachments)} file(s)")
        if report.urls:
            pdf.set_fill_color(*_SURFACE)
            pdf.set_draw_color(*_BORDER)
            pdf.set_font(sf, "B", 7.8)
            pdf.set_text_color(*_MUTED)
            pdf.set_x(left)
            pdf.cell(90, 5.8, "  LINK (NOT OPENED)", border=1, fill=True)
            pdf.cell(94, 5.8, "  RESULT & VIRUSTOTAL", border=1, fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            for u in report.urls[:5]:
                vt_txt = f" | VirusTotal: {u.vt_reputation.get('plain_english', '')}" if u.vt_reputation and report.vt_enabled else ""
                status_txt = "; ".join(u.risk_reasons) if u.risk_reasons else "Looks fine"
                url_txt = _ellipsize(pdf.m(u.normalized_url), 84)
                rsn_txt = _ellipsize(pdf.t(status_txt + vt_txt), 145)
                row_h = max(8.2, max((len(url_txt) + 41) // 42, (len(rsn_txt) + 48) // 49) * 3.9 + 3.0)
                pdf.ensure_space(row_h)
                ry = pdf.get_y()
                pdf.set_fill_color(*(_HIGH_BG if u.risk_reasons else _WHITE))
                pdf.set_draw_color(*(_HIGH if u.risk_reasons else _BORDER))
                pdf.rect(left, ry, content_w, row_h, style="DF")
                pdf.line(left + 90, ry, left + 90, ry + row_h)
                pdf.set_xy(left + 2.2, ry + 1.6)
                pdf.set_font(mf, "", 7.4)
                pdf.set_text_color(*_INK)
                pdf.multi_cell(85.5, 3.6, url_txt, align="L", wrapmode="CHAR")
                pdf.set_xy(left + 92.2, ry + 1.6)
                pdf.set_font(sf, "B" if u.risk_reasons else "", 8.0)
                pdf.set_text_color(*(_HIGH_TEXT if u.risk_reasons else _SAFE))
                pdf.multi_cell(89.5, 3.6, rsn_txt, align="L", wrapmode="WORD")
                pdf.set_y(ry + row_h)
            pdf.ln(2.2)

        if report.attachments:
            pdf.ensure_space(18)
            pdf.set_fill_color(*_SURFACE)
            pdf.set_draw_color(*_BORDER)
            pdf.set_font(sf, "B", 7.8)
            pdf.set_text_color(*_MUTED)
            pdf.set_x(left)
            pdf.cell(58, 5.8, "  FILE NAME", border=1, fill=True)
            pdf.cell(126, 5.8, "  PROBLEM & VIRUSTOTAL", border=1, fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            for a in report.attachments[:5]:
                vt_txt = f" | VirusTotal: {a.vt_reputation.get('plain_english', '')}" if a.vt_reputation and report.vt_enabled else ""
                inds = "; ".join(a.indicators) if a.indicators else "No problem found"
                risky = bool(a.indicators or a.extension_mismatch or a.double_extension)
                ind_txt = _ellipsize(pdf.t(inds + vt_txt), 170)
                row_h = max(8.4, ((len(ind_txt) + 60) // 61) * 3.8 + 3.2)
                pdf.ensure_space(row_h)
                ry = pdf.get_y()
                pdf.set_fill_color(*(_HIGH_BG if risky else _WHITE))
                pdf.set_draw_color(*(_HIGH if risky else _BORDER))
                pdf.rect(left, ry, content_w, row_h, style="DF")
                pdf.line(left + 58, ry, left + 58, ry + row_h)
                pdf.set_xy(left + 2.2, ry + 2.0)
                pdf.set_font(df, "B", 8.2)
                pdf.set_text_color(*_INK)
                pdf.cell(53.5, 4.0, _ellipsize(pdf.t(a.filename), 26))
                pdf.set_xy(left + 60.2, ry + 1.6)
                pdf.set_font(sf, "B" if risky else "", 8.0)
                pdf.set_text_color(*(_HIGH_TEXT if risky else _SAFE))
                pdf.multi_cell(121, 3.6, ind_txt, align="L", wrapmode="WORD")
                pdf.set_y(ry + row_h)
            pdf.ln(2.2)

    pdf.ensure_space(12)
    gy = pdf.get_y()
    pdf.set_fill_color(*_SURFACE)
    pdf.set_draw_color(*_BORDER)
    pdf.rect(left, gy, content_w, 9.6, style="DF")
    pdf.set_xy(left + 3.5, gy + 2.6)
    pdf.set_font(sf, "", 8.0)
    pdf.set_text_color(*_MUTED)
    pdf.cell(content_w - 7, 4.2, "Note: Links were never opened. Server IP location only shows mail path, not who sent the email.")

    return bytes(pdf.output())


def generate_voice_pdf_report(report: VoiceAnalysisReport) -> bytes:
    """Render a calibrated Voice & Audio Deepfake Forensic Dossier as a binary PDF via fpdf2."""
    pdf = FPDF(orientation="P", unit="mm", format="A4")
    pdf.set_auto_page_break(auto=True, margin=14)
    pdf.add_page()
    w = pdf.epw

    def line_cell(h: float, text: str, fill: bool = False) -> None:
        pdf.set_x(pdf.l_margin)
        pdf.cell(w, h, _clean(text, False), new_x=XPos.LMARGIN, new_y=YPos.NEXT, fill=fill)

    def block(h: float, text: str, fill: bool = False) -> None:
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(w, h, _clean(text, False), new_x=XPos.LMARGIN, new_y=YPos.NEXT, fill=fill, wrapmode="CHAR")

    pdf.set_fill_color(15, 23, 42)
    pdf.rect(0, 0, 210, 26, style="F")
    pdf.set_text_color(56, 189, 248)
    pdf.set_font("Helvetica", "B", 16)
    pdf.set_xy(pdf.l_margin, 6)
    line_cell(7, "ROOTTRACE / Merlin-AI - Voice & Audio Forensic Report")
    pdf.set_text_color(203, 213, 225)
    pdf.set_font("Helvetica", "", 9)
    line_cell(5, f"ID: {report.investigation_id} | Analyzed: {report.analyzed_at[:19]} UTC | Model: {report.model_id}")

    pdf.set_y(31)
    if report.risk_category == "HIGH":
        pdf.set_fill_color(153, 27, 27)
    elif report.risk_category == "MEDIUM":
        pdf.set_fill_color(180, 83, 9)
    else:
        pdf.set_fill_color(22, 101, 52)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 12)
    block(
        7,
        f"  {report.risk_category} RISK ({report.risk_score}/100) | Classification: {report.classification} | Confidence: {report.analysis_confidence}",
        fill=True,
    )

    pdf.ln(2)
    pdf.set_fill_color(241, 245, 249)
    pdf.set_text_color(15, 23, 42)
    pdf.set_font("Helvetica", "B", 10)
    line_cell(6, "Score Explanation & Calibration:", fill=True)
    pdf.set_font("Helvetica", "", 9)
    block(4.8, report.explanation, fill=True)
    block(4.5, f"Calibration: {report.calibration_method}", fill=True)

    pdf.ln(3)
    pdf.set_font("Helvetica", "B", 11)
    line_cell(6, "Audio Artifact & Model Telemetry")
    pdf.set_font("Helvetica", "", 9)
    for line in [
        f"Filename: {report.filename} ({report.file_size_bytes} bytes, {report.detected_format}/{report.codec})",
        f"SHA-256: {report.sha256}",
        f"Duration: {report.duration_seconds}s | Source: {report.original_sample_rate} Hz, {report.original_channels} ch -> {report.processed_sample_rate} Hz mono",
        f"Raw Probabilities: REAL-LIKE={report.real_probability:.1%} | FAKE-LIKE={report.fake_probability:.1%} | Calibrated P(fake)={report.calibrated_fake_probability:.1%}",
        f"Model: {report.model_id} ({report.model_version}) | Backend: {report.inference_backend}",
        f"Inference: {report.processing_time_ms} ms on {report.device.upper()} ({report.chunk_count} window(s))",
    ]:
        block(4.8, line)

    pdf.ln(3)
    pdf.set_font("Helvetica", "B", 11)
    line_cell(6, f"Evidence & Signal Indicators ({len(report.evidence)} item(s))")
    for ev in report.evidence:
        pdf.set_font("Helvetica", "B", 9)
        block(4.8, f"[{ev.id}] {ev.title} ({ev.severity.upper()} | {ev.epistemic_type} | {ev.metric})")
        pdf.set_font("Helvetica", "", 8.8)
        block(4.5, f"  {ev.detail}")
        pdf.ln(0.8)

    pdf.ln(2)
    pdf.set_fill_color(254, 243, 199)
    pdf.set_text_color(120, 53, 15)
    pdf.set_font("Helvetica", "B", 9.5)
    line_cell(6, "Security, Epistemic & Model Limitations", fill=True)
    pdf.set_font("Helvetica", "", 8.5)
    block(4.5, report.epistemic_notice, fill=True)
    block(4.5, report.sandbox_notice, fill=True)
    for lim in report.limitations:
        block(4.5, f"- {lim}", fill=True)

    return bytes(pdf.output())
