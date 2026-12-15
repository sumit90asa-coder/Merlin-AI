from __future__ import annotations

from fpdf import FPDF, XPos, YPos

from backend.schemas import AnalysisReport


def _safe_text(text: str) -> str:
    """Keep text safe for FPDF built-in Helvetica (Latin-1)."""
    return (text or "").replace("\r", " ").replace("\n", " ").encode("latin-1", "replace").decode("latin-1")


def generate_pdf_report(report: AnalysisReport) -> bytes:
    """Render a plain-English + technical forensic dossier as a binary PDF via fpdf2."""
    pdf = FPDF(orientation="P", unit="mm", format="A4")
    pdf.set_auto_page_break(auto=True, margin=14)
    pdf.add_page()
    w = pdf.epw

    def line_cell(h: float, text: str, fill: bool = False) -> None:
        pdf.set_x(pdf.l_margin)
        pdf.cell(w, h, _safe_text(text), new_x=XPos.LMARGIN, new_y=YPos.NEXT, fill=fill)

    def block(h: float, text: str, fill: bool = False) -> None:
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(w, h, _safe_text(text), new_x=XPos.LMARGIN, new_y=YPos.NEXT, fill=fill, wrapmode="CHAR")

    # Header
    pdf.set_fill_color(15, 23, 42)
    pdf.rect(0, 0, 210, 26, style="F")
    pdf.set_text_color(56, 189, 248)
    pdf.set_font("Helvetica", "B", 16)
    pdf.set_xy(pdf.l_margin, 6)
    line_cell(7, "Merlin-AI - Email Safety & Forensic Report")
    pdf.set_text_color(203, 213, 225)
    pdf.set_font("Helvetica", "", 9)
    line_cell(5, f"ID: {report.investigation_id} | Generated: {report.analyzed_at[:19]} UTC | Input: {report.input_mode}")

    pdf.set_y(31)

    # Color-coded Verdict Banner
    if report.risk_score >= 60:
        pdf.set_fill_color(153, 27, 27)
    elif report.risk_score >= 25:
        pdf.set_fill_color(180, 83, 9)
    else:
        pdf.set_fill_color(22, 101, 52)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 12)
    block(7, f"  VERDICT: {report.plain_verdict}  (Risk Score: {report.risk_score}/100 | {report.verdict})", fill=True)

    # "What You Should Do" box
    pdf.ln(2)
    pdf.set_fill_color(241, 245, 249)
    pdf.set_text_color(15, 23, 42)
    pdf.set_font("Helvetica", "B", 10)
    line_cell(6, "What You Should Do:", fill=True)
    pdf.set_font("Helvetica", "", 9.5)
    block(5, report.recommended_action, fill=True)

    # Email Overview
    pdf.ln(3)
    pdf.set_font("Helvetica", "B", 11)
    line_cell(6, "Email Overview")
    pdf.set_font("Helvetica", "", 9)
    vt_status = "Enabled (v3 API)" if report.vt_enabled else "Offline Fallback (No API key / offline)"
    for line in [
        f"Subject: {report.headers.subject or '(none)'}",
        f"Shown Sender: {report.headers.from_display} <{report.headers.from_address or 'missing'}>",
        f"Actual Return-Path: {report.headers.return_path_address or '(missing)'}",
        f"Forensic Confidence: {report.confidence} - {report.confidence_reason}",
        f"VirusTotal Threat Intel: {vt_status}",
    ]:
        block(4.8, line)

    # 3 Simple Checks
    pdf.ln(2)
    pdf.set_font("Helvetica", "B", 11)
    line_cell(6, "3 Simple Checks at a Glance")
    pdf.set_font("Helvetica", "", 9)
    for chk in report.simple_checks:
        tag = "OK" if chk.status == "pass" else ("CAUTION" if chk.status == "warn" else "ALERT")
        block(4.8, f"[{tag}] {chk.label}: {chk.headline} - {chk.detail}")

    # Key Findings Explained Simply
    pdf.ln(3)
    pdf.set_font("Helvetica", "B", 11)
    line_cell(6, f"Key Findings Explained Simply ({len(report.evidence)} item(s))")
    if not report.evidence:
        pdf.set_font("Helvetica", "", 9)
        line_cell(5, "No suspicious forensic indicators triggered.")
    else:
        for ev in report.evidence:
            pdf.set_font("Helvetica", "B", 9)
            block(4.8, f"[{ev.id}] {ev.title} ({ev.severity.upper()}, +{ev.weight} pts | {ev.epistemic_type})")
            pdf.set_font("Helvetica", "", 8.8)
            block(4.5, f"  Why this matters: {ev.plain_english or ev.detail}")
            if ev.artifact_snippet:
                pdf.set_font("Courier", "", 7.8)
                block(4.2, f"  Proof: {ev.artifact_snippet[:180]}")
            pdf.ln(1)

    # Links & Attachments Summary
    pdf.ln(2)
    pdf.set_font("Helvetica", "B", 11)
    line_cell(6, f"Links ({len(report.urls)}) & Attachments ({len(report.attachments)})")
    pdf.set_font("Helvetica", "", 8.8)
    for u in report.urls[:10]:
        vt_txt = f" | VT: {u.vt_reputation.get('plain_english', u.vt_reputation.get('status', ''))}" if u.vt_reputation else ""
        reasons = "; ".join(u.risk_reasons) if u.risk_reasons else "No static warning"
        block(4.5, f"- URL: {u.normalized_url} -> {reasons}{vt_txt}")
    for a in report.attachments[:10]:
        vt_txt = f" | VT: {a.vt_reputation.get('plain_english', a.vt_reputation.get('status', ''))}" if a.vt_reputation else ""
        inds = "; ".join(a.indicators) if a.indicators else "No static anomaly"
        block(4.5, f"- File: {a.filename} ({a.detected_type}, SHA256={a.sha256[:16]}...) -> {inds}{vt_txt}")
    if not report.urls and not report.attachments:
        line_cell(5, "No links or attachments extracted.")

    # Mandatory Guardrail Box
    pdf.ln(3)
    pdf.set_fill_color(254, 243, 199)
    pdf.set_text_color(120, 53, 15)
    pdf.set_font("Helvetica", "B", 9.5)
    line_cell(6, "Forensic & Epistemic Guardrails", fill=True)
    pdf.set_font("Helvetica", "", 8.5)
    block(4.5, report.geo_identity_notice, fill=True)
    block(4.5, report.sandbox_notice, fill=True)

    return bytes(pdf.output())
