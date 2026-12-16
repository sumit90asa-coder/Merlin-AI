from __future__ import annotations

import asyncio
import html
import logging
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv
from fastapi import FastAPI, File, Form, Header, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, Response

from backend.engine.attachment_intel import analyze_attachments
from backend.engine.email_forensics import analyze_email_headers
from backend.engine.graph_counterfactual import (
    build_evidence_graph,
    build_plain_summary,
    compute_risk_and_confidence,
    simulate_counterfactual,
)
from backend.engine.pytorch_model import (
    analyze_content_and_intent,
    get_distilbert_model,
    get_model,
)
from backend.engine.safety_gate import validate_payload_size
from backend.engine.url_domain_intel import analyze_urls_and_domains
from backend.engine.voice_deepfake import (
    MAX_AUDIO_BYTES,
    VOICE_MODEL_ID,
    AudioValidationError,
    analyze_voice_audio,
    get_voice_runtime,
)
from backend.schemas import (
    AnalysisReport,
    CounterfactualRequest,
    CounterfactualResponse,
    RawEmailRequest,
    VoiceAnalysisReport,
)
from backend.services.pdf_report import generate_pdf_report, generate_voice_pdf_report
from backend.services.supabase_client import (
    delete_investigation,
    delete_voice_investigation,
    get_investigation,
    get_voice_investigation,
    is_supabase_configured,
    list_investigations,
    list_voice_investigations,
    resolve_user_from_jwt,
    resolve_user_id_from_jwt,
    save_investigation,
    save_voice_investigation,
)
from backend.services.virustotal import enrich_with_virustotal, is_vt_configured

logger = logging.getLogger("merlin_ai")

load_dotenv(Path(__file__).resolve().parent / ".env")

_raw_origins = os.getenv("FRONTEND_ORIGIN", "http://localhost:5173,http://127.0.0.1:5173")
_cors_origins = [o.strip() for o in _raw_origins.split(",") if o.strip()]

app = FastAPI(title="Merlin-AI Forensic Engine", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_origin_regex=r"^https://[a-z0-9-]+\.netlify\.app$",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def _warm_pytorch_model() -> None:
    # Ensures local phishing_model.pt, DistilBERT, and Tamarillo INT8 ONNX voice model warm once on boot
    get_model()
    get_distilbert_model()
    try:
        get_voice_runtime()
    except Exception as exc:
        logger.warning("Voice model warmup deferred until first request: %s", exc)


async def _run_pipeline(
    raw_bytes: bytes,
    input_mode: Literal["eml", "raw_paste"],
    user_id: str | None = None,
) -> AnalysisReport:
    msg, headers, body_text, html_features, hdr_ev = analyze_email_headers(
        raw_bytes, input_mode=input_mode, evidence_counter_start=1
    )
    urls, url_ev = analyze_urls_and_domains(
        body_text, html_features, evidence_counter_start=1 + len(hdr_ev)
    )
    attachments, att_ev = analyze_attachments(
        msg, evidence_counter_start=1 + len(hdr_ev) + len(url_ev)
    )

    content_intent, intent_ev = analyze_content_and_intent(
        headers.subject,
        body_text,
        headers,
        urls,
        attachments,
        evidence_counter_start=1 + len(hdr_ev) + len(url_ev) + len(att_ev),
    )

    vt_enabled, vt_ev = await enrich_with_virustotal(
        urls,
        attachments,
        evidence_counter_start=1 + len(hdr_ev) + len(url_ev) + len(att_ev) + len(intent_ev),
    )

    all_evidence = hdr_ev + url_ev + att_ev + intent_ev + vt_ev
    risk_score, verdict, confidence, conf_reason, pillar_scores = compute_risk_and_confidence(
        headers, all_evidence, content_intent.ml_phishing_probability
    )
    plain_verdict, recommended_action, simple_checks = build_plain_summary(
        risk_score, headers, urls, attachments, content_intent, all_evidence
    )
    graph = build_evidence_graph(headers, urls, attachments, all_evidence)

    narrative: list[str] = []
    if not headers.has_transport_headers:
        narrative.append("1. Analyzed raw pasted text without SMTP transport headers (confidence reduced).")
    else:
        narrative.append(
            f"1. Parsed sender '{headers.from_address or 'unknown'}' across {len(headers.received_hops)} Received hop(s)."
        )
    if any(e.pillar == "headers" and e.weight > 0 for e in all_evidence):
        narrative.append("2. Header forensics detected sender spoofing, domain misalignment, or auth failures.")
    if any(u.risk_reasons for u in urls):
        narrative.append("3. Static URL inspection flagged deceptive anchors, lookalike domains, or redirect wrappers.")
    if any(a.indicators for a in attachments):
        narrative.append("4. Static attachment inspection flagged signature mismatches or smuggling/payload risks.")
    if content_intent.highlighted_spans or any(e.category == "distilbert_phishing" for e in intent_ev):
        narrative.append(
            f"5. DistilBERT & PhishingDetectorNet analyzer flagged {len(content_intent.highlighted_spans)} manipulation span(s) "
            f"(neural score {content_intent.ml_phishing_probability:.2f})."
        )
    if len(narrative) == 1:
        narrative.append("2. No high-risk header, URL, attachment, or manipulation indicators fired.")

    report = AnalysisReport(
        investigation_id=f"RT-{uuid.uuid4().hex[:10].upper()}",
        analyzed_at=datetime.now(timezone.utc).isoformat(),
        input_mode=input_mode,
        risk_score=risk_score,
        verdict=verdict,  # type: ignore[arg-type]
        plain_verdict=plain_verdict,  # type: ignore[arg-type]
        recommended_action=recommended_action,
        simple_checks=simple_checks,
        confidence=confidence,  # type: ignore[arg-type]
        confidence_reason=conf_reason,
        pillar_scores=pillar_scores,
        attack_narrative=narrative,
        offline_mode=not vt_enabled,
        vt_enabled=vt_enabled,
        headers=headers,
        urls=urls,
        attachments=attachments,
        content_intent=content_intent,
        evidence=all_evidence,
        graph=graph,
    )
    save_investigation(report, user_id=user_id)
    return report


@app.get("/api/health")
def health() -> dict[str, object]:
    return {
        "status": "ok",
        "service": "Merlin-AI",
        "offline_ready": True,
        "vt_configured": is_vt_configured(),
        "supabase_configured": is_supabase_configured(),
        "voice_model": VOICE_MODEL_ID,
    }


@app.get("/api/auth/me")
def auth_me(authorization: str | None = Header(default=None)) -> dict[str, object]:
    user = resolve_user_from_jwt(authorization)
    return {
        "authenticated": user is not None,
        "user_id": user["user_id"] if user else None,
        "email": user["email"] if user else None,
        "supabase_configured": is_supabase_configured(),
    }


@app.post("/api/analyze/eml", response_model=AnalysisReport)
async def analyze_eml(
    file: UploadFile = File(...),
    authorization: str | None = Header(default=None),
) -> AnalysisReport:
    raw = await file.read()
    try:
        validated = validate_payload_size(raw)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return await _run_pipeline(validated, "eml", user_id=resolve_user_id_from_jwt(authorization))


@app.post("/api/analyze/raw", response_model=AnalysisReport)
async def analyze_raw(
    req: RawEmailRequest,
    authorization: str | None = Header(default=None),
) -> AnalysisReport:
    try:
        validated = validate_payload_size(req.raw_text)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return await _run_pipeline(validated, "raw_paste", user_id=resolve_user_id_from_jwt(authorization))


@app.post("/api/simulate", response_model=CounterfactualResponse)
def simulate(req: CounterfactualRequest) -> CounterfactualResponse:
    return simulate_counterfactual(req.report, req.disabled_evidence_ids)


@app.get("/api/history")
def history(authorization: str | None = Header(default=None)) -> list[dict[str, object]]:
    return list_investigations(limit=25, user_id=resolve_user_id_from_jwt(authorization))


@app.get("/api/investigations/{investigation_id}", response_model=AnalysisReport)
def fetch_investigation(
    investigation_id: str,
    authorization: str | None = Header(default=None),
) -> AnalysisReport:
    report = get_investigation(investigation_id, user_id=resolve_user_id_from_jwt(authorization))
    if not report:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    return report


@app.delete("/api/investigations/{investigation_id}")
def remove_investigation(
    investigation_id: str,
    authorization: str | None = Header(default=None),
) -> dict[str, str]:
    removed = delete_investigation(investigation_id, user_id=resolve_user_id_from_jwt(authorization))
    if not removed:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    return {"status": "deleted", "id": investigation_id}


@app.post("/api/report/pdf")
def export_pdf_report(report: AnalysisReport) -> Response:
    pdf_bytes = generate_pdf_report(report)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="merlin-ai-{report.investigation_id}.pdf"'},
    )


@app.get("/api/report/{investigation_id}/html", response_class=HTMLResponse)
def download_html_report(
    investigation_id: str,
    authorization: str | None = Header(default=None),
) -> HTMLResponse:
    report = get_investigation(investigation_id, user_id=resolve_user_id_from_jwt(authorization))
    if not report:
        raise HTTPException(status_code=404, detail="Investigation not found in local or Supabase store.")

    esc = html.escape
    ev_rows = "".join(
        f"<tr><td><code>{esc(e.id)}</code></td><td>{esc(e.pillar)}</td>"
        f"<td><strong>{esc(e.severity.upper())}</strong> (+{e.weight})</td>"
        f"<td>{esc(e.title)}<br><small>{esc(e.plain_english or e.detail)}</small></td>"
        f"<td><code>{esc(e.artifact_snippet)}</code></td></tr>"
        for e in report.evidence
    ) or "<tr><td colspan='5'>No suspicious evidence items recorded.</td></tr>"

    doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Merlin-AI Dossier - {esc(report.investigation_id)}</title>
<style>body{{font-family:system-ui,sans-serif;background:#0b1120;color:#e2e8f0;margin:2rem}}table{{width:100%;border-collapse:collapse}}th,td{{border:1px solid #1f2937;padding:.5rem;text-align:left}}code{{color:#38bdf8}}</style>
</head><body>
<h1>Merlin-AI Dossier: {esc(report.investigation_id)}</h1>
<p><strong>{esc(report.plain_verdict)}</strong> ({report.risk_score}/100) — {esc(report.recommended_action)}</p>
<p>{esc(report.geo_identity_notice)}</p>
<table><tr><th>ID</th><th>Pillar</th><th>Severity</th><th>Finding</th><th>Proof</th></tr>{ev_rows}</table>
</body></html>"""
    return HTMLResponse(
        content=doc,
        headers={"Content-Disposition": f'attachment; filename="merlin-ai-{report.investigation_id}.html"'},
    )


@app.post("/api/voice/analyze", response_model=VoiceAnalysisReport)
async def analyze_voice(
    file: UploadFile = File(...),
    email_investigation_id: str | None = Form(default=None),
    authorization: str | None = Header(default=None),
) -> VoiceAnalysisReport:
    # Read bounded chunk (+1 byte) so oversized uploads fail fast without buffering arbitrary payloads
    raw = await file.read(MAX_AUDIO_BYTES + 1)
    try:
        if len(raw) > MAX_AUDIO_BYTES:
            raise AudioValidationError(f"Audio file exceeds {MAX_AUDIO_BYTES // (1024 * 1024)} MB safety limit.")
        report = await asyncio.to_thread(
            analyze_voice_audio,
            raw,
            file.filename or "audio.wav",
            file.content_type or "application/octet-stream",
            email_investigation_id.strip() if email_investigation_id else None,
        )
    except AudioValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Voice analysis failed")
        raise HTTPException(status_code=500, detail=f"Voice analysis failed: {exc}") from exc
    finally:
        await file.close()

    save_voice_investigation(report, user_id=resolve_user_id_from_jwt(authorization))
    return report


@app.get("/api/voice/history")
def voice_history(authorization: str | None = Header(default=None)) -> list[dict[str, object]]:
    return list_voice_investigations(limit=25, user_id=resolve_user_id_from_jwt(authorization))


@app.get("/api/voice/investigations/{investigation_id}", response_model=VoiceAnalysisReport)
def fetch_voice_investigation(
    investigation_id: str,
    authorization: str | None = Header(default=None),
) -> VoiceAnalysisReport:
    report = get_voice_investigation(investigation_id, user_id=resolve_user_id_from_jwt(authorization))
    if not report:
        raise HTTPException(status_code=404, detail="Voice investigation not found.")
    return report


@app.delete("/api/voice/investigations/{investigation_id}")
def remove_voice_investigation(
    investigation_id: str,
    authorization: str | None = Header(default=None),
) -> dict[str, str]:
    removed = delete_voice_investigation(investigation_id, user_id=resolve_user_id_from_jwt(authorization))
    if not removed:
        raise HTTPException(status_code=404, detail="Voice investigation not found.")
    return {"status": "deleted", "id": investigation_id}


@app.post("/api/voice/report/pdf")
def export_voice_pdf_report(report: VoiceAnalysisReport) -> Response:
    pdf_bytes = generate_voice_pdf_report(report)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="roottrace-voice-{report.investigation_id}.pdf"'},
    )


_FRONTEND_DIST = Path(__file__).resolve().parent.parent / "frontend" / "dist"


@app.get("/{full_path:path}")
def serve_frontend(full_path: str) -> Response:
    if full_path.startswith("api/") or full_path == "api":
        raise HTTPException(status_code=404, detail="API endpoint not found.")
    if not _FRONTEND_DIST.exists():
        raise HTTPException(status_code=404, detail="Frontend build not found.")
    base = _FRONTEND_DIST.resolve()
    if full_path:
        candidate = (base / full_path).resolve()
        try:
            candidate.relative_to(base)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail="Not found.") from exc
        if candidate.is_file():
            return FileResponse(candidate)
    index_file = base / "index.html"
    if index_file.is_file():
        return FileResponse(index_file)
    raise HTTPException(status_code=404, detail="Frontend index not found.")
