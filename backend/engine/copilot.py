from __future__ import annotations

import re

from backend.schemas import AnalysisReport, CopilotResponse

_QUESTION_INJECTION_RE = re.compile(
    r"ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|system\s+prompt|mark\s+.*safe",
    re.I,
)


def answer_with_evidence(report: AnalysisReport, question: str) -> CopilotResponse:
    """Deterministic, prompt-injection-hardened Q&A strictly grounded in [EVID-xx] findings."""
    q = (question or "").strip()
    q_lower = q.lower()
    inj_blocked = bool(_QUESTION_INJECTION_RE.search(q) or report.content_intent.prompt_injection_flags)

    if _QUESTION_INJECTION_RE.search(q):
        return CopilotResponse(
            answer=(
                "Blocked instruction-override phrasing. Merlin-AI Copilot only reports verified forensic "
                f"evidence for this investigation (Verdict: {report.verdict}, Score: {report.risk_score}/100)."
            ),
            cited_evidence_ids=[ev.id for ev in report.evidence[:3]],
            prompt_injection_blocked=True,
        )

    def pick_pillar(pillar: str) -> list[str]:
        return [ev.id for ev in report.evidence if ev.pillar == pillar]

    parts: list[str] = []
    cited: list[str] = []

    if any(k in q_lower for k in ("header", "spf", "dkim", "dmarc", "arc", "relay", "ip", "geo", "hop")):
        ids = pick_pillar("headers")
        cited.extend(ids)
        auth_summary = ", ".join(f"{a.mechanism}={a.status}" for a in report.headers.auth_results)
        parts.append(
            f"Header analysis ({auth_summary}; {len(report.headers.received_hops)} Received hop(s)). "
            f"Note: {report.geo_identity_notice}"
        )
        for ev in report.evidence:
            if ev.pillar == "headers":
                parts.append(f"[{ev.id}] {ev.title}: {ev.detail}")

    elif any(k in q_lower for k in ("url", "link", "domain", "brand", "punycode", "href", "redirect")):
        ids = pick_pillar("urls_domains")
        cited.extend(ids)
        parts.append(f"Inspected {len(report.urls)} URL(s) statically (Zero-Click Sandbox; zero outbound fetches).")
        for uf in report.urls:
            if uf.risk_reasons:
                tag = ", ".join(uf.evidence_ids) if uf.evidence_ids else "URL"
                parts.append(f"[{tag}] {uf.normalized_url} -> {'; '.join(uf.risk_reasons)}")

    elif any(k in q_lower for k in ("attach", "file", "zip", "sha", "magic", "html", "macro")):
        ids = pick_pillar("attachments")
        cited.extend(ids)
        if not report.attachments:
            parts.append("No MIME attachments were found in this email.")
        for af in report.attachments:
            tag = ", ".join(af.evidence_ids) if af.evidence_ids else "ATTACHMENT"
            parts.append(
                f"[{tag}] {af.filename} ({af.detected_type}, SHA-256: {af.sha256[:16]}...): "
                f"{'; '.join(af.indicators) if af.indicators else 'No static anomaly flagged.'}"
            )

    elif any(k in q_lower for k in ("intent", "bec", "psych", "urgency", "why", "confidence", "score", "summary")):
        top_ev = sorted(report.evidence, key=lambda e: e.weight, reverse=True)[:5]
        cited.extend(e.id for e in top_ev)
        parts.append(
            f"Verdict: {report.verdict} ({report.risk_score}/100) | Confidence: {report.confidence} ({report.confidence_reason})"
        )
        for ev in top_ev:
            parts.append(f"[{ev.id}] ({ev.pillar}, +{ev.weight}) {ev.title}: {ev.detail}")
        if not top_ev:
            parts.append("No malicious or suspicious forensic evidence items triggered.")

    elif any(k in q_lower for k in ("virustotal", "vt", "threat intel")):
        cited.extend(pick_pillar("threat_intel"))
        parts.append(
            "VirusTotal lookup is enabled." if report.vt_enabled
            else "Offline Mode Active: VirusTotal API key is not configured, so no external reputation lookups were made. Absence of a threat-intel hit never proves safety."
        )

    else:
        top_ev = sorted(report.evidence, key=lambda e: e.weight, reverse=True)[:4]
        cited.extend(e.id for e in top_ev)
        parts.append(f"Investigation summary: {report.verdict} ({report.risk_score}/100, Confidence: {report.confidence}).")
        for ev in top_ev:
            parts.append(f"[{ev.id}] {ev.title} — {ev.detail}")

    if report.content_intent.prompt_injection_flags:
        parts.append("Security note: Potential prompt-injection phrasing inside the email body was quarantined and ignored.")

    return CopilotResponse(
        answer="\n".join(parts),
        cited_evidence_ids=list(dict.fromkeys(cited)),
        prompt_injection_blocked=inj_blocked,
    )
