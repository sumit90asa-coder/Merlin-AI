from __future__ import annotations

import math
import networkx as nx

from backend.schemas import (
    AnalysisReport,
    AttachmentFinding,
    ContentIntentResult,
    CounterfactualResponse,
    EvidenceGraphData,
    EvidenceItem,
    GraphEdge,
    GraphNode,
    HeaderForensicsResult,
    SimpleCheckItem,
    UrlFinding,
)

_PILLAR_CAPS = {
    "headers": 28,
    "urls_domains": 32,
    "attachments": 30,
    "content_intent": 24,
    "threat_intel": 20,
}


def compute_risk_and_confidence(
    headers: HeaderForensicsResult,
    evidence: list[EvidenceItem],
    ml_prob: float,
    disabled_ids: set[str] | None = None,
) -> tuple[int, str, str, str, dict[str, int]]:
    """Compute bounded 0-100 risk score, verdict, pillar totals, and epistemic confidence."""
    disabled = disabled_ids or set()
    pillar_raw: dict[str, int] = {k: 0 for k in _PILLAR_CAPS}

    for ev in evidence:
        if ev.id in disabled:
            continue
        pillar_raw[ev.pillar] = pillar_raw.get(ev.pillar, 0) + max(0, ev.weight)

    pillar_scores = {
        k: (0 if pillar_raw[k] <= 0 else max(1, round(_PILLAR_CAPS[k] * (1.0 - math.exp(-pillar_raw[k] / _PILLAR_CAPS[k])))))
        for k in _PILLAR_CAPS
    }
    total = sum(pillar_scores.values())

    # Small calibrated neural fusion adjustment only when active linguistic/structural signals exist
    if ml_prob >= 0.7 and len([e for e in evidence if e.id not in disabled and e.weight > 0]) > 0:
        total += round((ml_prob - 0.5) * 16)

    # Smooth monotonic saturation prevents multi-vector scores from clipping flat at 100 in counterfactuals
    risk_score = 0 if total <= 0 else max(1, min(99, round(100 * (1.0 - math.exp(-total / 50.0)))))

    if risk_score >= 60:
        verdict = "High-Risk Phishing"
    elif risk_score >= 25:
        verdict = "Suspicious"
    else:
        verdict = "Benign"

    # Separate Confidence from Risk Score based on artifact completeness
    auth_present = sum(1 for a in headers.auth_results if a.status != "missing")
    if not headers.has_transport_headers:
        confidence = "Low"
        conf_reason = "Reduced Confidence: Missing SMTP transport headers (raw body paste lacks SPF/DKIM/DMARC/Received chain)."
    elif auth_present == 0 or len(headers.received_hops) == 0:
        confidence = "Medium"
        conf_reason = "Moderate Confidence: Partial email headers present, but authentication or Received relay headers are incomplete."
    else:
        confidence = "High"
        conf_reason = "High Confidence: Full MIME structure, transport headers, and authentication claims inspected statically."

    return risk_score, verdict, confidence, conf_reason, pillar_scores


def build_plain_summary(
    risk_score: int,
    headers: HeaderForensicsResult,
    urls: list[UrlFinding],
    attachments: list[AttachmentFinding],
    content_intent: ContentIntentResult,
    evidence: list[EvidenceItem],
) -> tuple[str, str, list[SimpleCheckItem]]:
    """Build Layer-1 traffic-light verdict, concrete guidance, and 3 at-a-glance checks."""
    if risk_score >= 60:
        plain_verdict = "High Scam Risk — Do Not Click or Reply"
        action = (
            "Do NOT click any links, open attachments, or reply to this message. "
            "If it claims to be from your bank, employer, or a service you use, contact them directly via their official website or phone number."
        )
    elif risk_score >= 25:
        plain_verdict = "Suspicious — Double-Check First"
        action = (
            "Pause before clicking links, sending money, or sharing details. "
            "Verify the request through a separate trusted channel (such as calling the sender on a known number)."
        )
    else:
        plain_verdict = "Looks Safe"
        action = (
            "No major phishing or scam patterns were found in our static checks. "
            "Still stay cautious if the message asks for passwords, OTPs, or unexpected payments."
        )

    # 1. Sender Identity check
    sender_issues = [e for e in evidence if e.pillar == "headers" and e.weight > 0]
    if not headers.has_transport_headers:
        sender_check = SimpleCheckItem(
            key="sender_identity",
            label="Sender Identity",
            status="warn",
            headline="Cannot Verify Sender (No Headers)",
            detail="Only message text was pasted without technical email headers, so sender origin cannot be verified.",
        )
    elif sender_issues:
        sender_check = SimpleCheckItem(
            key="sender_identity",
            label="Sender Identity",
            status="fail",
            headline="Hidden Sender Mismatch",
            detail=sender_issues[0].plain_english or sender_issues[0].detail,
        )
    else:
        sender_check = SimpleCheckItem(
            key="sender_identity",
            label="Sender Identity",
            status="pass",
            headline="Matches Official Sender",
            detail=f"From address ({headers.from_address or 'unknown'}) aligns with return/reply headers.",
        )

    # 2. Links & Websites (+ attachments)
    link_or_att_issues = [e for e in evidence if e.pillar in ("urls_domains", "attachments", "threat_intel") and e.weight >= 10]
    if link_or_att_issues:
        links_check = SimpleCheckItem(
            key="links_websites",
            label="Links & Attachments",
            status="fail",
            headline="Deceptive Link or Risky File Found",
            detail=link_or_att_issues[0].plain_english or link_or_att_issues[0].detail,
        )
    elif urls or attachments:
        links_check = SimpleCheckItem(
            key="links_websites",
            label="Links & Attachments",
            status="pass",
            headline="Links Point Where They Claim",
            detail=f"Inspected {len(urls)} link(s) and {len(attachments)} attachment(s) statically with no deceptive tricks found.",
        )
    else:
        links_check = SimpleCheckItem(
            key="links_websites",
            label="Links & Attachments",
            status="pass",
            headline="No Links or Attachments Found",
            detail="This message contains no clickable web links or file attachments.",
        )

    # 3. Message Tone
    tone_issues = [e for e in evidence if e.pillar == "content_intent" and e.weight > 0]
    if tone_issues or content_intent.highlighted_spans:
        tone_check = SimpleCheckItem(
            key="message_tone",
            label="Message Tone",
            status="fail" if any(e.weight >= 16 for e in tone_issues) else "warn",
            headline="High-Pressure / Urgent Tactics",
            detail=tone_issues[0].plain_english if tone_issues else "Detected manipulative urgency or authority wording.",
        )
    else:
        tone_check = SimpleCheckItem(
            key="message_tone",
            label="Message Tone",
            status="pass",
            headline="Normal Communication Tone",
            detail="No urgent threats, secrecy demands, or credential/payment pressure phrases detected.",
        )

    return plain_verdict, action, [sender_check, links_check, tone_check]


def build_evidence_graph(
    headers: HeaderForensicsResult,
    urls: list[UrlFinding],
    attachments: list[AttachmentFinding],
    evidence: list[EvidenceItem],
) -> EvidenceGraphData:
    """Build NetworkX relationship graph connecting sender, routing relays, URLs, and attachments."""
    g = nx.DiGraph()

    def add_node(nid: str, label: str, ntype: str, risk: str = "info", ev_ids: list[str] | None = None) -> None:
        if nid not in g:
            g.add_node(nid, label=label, node_type=ntype, risk_level=risk, evidence_ids=ev_ids or [])

    def add_edge(src: str, dst: str, rel: str, suspicious: bool = False, ev_ids: list[str] | None = None) -> None:
        if src and dst and not g.has_edge(src, dst):
            g.add_edge(src, dst, relation=rel, suspicious=suspicious, evidence_ids=ev_ids or [])

    hdr_ev_ids = [e.id for e in evidence if e.pillar == "headers"]
    sender_id = f"sender:{headers.from_address or 'unknown'}"
    add_node(sender_id, headers.from_address or "Unknown Sender", "sender", "medium" if headers.display_name_spoof else "info", hdr_ev_ids)

    if headers.from_display:
        disp_id = f"display:{headers.from_display}"
        disp_ev = [e.id for e in evidence if e.category == "display_spoof"]
        add_node(disp_id, headers.from_display, "display_name", "high" if disp_ev else "info", disp_ev)
        add_edge(disp_id, sender_id, "claims_display_name", bool(disp_ev), disp_ev)

    if headers.from_domain:
        fdom_id = f"domain:{headers.from_domain}"
        add_node(fdom_id, headers.from_domain, "domain", "info")
        add_edge(sender_id, fdom_id, "sender_domain", False, [])

    if headers.return_path_domain and not headers.alignment.get("from_vs_return_path", True):
        rdom_id = f"domain:{headers.return_path_domain}"
        rp_ev = [e.id for e in evidence if e.category == "return_path_mismatch"]
        add_node(rdom_id, headers.return_path_domain, "return_path", "high", rp_ev)
        add_edge(sender_id, rdom_id, "mismatched_return_path", True, rp_ev)

    if headers.reply_to_domain and not headers.alignment.get("from_vs_reply_to", True):
        rep_id = f"domain:{headers.reply_to_domain}"
        rep_ev = [e.id for e in evidence if e.category == "reply_to_mismatch"]
        add_node(rep_id, headers.reply_to_domain, "reply_to", "high", rep_ev)
        add_edge(sender_id, rep_id, "diverts_replies_to", True, rep_ev)

    for hop in headers.received_hops[:5]:
        if hop.relay_ip:
            ip_id = f"ip:{hop.relay_ip}"
            add_node(ip_id, f"Relay {hop.relay_ip}", "relay_ip", "info")
            add_edge(ip_id, sender_id, f"relayed_hop_{hop.hop_index}", False, [])

    for idx, uf in enumerate(urls[:12], start=1):
        uid = f"url:{idx}:{uf.domain}"
        u_risk = "critical" if uf.anchor_mismatch or uf.impersonated_brand else ("high" if uf.evidence_ids else "info")
        add_node(uid, uf.url[:55], "url", u_risk, uf.evidence_ids)
        add_edge(sender_id, uid, "embeds_link", bool(uf.evidence_ids), uf.evidence_ids)

        if uf.impersonated_brand:
            bid = f"brand:{uf.impersonated_brand}"
            add_node(bid, f"Brand: {uf.impersonated_brand}", "impersonated_brand", "critical", uf.evidence_ids)
            add_edge(uid, bid, f"impersonates_{uf.impersonation_type or 'brand'}", True, uf.evidence_ids)

        for r_idx, redir in enumerate(uf.redirect_targets[:2], start=1):
            rid = f"redir:{idx}:{r_idx}"
            add_node(rid, redir[:55], "redirect_target", "high", uf.evidence_ids)
            add_edge(uid, rid, "redirects_to", True, uf.evidence_ids)

    for idx, af in enumerate(attachments[:8], start=1):
        aid = f"att:{idx}:{af.filename}"
        a_risk = "critical" if af.extension_mismatch or af.double_extension else ("high" if af.evidence_ids else "info")
        add_node(aid, af.filename, "attachment", a_risk, af.evidence_ids)
        add_edge(sender_id, aid, "attaches", bool(af.evidence_ids), af.evidence_ids)

    nodes = [
        GraphNode(
            id=nid,
            label=attrs["label"],
            node_type=attrs["node_type"],
            risk_level=attrs["risk_level"],
            evidence_ids=attrs["evidence_ids"],
        )
        for nid, attrs in g.nodes(data=True)
    ]
    edges = [
        GraphEdge(
            id=f"edge-{i}",
            source=u,
            target=v,
            relation=attrs["relation"],
            suspicious=attrs["suspicious"],
            evidence_ids=attrs["evidence_ids"],
        )
        for i, (u, v, attrs) in enumerate(g.edges(data=True), start=1)
    ]
    return EvidenceGraphData(nodes=nodes, edges=edges)


def simulate_counterfactual(report: AnalysisReport, disabled_evidence_ids: list[str]) -> CounterfactualResponse:
    """Recalculate risk score and verdict live with selected [EVID-xx] signals toggled off."""
    disabled_set = set(disabled_evidence_ids)
    sim_score, sim_verdict, _, _, sim_pillars = compute_risk_and_confidence(
        report.headers,
        report.evidence,
        report.content_intent.ml_phishing_probability,
        disabled_ids=disabled_set,
    )
    delta = sim_score - report.risk_score
    toggled_titles = [ev.id for ev in report.evidence if ev.id in disabled_set]
    explanation = (
        f"Disabled {len(toggled_titles)} signal(s) ({', '.join(toggled_titles)}): "
        f"risk changed from {report.risk_score} ({report.verdict}) to {sim_score} ({sim_verdict}) [{delta:+d}]."
        if toggled_titles
        else "No signals toggled off; baseline score unchanged."
    )
    return CounterfactualResponse(
        original_score=report.risk_score,
        simulated_score=sim_score,
        delta=delta,
        original_verdict=report.verdict,
        simulated_verdict=sim_verdict,
        simulated_pillar_scores=sim_pillars,
        disabled_evidence_ids=toggled_titles,
        explanation=explanation,
    )
