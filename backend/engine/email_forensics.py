from __future__ import annotations

import email
import email.policy
import json
import re
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import getaddresses, parsedate_to_datetime
from pathlib import Path
from typing import Any

from backend.engine.safety_gate import extract_safe_html_features, sanitize_untrusted_text
from backend.schemas import AuthResult, EvidenceItem, HeaderForensicsResult, ReceivedHop

_BRANDS_PATH = Path(__file__).resolve().parent.parent / "config" / "brands.json"
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\[([0-9a-fA-F:]+)\]")
_AUTH_TOKEN_RE = re.compile(r"\b(spf|dkim|dmarc|arc)=([a-zA-Z0-9_-]+)", re.I)
_EMAIL_IN_TEXT_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")

_TWO_PART_TLDS = {"co.uk", "co.in", "org.uk", "com.au", "ac.in", "gov.in", "co.jp"}


def load_brands() -> list[dict[str, Any]]:
    with _BRANDS_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def registered_domain(domain: str) -> str:
    """Return organizational/registered domain (eTLD+1 heuristic without network PSL fetch)."""
    d = (domain or "").strip().lower().strip(".")
    if not d or "." not in d:
        return d
    parts = d.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in _TWO_PART_TLDS:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _parse_addr(header_val: str) -> tuple[str, str, str]:
    pairs = getaddresses([header_val or ""])
    if not pairs:
        return "", "", ""
    display, addr = pairs[0]
    addr = addr.strip().lower()
    domain = addr.split("@", 1)[1] if "@" in addr else ""
    return display.strip(), addr, domain


def _parse_received_hop(raw_val: str, index: int) -> tuple[ReceivedHop, datetime | None]:
    from_m = re.search(r"\bfrom\s+([^\s(]+)", raw_val, re.I)
    by_m = re.search(r"\bby\s+([^\s(;]+)", raw_val, re.I)
    with_m = re.search(r"\bwith\s+([A-Za-z0-9_-]+)", raw_val, re.I)
    ip_m = _IP_RE.search(raw_val)
    relay_ip = ""
    if ip_m:
        relay_ip = ip_m.group(1) if ip_m.group(1) else ip_m.group(0)

    dt: datetime | None = None
    ts_utc = ""
    if ";" in raw_val:
        date_part = raw_val.rsplit(";", 1)[-1].strip()
        try:
            dt = parsedate_to_datetime(date_part)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            dt = dt.astimezone(timezone.utc)
            ts_utc = dt.isoformat()
        except Exception:
            dt = None

    hop = ReceivedHop(
        hop_index=index,
        from_host=from_m.group(1) if from_m else "",
        by_host=by_m.group(1) if by_m else "",
        with_proto=with_m.group(1) if with_m else "",
        relay_ip=relay_ip,
        timestamp_utc=ts_utc,
        raw_header=" ".join(raw_val.split())[:350],
    )
    return hop, dt


def _extract_bodies(msg: EmailMessage) -> tuple[str, str]:
    plain_parts: list[str] = []
    html_parts: list[str] = []
    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disp = str(part.get("Content-Disposition") or "").lower()
            if "attachment" in disp:
                continue
            ctype = part.get_content_type()
            try:
                content = part.get_content()
            except Exception:
                payload = part.get_payload(decode=True) or b""
                content = payload.decode("utf-8", errors="replace")
            if not isinstance(content, str):
                continue
            if ctype == "text/plain":
                plain_parts.append(content)
            elif ctype == "text/html":
                html_parts.append(content)
    else:
        ctype = msg.get_content_type()
        try:
            content = msg.get_content()
        except Exception:
            payload = msg.get_payload(decode=True) or b""
            content = payload.decode("utf-8", errors="replace")
        if isinstance(content, str):
            if ctype == "text/html":
                html_parts.append(content)
            else:
                plain_parts.append(content)
    return "\n".join(plain_parts), "\n".join(html_parts)


def analyze_email_headers(
    raw_bytes: bytes,
    input_mode: str,
    evidence_counter_start: int = 1,
) -> tuple[EmailMessage, HeaderForensicsResult, str, dict[str, Any], list[EvidenceItem]]:
    """Parse MIME message, verify header alignment/auth claims, and reconstruct Received hops."""
    msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)

    # Check if raw paste lacked transport headers (plain body pasted directly)
    header_keys = {k.lower() for k in msg.keys()}
    has_transport = bool(header_keys & {"from", "received", "authentication-results", "return-path", "message-id"})

    if not has_transport and input_mode == "raw_paste":
        # Treat entire payload as body text when pasted without RFC headers
        body_text_raw = raw_bytes.decode("utf-8", errors="replace")
        html_raw = body_text_raw if "<html" in body_text_raw.lower() or "<a " in body_text_raw.lower() else ""
    else:
        body_text_raw, html_raw = _extract_bodies(msg)

    html_features = extract_safe_html_features(html_raw)
    combined_text = "\n".join(p for p in [body_text_raw.strip(), html_features["visible_text"].strip()] if p)
    sanitized_text, _ = sanitize_untrusted_text(combined_text)

    from_display, from_addr, from_dom = _parse_addr(str(msg.get("From") or ""))
    _, reply_addr, reply_dom = _parse_addr(str(msg.get("Reply-To") or ""))
    _, ret_addr, ret_dom = _parse_addr(str(msg.get("Return-Path") or ""))
    message_id = str(msg.get("Message-ID") or "").strip()
    date_hdr = str(msg.get("Date") or "").strip()
    subject = str(msg.get("Subject") or "").strip()

    from_reg = registered_domain(from_dom)
    ret_reg = registered_domain(ret_dom)
    reply_reg = registered_domain(reply_dom)
    mid_dom = message_id.strip("<>").split("@", 1)[1].lower() if "@" in message_id else ""
    mid_reg = registered_domain(mid_dom)

    alignment = {
        "from_vs_return_path": bool(from_reg and ret_reg and from_reg == ret_reg) if ret_reg else True,
        "from_vs_reply_to": bool(from_reg and reply_reg and from_reg == reply_reg) if reply_reg else True,
        "from_vs_message_id": bool(from_reg and mid_reg and from_reg == mid_reg) if mid_reg else True,
    }

    # Parse Authentication-Results / ARC-Authentication-Results / Received-SPF claims
    auth_headers = (
        list(msg.get_all("Authentication-Results", []))
        + list(msg.get_all("ARC-Authentication-Results", []))
    )
    auth_map: dict[str, tuple[str, str]] = {}
    for ah in auth_headers:
        ah_str = str(ah)
        for mech, status in _AUTH_TOKEN_RE.findall(ah_str):
            key = mech.upper()
            if key not in auth_map:
                auth_map[key] = (status.lower(), " ".join(ah_str.split())[:240])

    spf_hdr = msg.get("Received-SPF")
    if "SPF" not in auth_map and spf_hdr:
        spf_str = str(spf_hdr)
        st = spf_str.strip().split()[0].lower() if spf_str.strip() else "unknown"
        auth_map["SPF"] = (st, " ".join(spf_str.split())[:240])

    auth_results = [
        AuthResult(
            mechanism=mech,  # type: ignore[arg-type]
            status=auth_map[mech][0] if mech in auth_map else "missing",
            detail=auth_map[mech][1] if mech in auth_map else f"No {mech} record present in headers.",
        )
        for mech in ("SPF", "DKIM", "DMARC", "ARC")
    ]

    # Chronological Received: hops (headers are newest-first -> reverse)
    raw_received = list(reversed(msg.get_all("Received", [])))
    hops: list[ReceivedHop] = []
    prev_dt: datetime | None = None
    for idx, rval in enumerate(raw_received, start=1):
        hop, dt = _parse_received_hop(str(rval), idx)
        if dt is not None and prev_dt is not None:
            hop.delay_seconds = round((dt - prev_dt).total_seconds(), 2)
        if dt is not None:
            prev_dt = dt
        hops.append(hop)

    # Display name brand / embedded-email spoofing check
    brands = load_brands()
    display_spoof: dict[str, str] | None = None
    disp_lower = from_display.lower()
    embedded_m = _EMAIL_IN_TEXT_RE.search(from_display)
    if embedded_m and registered_domain(embedded_m.group(1)) != from_reg:
        display_spoof = {
            "type": "embedded_email_in_display_name",
            "claimed": embedded_m.group(0),
            "actual_domain": from_dom,
        }
    else:
        for b in brands:
            official = [registered_domain(d) for d in b["official_domains"]]
            if from_reg in official:
                continue
            if any(re.search(rf"\b{re.escape(kw)}\b", disp_lower) for kw in b["keywords"]):
                display_spoof = {
                    "type": "brand_display_name_spoof",
                    "claimed": b["brand"],
                    "actual_domain": from_dom or "(missing)",
                }
                break

    raw_headers = [{"name": k, "value": str(v)} for k, v in list(msg.items())[:60]]

    evidence: list[EvidenceItem] = []
    ev_num = evidence_counter_start

    def add_ev(severity: str, title: str, detail: str, plain: str, snippet: str, weight: int, epistemic: str, cat: str) -> None:
        nonlocal ev_num
        evidence.append(
            EvidenceItem(
                id=f"EVID-{ev_num:02d}",
                pillar="headers",
                severity=severity,  # type: ignore[arg-type]
                title=title,
                detail=detail,
                plain_english=plain,
                artifact_snippet=snippet[:300],
                weight=weight,
                confidence="High" if has_transport else "Low",
                epistemic_type=epistemic,  # type: ignore[arg-type]
                category=cat,
            )
        )
        ev_num += 1

    if not has_transport:
        add_ev(
            "info",
            "Missing SMTP Transport Headers",
            "Input lacks Received/From/Authentication-Results headers. Forensic confidence is reduced.",
            "Only the message text was pasted without technical email headers, so we cannot verify who actually sent it.",
            "input_mode=raw_paste (no RFC 5322 headers)",
            0,
            "deterministic_fact",
            "missing_headers",
        )
    else:
        if display_spoof:
            add_ev(
                "high",
                f"Display-Name Spoofing ({display_spoof['claimed']})",
                f"Display name references '{display_spoof['claimed']}' while actual sender domain is '{display_spoof['actual_domain']}'.",
                f"The visible sender name says '{display_spoof['claimed']}', but the real email address comes from '{display_spoof['actual_domain']}'.",
                f"From: {from_display} <{from_addr}>",
                20,
                "deterministic_fact",
                "display_spoof",
            )
        if from_dom:
            from backend.engine.url_domain_intel import _check_brand_impersonation, _normalize_confusables

            f_skel, _, _ = _normalize_confusables(from_dom)
            f_brand, f_type, _ = _check_brand_impersonation(from_dom, f_skel, brands)
            if f_brand:
                add_ev(
                    "critical" if f_type in ("homograph", "typosquat") else "high",
                    f"Sender Domain Brand Impersonation ({f_brand} — {f_type})",
                    f"Sender domain '{from_reg}' mimics protected brand '{f_brand}' via {f_type}.",
                    f"The sender's email domain '{from_reg}' looks like a fake copy of '{f_brand}'.",
                    f"From: {from_addr}",
                    22 if f_type in ("homograph", "typosquat") else 18,
                    "static_heuristic",
                    f"sender_brand_{f_type}",
                )
        if not alignment["from_vs_return_path"]:
            add_ev(
                "high",
                "From vs. Return-Path Domain Mismatch",
                f"Visible From domain ({from_reg}) does not align with bounce Return-Path domain ({ret_reg}).",
                f"The hidden return address ({ret_reg}) does not match the sender address shown to you ({from_reg}).",
                f"From: {from_addr} | Return-Path: {ret_addr}",
                16,
                "deterministic_fact",
                "return_path_mismatch",
            )
        if not alignment["from_vs_reply_to"]:
            add_ev(
                "high",
                "From vs. Reply-To Domain Mismatch",
                f"Replies are redirected to '{reply_addr}' instead of sender domain '{from_reg}'.",
                f"If you hit Reply, your message goes to a different address ({reply_addr}) instead of the apparent sender.",
                f"From: {from_addr} | Reply-To: {reply_addr}",
                18,
                "deterministic_fact",
                "reply_to_mismatch",
            )
        for ar in auth_results:
            if ar.mechanism in ("SPF", "DKIM", "DMARC") and ar.status in ("fail", "softfail", "permerror"):
                add_ev(
                    "high" if ar.mechanism == "DMARC" or ar.status == "fail" else "medium",
                    f"{ar.mechanism} Header Reports '{ar.status}'",
                    f"Recorded header claim indicates {ar.mechanism}={ar.status}. (Header claim; unverified without live DNS.)",
                    f"The mail server noted that the sender failed the {ar.mechanism} identity check ({ar.status}).",
                    ar.detail,
                    16 if ar.mechanism == "DMARC" else 12,
                    "header_claim",
                    f"{ar.mechanism.lower()}_fail",
                )
        for hop in hops:
            if hop.delay_seconds is not None and (hop.delay_seconds < -5 or hop.delay_seconds > 3600):
                add_ev(
                    "low",
                    f"Anomalous Relay Delay at Hop #{hop.hop_index}",
                    f"Inter-hop delta of {hop.delay_seconds}s detected (clock skew or queued relay; routing metadata only).",
                    "There was an unusual time gap while this email traveled between mail servers.",
                    hop.raw_header,
                    5,
                    "deterministic_fact",
                    "hop_delay_anomaly",
                )

    header_res = HeaderForensicsResult(
        from_display=from_display,
        from_address=from_addr,
        from_domain=from_dom,
        reply_to_address=reply_addr,
        reply_to_domain=reply_dom,
        return_path_address=ret_addr,
        return_path_domain=ret_dom,
        message_id=message_id,
        date=date_hdr,
        subject=subject,
        has_transport_headers=has_transport,
        alignment=alignment,
        auth_results=auth_results,
        received_hops=hops,
        display_name_spoof=display_spoof,
        raw_headers=raw_headers,
    )
    return msg, header_res, sanitized_text, html_features, evidence
