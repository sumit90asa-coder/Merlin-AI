from __future__ import annotations

import asyncio
import os
import time
from typing import Any

import httpx

from backend.schemas import AttachmentFinding, EvidenceItem, UrlFinding
from backend.services.supabase_client import get_vt_cache, set_vt_cache

_VT_BASE = "https://www.virustotal.com/api/v3"
_MIN_SPACING_SEC = 15.2  # 4 req/min public tier spacing guard
_LAST_REQUEST_TS = 0.0
_RATE_LOCK = asyncio.Lock()


def is_vt_configured() -> bool:
    return bool(os.getenv("VT_API_KEY", "").strip())


async def _vt_get(endpoint: str, cache_key: str, resource_type: str, resource_value: str) -> dict[str, Any]:
    global _LAST_REQUEST_TS

    cached = get_vt_cache(cache_key)
    if cached is not None:
        return {**cached, "cached": True}

    api_key = os.getenv("VT_API_KEY", "").strip()
    if not api_key:
        return {
            "status": "offline_disabled",
            "malicious": 0,
            "suspicious": 0,
            "harmless": 0,
            "plain_english": "Offline mode active (VirusTotal API key not configured).",
        }

    async with _RATE_LOCK:
        now = time.monotonic()
        elapsed = now - _LAST_REQUEST_TS
        if _LAST_REQUEST_TS > 0 and elapsed < _MIN_SPACING_SEC:
            # Skip waiting multiple seconds in single HTTP request if another call just hit VT
            return {
                "status": "rate_limited",
                "malicious": 0,
                "suspicious": 0,
                "harmless": 0,
                "plain_english": "Skipped to respect VirusTotal 4 req/min rate limit (15.2s spacing).",
            }
        _LAST_REQUEST_TS = time.monotonic()

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(f"{_VT_BASE}{endpoint}", headers={"x-apikey": api_key})
        if resp.status_code == 404:
            result = {
                "status": "not_found",
                "malicious": 0,
                "suspicious": 0,
                "harmless": 0,
                "plain_english": "No record found in VirusTotal (absence of a hit is not proof of safety).",
            }
        elif resp.status_code == 200:
            stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            mal = int(stats.get("malicious", 0))
            susp = int(stats.get("suspicious", 0))
            harm = int(stats.get("harmless", 0))
            plain = (
                f"Flagged by {mal} security vendor(s) as malicious"
                + (f" and {susp} as suspicious." if susp else ".")
                if mal > 0 or susp > 0
                else f"0 security vendors flagged this ({harm} marked harmless)."
            )
            result = {
                "status": "ok",
                "malicious": mal,
                "suspicious": susp,
                "harmless": harm,
                "plain_english": plain,
            }
        else:
            result = {
                "status": f"http_{resp.status_code}",
                "malicious": 0,
                "suspicious": 0,
                "harmless": 0,
                "plain_english": f"VirusTotal returned HTTP {resp.status_code}; offline analysis unaffected.",
            }
    except Exception:
        result = {
            "status": "offline_fallback",
            "malicious": 0,
            "suspicious": 0,
            "harmless": 0,
            "plain_english": "VirusTotal unreachable; offline forensic analysis completed safely.",
        }

    if result.get("status") in ("ok", "not_found"):
        set_vt_cache(cache_key, resource_type, resource_value, result)
    return result


async def lookup_domain(domain: str) -> dict[str, Any]:
    dom = (domain or "").strip().lower()
    return await _vt_get(f"/domains/{dom}", f"domain:{dom}", "domain", dom)


async def lookup_file_hash(sha256: str, filename: str = "") -> dict[str, Any]:
    digest = (sha256 or "").strip().lower()
    res = await _vt_get(f"/files/{digest}", f"file:{digest}", "file", digest)
    if filename:
        res["filename"] = filename
    return res


async def enrich_with_virustotal(
    urls: list[UrlFinding],
    attachments: list[AttachmentFinding],
    evidence_counter_start: int = 1,
) -> tuple[bool, list[EvidenceItem]]:
    """Optionally enrich file SHA-256 hashes and normalized domains via VirusTotal v3."""
    if not is_vt_configured():
        return False, []

    evidence: list[EvidenceItem] = []
    ev_num = evidence_counter_start

    for af in attachments[:3]:
        rep = await lookup_file_hash(af.sha256, af.filename)
        af.vt_reputation = rep
        mal = int(rep.get("malicious", 0) or 0)
        if mal > 0:
            eid = f"EVID-{ev_num:02d}"
            ev_num += 1
            af.evidence_ids.append(eid)
            evidence.append(
                EvidenceItem(
                    id=eid,
                    pillar="threat_intel",
                    severity="critical",
                    title=f"VirusTotal File Detection ({af.filename})",
                    detail=f"VirusTotal flagged SHA-256 ({mal} engine(s) malicious).",
                    plain_english=f"Multiple antivirus engines on VirusTotal recognize '{af.filename}' as dangerous.",
                    artifact_snippet=f"sha256={af.sha256}",
                    weight=22,
                    confidence="High",
                    epistemic_type="threat_intel",
                    category="vt_file_hit",
                )
            )

    seen_domains: set[str] = set()
    for uf in urls[:5]:
        dom = uf.registered_domain
        if not dom or uf.is_ip_literal or dom in seen_domains:
            continue
        seen_domains.add(dom)
        rep = await lookup_domain(dom)
        uf.vt_reputation = rep
        mal = int(rep.get("malicious", 0) or 0)
        if mal > 0:
            eid = f"EVID-{ev_num:02d}"
            ev_num += 1
            uf.evidence_ids.append(eid)
            evidence.append(
                EvidenceItem(
                    id=eid,
                    pillar="threat_intel",
                    severity="high",
                    title=f"VirusTotal Domain Detection ({dom})",
                    detail=f"VirusTotal flagged domain '{dom}' ({mal} engine(s) malicious).",
                    plain_english=f"Security scanners on VirusTotal flag the website '{dom}' as malicious.",
                    artifact_snippet=dom,
                    weight=18,
                    confidence="High",
                    epistemic_type="threat_intel",
                    category="vt_domain_hit",
                )
            )

    return True, evidence
