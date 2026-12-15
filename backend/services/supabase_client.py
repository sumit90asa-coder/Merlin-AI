from __future__ import annotations

import os
from typing import Any

from backend.schemas import AnalysisReport, VoiceAnalysisReport

_MEMORY_HISTORY: dict[str, dict[str, Any]] = {}
_MEMORY_VOICE_HISTORY: dict[str, dict[str, Any]] = {}
_MEMORY_VT_CACHE: dict[str, dict[str, Any]] = {}
_SUPABASE_CLIENT: Any = None
_SUPABASE_INIT_DONE = False


def _get_client() -> Any:
    global _SUPABASE_CLIENT, _SUPABASE_INIT_DONE
    if _SUPABASE_INIT_DONE:
        return _SUPABASE_CLIENT
    _SUPABASE_INIT_DONE = True

    url = os.getenv("SUPABASE_URL", "").strip()
    key = (
        os.getenv("SUPABASE_SECRET_KEY")
        or os.getenv("SUPABASE_SERVICE_ROLE_KEY")
        or os.getenv("SUPABASE_SERVICE_KEY")
        or os.getenv("SUPABASE_PUBLISHABLE_KEY")
        or os.getenv("SUPABASE_ANON_KEY")
        or ""
    ).strip()
    if not url or not key:
        return None
    try:
        from supabase import create_client  # type: ignore

        _SUPABASE_CLIENT = create_client(url, key)
    except Exception:
        _SUPABASE_CLIENT = None
    return _SUPABASE_CLIENT


def is_supabase_configured() -> bool:
    return _get_client() is not None


def resolve_user_from_jwt(authorization: str | None) -> dict[str, str] | None:
    """Verify Bearer JWT via Supabase Auth and return {'user_id', 'email'}, or None in guest/offline mode."""
    if not authorization or not authorization.lower().startswith("bearer "):
        return None
    token = authorization.split(" ", 1)[1].strip()
    if not token:
        return None
    client = _get_client()
    if not client:
        return None
    try:
        res = client.auth.get_user(token)
        user = getattr(res, "user", None)
        uid = getattr(user, "id", None) if user else None
        if not uid:
            return None
        return {"user_id": str(uid), "email": str(getattr(user, "email", "") or "")}
    except Exception:
        return None


def resolve_user_id_from_jwt(authorization: str | None) -> str | None:
    """Resolve Supabase user UUID from Bearer JWT when configured; returns None in guest/offline mode."""
    info = resolve_user_from_jwt(authorization)
    return info["user_id"] if info else None


def save_investigation(report: AnalysisReport, user_id: str | None = None) -> bool:
    """Persist AnalysisReport to in-memory cache and Supabase if configured."""
    payload = report.model_dump()
    _MEMORY_HISTORY[report.investigation_id] = {"user_id": user_id, "report": payload}
    if len(_MEMORY_HISTORY) > 100:
        oldest = next(iter(_MEMORY_HISTORY))
        _MEMORY_HISTORY.pop(oldest, None)

    client = _get_client()
    if not client:
        return False
    try:
        client.table("investigations").upsert(
            {
                "id": report.investigation_id,
                "user_id": user_id,
                "input_mode": report.input_mode,
                "subject": report.headers.subject[:250],
                "sender": report.headers.from_address[:250],
                "risk_score": report.risk_score,
                "verdict": report.verdict,
                "confidence": report.confidence,
                "report_json": payload,
            }
        ).execute()
        return True
    except Exception:
        return False


def get_investigation(investigation_id: str, user_id: str | None = None) -> AnalysisReport | None:
    entry = _MEMORY_HISTORY.get(investigation_id)
    if entry:
        if entry["user_id"] is None or entry["user_id"] == user_id:
            return AnalysisReport.model_validate(entry["report"])
    client = _get_client()
    if not client:
        return None
    try:
        res = client.table("investigations").select("user_id, report_json").eq("id", investigation_id).limit(1).execute()
        if res.data:
            row = res.data[0]
            if row.get("user_id") is None or row.get("user_id") == user_id:
                return AnalysisReport.model_validate(row["report_json"])
    except Exception:
        return None
    return None


def delete_investigation(investigation_id: str, user_id: str | None = None) -> bool:
    """Delete an investigation from local memory and Supabase (respecting ownership)."""
    deleted = False
    entry = _MEMORY_HISTORY.get(investigation_id)
    if entry and (entry["user_id"] is None or entry["user_id"] == user_id):
        _MEMORY_HISTORY.pop(investigation_id, None)
        deleted = True

    client = _get_client()
    if client:
        try:
            row_res = (
                client.table("investigations")
                .select("user_id")
                .eq("id", investigation_id)
                .limit(1)
                .execute()
            )
            if row_res.data:
                row_uid = row_res.data[0].get("user_id")
                if row_uid is None or row_uid == user_id:
                    client.table("investigations").delete().eq("id", investigation_id).execute()
                    deleted = True
        except Exception:
            pass
    return deleted


def list_investigations(limit: int = 20, user_id: str | None = None) -> list[dict[str, Any]]:
    client = _get_client()
    if client:
        try:
            query = (
                client.table("investigations")
                .select("id, input_mode, subject, sender, risk_score, verdict, confidence, created_at, user_id")
                .order("created_at", desc=True)
                .limit(limit)
            )
            res = query.execute()
            if res.data is not None:
                return [
                    {k: v for k, v in row.items() if k != "user_id"}
                    for row in res.data
                    if row.get("user_id") is None or row.get("user_id") == user_id
                ]
        except Exception:
            pass

    items = [
        e["report"]
        for e in _MEMORY_HISTORY.values()
        if e["user_id"] is None or e["user_id"] == user_id
    ][-limit:]
    items.reverse()
    return [
        {
            "id": r["investigation_id"],
            "input_mode": r["input_mode"],
            "subject": r["headers"]["subject"],
            "sender": r["headers"]["from_address"],
            "risk_score": r["risk_score"],
            "verdict": r["verdict"],
            "confidence": r["confidence"],
            "created_at": r["analyzed_at"],
        }
        for r in items
    ]


def get_vt_cache(cache_key: str) -> dict[str, Any] | None:
    if cache_key in _MEMORY_VT_CACHE:
        return _MEMORY_VT_CACHE[cache_key]
    client = _get_client()
    if not client:
        return None
    try:
        res = client.table("vt_cache").select("result_json").eq("cache_key", cache_key).limit(1).execute()
        if res.data:
            _MEMORY_VT_CACHE[cache_key] = res.data[0]["result_json"]
            return res.data[0]["result_json"]
    except Exception:
        pass


def save_voice_investigation(report: VoiceAnalysisReport, user_id: str | None = None) -> None:
    """Persist VoiceAnalysisReport to bounded in-memory history (isolated from email SQL schema)."""
    _MEMORY_VOICE_HISTORY[report.investigation_id] = {"user_id": user_id, "report": report.model_dump()}
    if len(_MEMORY_VOICE_HISTORY) > 100:
        oldest = next(iter(_MEMORY_VOICE_HISTORY))
        _MEMORY_VOICE_HISTORY.pop(oldest, None)


def get_voice_investigation(investigation_id: str, user_id: str | None = None) -> VoiceAnalysisReport | None:
    entry = _MEMORY_VOICE_HISTORY.get(investigation_id)
    if entry and (entry["user_id"] is None or entry["user_id"] == user_id):
        return VoiceAnalysisReport.model_validate(entry["report"])
    return None


def delete_voice_investigation(investigation_id: str, user_id: str | None = None) -> bool:
    entry = _MEMORY_VOICE_HISTORY.get(investigation_id)
    if entry and (entry["user_id"] is None or entry["user_id"] == user_id):
        _MEMORY_VOICE_HISTORY.pop(investigation_id, None)
        return True
    return False


def list_voice_investigations(limit: int = 25, user_id: str | None = None) -> list[dict[str, Any]]:
    items = [
        e["report"]
        for e in _MEMORY_VOICE_HISTORY.values()
        if e["user_id"] is None or e["user_id"] == user_id
    ][-limit:]
    items.reverse()
    return [
        {
            "id": r["investigation_id"],
            "filename": r["filename"],
            "risk_score": r["risk_score"],
            "risk_category": r["risk_category"],
            "classification": r["classification"],
            "duration_seconds": r["duration_seconds"],
            "analyzed_at": r["analyzed_at"],
        }
        for r in items
    ]
    return None


def set_vt_cache(cache_key: str, resource_type: str, resource_value: str, result_json: dict[str, Any]) -> None:
    _MEMORY_VT_CACHE[cache_key] = result_json
    client = _get_client()
    if not client:
        return
    try:
        client.table("vt_cache").upsert(
            {
                "cache_key": cache_key,
                "resource_type": resource_type,
                "resource_value": resource_value,
                "result_json": result_json,
            }
        ).execute()
    except Exception:
        pass


def save_voice_investigation(report: VoiceAnalysisReport, user_id: str | None = None) -> None:
    """Persist VoiceAnalysisReport to bounded in-memory history (isolated from email SQL schema)."""
    _MEMORY_VOICE_HISTORY[report.investigation_id] = {"user_id": user_id, "report": report.model_dump()}
    if len(_MEMORY_VOICE_HISTORY) > 100:
        oldest = next(iter(_MEMORY_VOICE_HISTORY))
        _MEMORY_VOICE_HISTORY.pop(oldest, None)


def get_voice_investigation(investigation_id: str, user_id: str | None = None) -> VoiceAnalysisReport | None:
    entry = _MEMORY_VOICE_HISTORY.get(investigation_id)
    if entry and (entry["user_id"] is None or entry["user_id"] == user_id):
        return VoiceAnalysisReport.model_validate(entry["report"])
    return None


def delete_voice_investigation(investigation_id: str, user_id: str | None = None) -> bool:
    entry = _MEMORY_VOICE_HISTORY.get(investigation_id)
    if entry and (entry["user_id"] is None or entry["user_id"] == user_id):
        _MEMORY_VOICE_HISTORY.pop(investigation_id, None)
        return True
    return False


def list_voice_investigations(limit: int = 25, user_id: str | None = None) -> list[dict[str, Any]]:
    items = [
        e["report"]
        for e in _MEMORY_VOICE_HISTORY.values()
        if e["user_id"] is None or e["user_id"] == user_id
    ][-limit:]
    items.reverse()
    return [
        {
            "id": r["investigation_id"],
            "filename": r["filename"],
            "risk_score": r["risk_score"],
            "risk_category": r["risk_category"],
            "classification": r["classification"],
            "duration_seconds": r["duration_seconds"],
            "analyzed_at": r["analyzed_at"],
        }
        for r in items
    ]
