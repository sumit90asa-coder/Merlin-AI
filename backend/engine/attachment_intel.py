from __future__ import annotations

import hashlib
import io
import os
import re
import zipfile
from email.message import EmailMessage

import defusedxml.ElementTree as DefusedET

from backend.schemas import AttachmentFinding, EvidenceItem

MAX_ZIP_MEMBERS = 50
MAX_ZIP_UNCOMPRESSED = 25 * 1024 * 1024  # 25 MB zip-bomb cap

_DANGEROUS_EXTS = {
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse",
    ".wsf", ".hta", ".lnk", ".iso", ".img", ".msi", ".docm", ".xlsm", ".pptm",
}
_HTML_SVG_EXTS = {".html", ".htm", ".svg", ".xhtml"}

_MAGIC_SIGNATURES: list[tuple[bytes, str, set[str]]] = [
    (b"MZ", "Windows PE/Executable", {".exe", ".dll", ".scr", ".sys"}),
    (b"\x7fELF", "Linux ELF Executable", {".elf", ".bin", ""}),
    (b"%PDF-", "PDF Document", {".pdf"}),
    (b"PK\x03\x04", "ZIP / OOXML Archive", {".zip", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm"}),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE2 Compound Document", {".doc", ".xls", ".ppt", ".msg"}),
    (b"\x89PNG\r\n\x1a\n", "PNG Image", {".png"}),
    (b"\xff\xd8\xff", "JPEG Image", {".jpg", ".jpeg"}),
    (b"GIF8", "GIF Image", {".gif"}),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "Windows Shortcut (LNK)", {".lnk"}),
    (b"{\\rtf", "Rich Text Format (RTF)", {".rtf"}),
]

_SCRIPT_LURE_PATTERNS = [
    (re.compile(r"<script\b", re.I), "Embedded <script> tag"),
    (re.compile(r"\b(atob|fromCharCode|eval)\s*\(", re.I), "Obfuscated JS execution primitive"),
    (re.compile(r"new\s+Blob\s*\(|createObjectURL", re.I), "HTML smuggling Blob/createObjectURL indicator"),
    (re.compile(r"\bon(?:load|error|click)\s*=", re.I), "Inline HTML/SVG event handler"),
    (re.compile(r"WScript\.Shell|powershell\s+-enc|cmd\.exe", re.I), "System shell/scripting indicator"),
    (re.compile(r"<form\b[^>]*>|type=['\"]?password['\"]?", re.I), "Credential form lure inside attachment"),
]


def _detect_magic_type(data: bytes) -> tuple[str, set[str] | None]:
    head = data[:512].lstrip()
    for sig, label, exts in _MAGIC_SIGNATURES:
        if data.startswith(sig):
            return label, exts
    head_lower = head.lower()
    if head_lower.startswith((b"<!doctype html", b"<html", b"<script")):
        return "HTML/Script Document", {".html", ".htm", ".xhtml"}
    if head_lower.startswith(b"<svg") or b"<svg" in head_lower[:200]:
        return "SVG Vector Graphic", {".svg"}
    if all(b in b"\t\n\r" or 32 <= b <= 126 for b in data[:256]) and data:
        return "Plain Text / Script", None
    return "Unknown Binary", None


def analyze_attachments(
    msg: EmailMessage,
    evidence_counter_start: int = 1,
) -> tuple[list[AttachmentFinding], list[EvidenceItem]]:
    """Inspect MIME attachment parts statically with magic-byte, archive, and smuggling checks."""
    findings: list[AttachmentFinding] = []
    evidence: list[EvidenceItem] = []
    ev_num = evidence_counter_start

    def add_ev(severity: str, title: str, detail: str, plain: str, snippet: str, weight: int, cat: str) -> str:
        nonlocal ev_num
        eid = f"EVID-{ev_num:02d}"
        evidence.append(
            EvidenceItem(
                id=eid,
                pillar="attachments",
                severity=severity,  # type: ignore[arg-type]
                title=title,
                detail=detail,
                plain_english=plain,
                artifact_snippet=snippet[:300],
                weight=weight,
                confidence="High",
                epistemic_type="deterministic_fact",
                category=cat,
            )
        )
        ev_num += 1
        return eid

    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        disp = str(part.get("Content-Disposition") or "").lower()
        ctype = part.get_content_type().lower()

        if not filename and "attachment" not in disp:
            continue
        filename = os.path.basename(filename or "unnamed_attachment.bin")
        payload = part.get_payload(decode=True) or b""
        sha256 = hashlib.sha256(payload).hexdigest()
        size_bytes = len(payload)

        lower_name = filename.lower()
        parts = [p for p in lower_name.split(".") if p]
        final_ext = f".{parts[-1]}" if len(parts) >= 2 else ""
        double_ext = len(parts) >= 3 and (
            final_ext in (_DANGEROUS_EXTS | _HTML_SVG_EXTS)
            or f".{parts[-2]}" in {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt"}
        )

        detected_type, expected_exts = _detect_magic_type(payload)
        mime_mismatch = (
            ("pdf" in ctype and detected_type != "PDF Document")
            or (ctype.startswith("image/") and "Image" not in detected_type and "SVG" not in detected_type)
            or ("zip" in ctype and detected_type != "ZIP / OOXML Archive")
        )
        ext_mismatch = bool(
            (expected_exts is not None and final_ext and final_ext not in expected_exts) or mime_mismatch
        )

        indicators: list[str] = []
        ev_ids: list[str] = []
        is_archive = False
        archive_members: list[str] = []
        archive_truncated = False

        if double_ext:
            indicators.append(f"Double extension detected: {filename}")
            ev_ids.append(
                add_ev(
                    "critical",
                    f"Double-Extension Attachment ({filename})",
                    f"Filename '{filename}' disguises a '{final_ext}' payload behind an apparent document extension.",
                    f"The attachment '{filename}' pretends to be a safe document, but its real file ending is '{final_ext}'.",
                    f"filename={filename} mime={ctype} sha256={sha256[:16]}...",
                    24,
                    "double_extension",
                )
            )
        if ext_mismatch:
            indicators.append(f"Magic signature '{detected_type}' mismatches '{final_ext}' extension")
            ev_ids.append(
                add_ev(
                    "critical",
                    f"Magic-Byte vs. Extension Mismatch ({filename})",
                    f"Header bytes identify '{detected_type}', contradicting filename extension '{final_ext}' (declared MIME: '{ctype}').",
                    f"The attachment '{filename}' is secretly a {detected_type} disguised as a different file type.",
                    f"filename={filename} detected={detected_type} declared={ctype}",
                    22,
                    "magic_mismatch",
                )
            )
        if final_ext in _DANGEROUS_EXTS:
            indicators.append(f"Executable / macro-capable extension '{final_ext}'")
            ev_ids.append(
                add_ev(
                    "high",
                    f"High-Risk Attachment Type ({final_ext})",
                    f"Attachment '{filename}' uses executable or macro-enabled extension '{final_ext}'.",
                    f"Opening '{filename}' could run programs or macros on your device.",
                    f"filename={filename} sha256={sha256[:16]}...",
                    20,
                    "dangerous_extension",
                )
            )
        if final_ext in _HTML_SVG_EXTS or detected_type in ("HTML/Script Document", "SVG Vector Graphic"):
            text_sample = payload[:120000].decode("utf-8", errors="ignore")
            hits = [label for pat, label in _SCRIPT_LURE_PATTERNS if pat.search(text_sample)]
            if final_ext == ".svg" or detected_type == "SVG Vector Graphic":
                try:
                    DefusedET.fromstring(text_sample)
                except DefusedET.EntitiesForbidden:
                    hits.append("Unsafe XML entity expansion in SVG")
                except Exception:
                    pass
            if hits:
                indicators.extend(hits)
                ev_ids.append(
                    add_ev(
                        "critical",
                        f"HTML Smuggling / Script Lure in {filename}",
                        f"Static inspection found suspicious active patterns: {', '.join(hits)}.",
                        f"The attachment '{filename}' contains hidden web scripts or fake login forms.",
                        f"filename={filename} indicators={hits}",
                        24,
                        "html_smuggling",
                    )
                )

        if detected_type == "ZIP / OOXML Archive" and final_ext == ".zip":
            is_archive = True
            try:
                with zipfile.ZipFile(io.BytesIO(payload)) as zf:
                    total_uncomp = 0
                    for idx, info in enumerate(zf.infolist()):
                        if idx >= MAX_ZIP_MEMBERS:
                            archive_truncated = True
                            break
                        total_uncomp += info.file_size
                        if total_uncomp > MAX_ZIP_UNCOMPRESSED:
                            archive_truncated = True
                            indicators.append("Archive uncompressed size exceeded 25 MB zip-bomb cap")
                            break
                        archive_members.append(info.filename)
                        m_ext = os.path.splitext(info.filename.lower())[1]
                        if m_ext in (_DANGEROUS_EXTS | _HTML_SVG_EXTS):
                            indicators.append(f"Dangerous archive member: {info.filename}")
                    if any("Dangerous archive member" in ind for ind in indicators):
                        ev_ids.append(
                            add_ev(
                                "high",
                                f"Dangerous Payload Inside ZIP ({filename})",
                                "Archive contains executable, script, or HTML smuggling file(s).",
                                f"Inside the ZIP file '{filename}' there is a risky script or executable file.",
                                ", ".join(archive_members[:8]),
                                20,
                                "archive_payload",
                            )
                        )
            except Exception:
                indicators.append("Malformed or encrypted ZIP container")

        findings.append(
            AttachmentFinding(
                filename=filename,
                declared_mime=ctype,
                detected_type=detected_type,
                sha256=sha256,
                size_bytes=size_bytes,
                extension_mismatch=ext_mismatch,
                double_extension=double_ext,
                is_archive=is_archive,
                archive_members=archive_members,
                archive_truncated=archive_truncated,
                indicators=indicators,
                evidence_ids=ev_ids,
            )
        )

    return findings, evidence
