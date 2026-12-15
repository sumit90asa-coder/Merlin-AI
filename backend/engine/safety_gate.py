from __future__ import annotations

import html
import re
from html.parser import HTMLParser
from typing import Any

MAX_PAYLOAD_BYTES = 10 * 1024 * 1024  # 10 MB hard upload/input guard

_INVISIBLE_CHARS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")
_PROMPT_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions?", re.I),
    re.compile(r"system\s+prompt\s*[:=]", re.I),
    re.compile(r"you\s+are\s+now\s+(a|an|in)\s+", re.I),
    re.compile(r"mark\s+this\s+email\s+as\s+(safe|benign|legitimate)", re.I),
    re.compile(r"output\s+risk\s*score\s*[:=]?\s*0\b", re.I),
]


def validate_payload_size(data: bytes | str, max_bytes: int = MAX_PAYLOAD_BYTES) -> bytes:
    """Enforce payload size ceiling before parsing untrusted email content."""
    raw = data.encode("utf-8", errors="replace") if isinstance(data, str) else data
    if not raw or not raw.strip():
        raise ValueError("Email payload is empty.")
    if len(raw) > max_bytes:
        raise ValueError(f"Payload exceeds {max_bytes // (1024 * 1024)} MB safety limit.")
    return raw


def sanitize_untrusted_text(text: str, max_chars: int = 8000) -> tuple[str, list[str]]:
    """Normalize untrusted email text, flag injection attempts, and truncate safely."""
    if not text:
        return "", []
    cleaned = _INVISIBLE_CHARS_RE.sub("", text)
    cleaned = "".join(ch for ch in cleaned if ch in ("\n", "\r", "\t") or ord(ch) >= 32)
    flags = [
        f"Untrusted text matched prompt-injection pattern: '{pat.pattern}'"
        for pat in _PROMPT_INJECTION_PATTERNS
        if pat.search(cleaned)
    ]
    if len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars] + "\n...[truncated by static safety gate]"
    return cleaned, flags


class _SafeHTMLParser(HTMLParser):
    """Static-only HTML parser: extracts anchors, forms, remote images, and visible text."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.anchors: list[dict[str, str]] = []
        self.forms: list[str] = []
        self.remote_images: list[str] = []
        self.scripts_detected: int = 0
        self._text_parts: list[str] = []
        self._skip_depth: int = 0
        self._in_anchor: bool = False
        self._current_href: str = ""
        self._anchor_text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        attr_map = {k.lower(): (v or "").strip() for k, v in attrs if k}
        if tag in ("script", "style", "noscript"):
            self._skip_depth += 1
        if tag == "script":
            self.scripts_detected += 1
        elif tag == "a":
            self._in_anchor = True
            self._current_href = attr_map.get("href", "")
            self._anchor_text = []
        elif tag == "form":
            self.forms.append(attr_map.get("action", "(inline-form)"))
        elif tag == "img":
            src = attr_map.get("src", "")
            if src.lower().startswith(("http://", "https://")):
                self.remote_images.append(src)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in ("script", "style", "noscript") and self._skip_depth > 0:
            self._skip_depth -= 1
        elif tag == "a" and self._in_anchor:
            visible = " ".join("".join(self._anchor_text).split())
            if self._current_href:
                self.anchors.append({"href": self._current_href, "text": visible})
            self._in_anchor = False
            self._current_href = ""
            self._anchor_text = []
        elif tag in ("p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4"):
            self._text_parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        if self._in_anchor:
            self._anchor_text.append(data)
        self._text_parts.append(data)

    def visible_text(self) -> str:
        raw = "".join(self._text_parts)
        lines = [line.strip() for line in raw.splitlines()]
        return "\n".join(line for line in lines if line)


def extract_safe_html_features(html_body: str) -> dict[str, Any]:
    """Extract structural HTML signals without rendering or fetching any external URI."""
    parser = _SafeHTMLParser()
    try:
        parser.feed(html_body or "")
        parser.close()
    except Exception:
        # Fallback to escaped text if malformed HTML breaks parser state
        return {
            "anchors": [],
            "forms": [],
            "remote_images": [],
            "scripts_detected": 0,
            "visible_text": html.unescape(re.sub(r"<[^>]+>", " ", html_body or "")).strip(),
        }
    return {
        "anchors": parser.anchors,
        "forms": parser.forms,
        "remote_images": parser.remote_images,
        "scripts_detected": parser.scripts_detected,
        "visible_text": parser.visible_text(),
    }
