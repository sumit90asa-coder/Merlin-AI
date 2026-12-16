from __future__ import annotations

import base64
import ipaddress
import re
import unicodedata
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from backend.engine.email_forensics import load_brands, registered_domain
from backend.schemas import EvidenceItem, UrlFinding

_URL_RE = re.compile(r"(?:https?|hxxps?)://[^\s<>'\"()\[\]]+", re.I)
_DOMAIN_LIKE_RE = re.compile(r"^[a-z0-9.-]+\.[a-z]{2,}$", re.I)
_REDIRECT_PARAMS = {"url", "next", "target", "redirect", "redir", "dest", "destination", "continue", "u", "r"}
_SUSPICIOUS_TOKENS = {
    "login", "signin", "verify", "secure", "update", "account", "auth", "billing",
    "wallet", "password", "unlock", "webmail", "quota", "claim", "prize", "reward",
    "redelivery", "office365", "reset", "confirm", "bank",
}
_SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "info", "zip", "mov", "gq", "tk", "ml", "cf", "ga",
    "work", "support", "rest", "icu", "buzz", "sbs", "cfd",
}

# Curated cross-script & visual homoglyph map for static offline confusable normalization
_CONFUSABLE_MAP = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u04cf": "l", "\u04bb": "h",
    "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03b5": "e", "\u03b9": "i",
    "\u0131": "i", "\u0261": "g", "0": "o", "1": "l",
}


def _damerau_levenshtein(a: str, b: str) -> int:
    la, lb = len(a), len(b)
    if a == b:
        return 0
    if la == 0:
        return lb
    if lb == 0:
        return la
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + cost)
    return d[la][lb]


def _normalize_confusables(host: str) -> tuple[str, bool, bool]:
    """Decode punycode if present, detect mixed-script/confusables, and return ASCII skeleton."""
    is_punycode = "xn--" in host.lower()
    decoded = host
    if is_punycode:
        try:
            decoded = host.encode("ascii").decode("idna")
        except Exception:
            decoded = host

    has_non_ascii = any(ord(ch) > 127 for ch in decoded)
    scripts = {
        unicodedata.name(ch, "").split()[0]
        for ch in decoded
        if ch.isalpha() and ord(ch) > 127
    }
    skeleton_chars: list[str] = []
    replaced = False
    for ch in decoded.lower():
        if ch in _CONFUSABLE_MAP:
            skeleton_chars.append(_CONFUSABLE_MAP[ch])
            if ord(ch) > 127:
                replaced = True
        else:
            skeleton_chars.append(ch)
    skeleton = "".join(skeleton_chars).replace("rn", "m")
    has_confusable = has_non_ascii or replaced or bool(scripts)
    return skeleton, is_punycode, has_confusable


def _unwrap_redirects(raw_url: str) -> list[str]:
    targets: list[str] = []
    parsed = urlparse(raw_url)
    qs = parse_qs(parsed.query)
    for key, vals in qs.items():
        if key.lower() not in _REDIRECT_PARAMS:
            continue
        for val in vals:
            cand = unquote(val).strip()
            if cand.lower().startswith(("http://", "https://")):
                targets.append(cand)
                continue
            # Check URL-safe or standard base64 wrapped URLs
            if len(cand) >= 12 and re.fullmatch(r"[A-Za-z0-9+/_=-]+", cand):
                try:
                    padded = cand + "=" * ((4 - len(cand) % 4) % 4)
                    decoded = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8", errors="ignore")
                    if decoded.lower().startswith(("http://", "https://")):
                        targets.append(decoded)
                except Exception:
                    pass
    return targets


def _check_brand_impersonation(
    domain: str,
    skeleton: str,
    brands: list[dict[str, Any]],
) -> tuple[str | None, str | None, int | None]:
    reg = registered_domain(domain)
    skel_reg = registered_domain(skeleton)
    if not reg:
        return None, None, None

    reg_sld = reg.split(".", 1)[0]
    skel_sld = skel_reg.split(".", 1)[0]

    for b in brands:
        official_regs = {registered_domain(d) for d in b["official_domains"]}
        if reg in official_regs:
            return None, None, None

        for off in official_regs:
            off_sld = off.split(".", 1)[0]
            if skel_reg == off and reg != off:
                return b["brand"], "homograph", 0
            if reg_sld == off_sld and reg != off:
                return b["brand"], "tld_swap", 0
            dist = _damerau_levenshtein(skel_sld, off_sld)
            if 0 < dist <= (2 if len(off_sld) >= 6 else 1):
                return b["brand"], "typosquat", dist
            if len(off_sld) >= 4 and (off_sld in reg_sld or off_sld in skel_sld) and reg_sld != off_sld:
                return b["brand"], "combosquat", None
    return None, None, None


def analyze_urls_and_domains(
    plain_text: str,
    html_features: dict[str, Any],
    evidence_counter_start: int = 1,
) -> tuple[list[UrlFinding], list[EvidenceItem]]:
    """Statically inspect all URLs, anchor mismatches, IDN/typosquats, and redirect wrappers."""
    brands = load_brands()
    candidates: list[tuple[str, str]] = []
    seen_pairs: set[tuple[str, str]] = set()

    for anchor in html_features.get("anchors", []):
        href = (anchor.get("href") or "").strip()
        text = (anchor.get("text") or "").strip()
        if href.lower().startswith(("http://", "https://", "hxxp://", "hxxps://")):
            key = (href, text)
            if key not in seen_pairs:
                seen_pairs.add(key)
                candidates.append(key)

    for m in _URL_RE.finditer(plain_text or ""):
        u = m.group(0).rstrip(".,;:!?)")
        if not any(existing_u == u for existing_u, _ in candidates):
            candidates.append((u, ""))

    findings: list[UrlFinding] = []
    evidence: list[EvidenceItem] = []
    ev_num = evidence_counter_start

    def add_ev(severity: str, title: str, detail: str, plain: str, snippet: str, weight: int, epistemic: str, cat: str) -> str:
        nonlocal ev_num
        eid = f"EVID-{ev_num:02d}"
        evidence.append(
            EvidenceItem(
                id=eid,
                pillar="urls_domains",
                severity=severity,  # type: ignore[arg-type]
                title=title,
                detail=detail,
                plain_english=plain,
                artifact_snippet=snippet[:300],
                weight=weight,
                confidence="High",
                epistemic_type=epistemic,  # type: ignore[arg-type]
                category=cat,
            )
        )
        ev_num += 1
        return eid

    # Static HTML sandbox signals (forms / remote tracking pixels)
    if html_features.get("forms"):
        add_ev(
            "high",
            "Embedded HTML Form Inside Email",
            "Email body contains an inline <form> action, a common credential-harvesting technique.",
            "This email embeds a hidden login/input form directly inside the message to steal typed data.",
            f"actions={html_features['forms'][:3]}",
            16,
            "deterministic_fact",
            "embedded_form",
        )
    if html_features.get("remote_images"):
        add_ev(
            "info",
            "Blocked Remote Image / Tracking Pixel",
            f"Blocked {len(html_features['remote_images'])} remote <img> URL(s) in Zero-Click Static Sandbox.",
            "External images were blocked for privacy; normal newsletters and notifications also include images.",
            html_features["remote_images"][0],
            0,
            "deterministic_fact",
            "blocked_remote_pixel",
        )

    for raw_url, anchor_text in candidates[:40]:
        norm_url = re.sub(r"^hxxp(s?)://", r"http\1://", raw_url, flags=re.I)
        parsed = urlparse(norm_url)
        host = (parsed.hostname or "").lower()
        reg_dom = registered_domain(host)
        if not host:
            continue

        is_ip = False
        try:
            ipaddress.ip_address(host)
            is_ip = True
        except ValueError:
            pass

        skeleton, is_puny, has_confusable = _normalize_confusables(host)
        brand, imp_type, edit_dist = _check_brand_impersonation(host, skeleton, brands)

        # Anchor visible URL vs actual href domain mismatch
        anchor_mismatch = False
        if anchor_text:
            a_url_m = _URL_RE.search(anchor_text)
            a_host = ""
            if a_url_m:
                a_host = (urlparse(re.sub(r"^hxxp(s?)://", r"http\1://", a_url_m.group(0), flags=re.I)).hostname or "").lower()
            elif _DOMAIN_LIKE_RE.match(anchor_text.strip()):
                a_host = anchor_text.strip().lower()
            if a_host and registered_domain(a_host) != reg_dom:
                anchor_mismatch = True

        redirects = _unwrap_redirects(norm_url)
        url_text_lower = f"{host} {parsed.path} {parsed.query}".lower()
        path_tokens = [tok for tok in _SUSPICIOUS_TOKENS if tok in url_text_lower]
        tld = reg_dom.rsplit(".", 1)[-1] if "." in reg_dom else ""
        is_suspicious_tld = tld in _SUSPICIOUS_TLDS
        is_plain_http = parsed.scheme == "http"
        has_userinfo_trick = "@" in (parsed.netloc or "")

        reasons: list[str] = []
        ev_ids: list[str] = []

        if anchor_mismatch:
            reasons.append(f"Visible anchor '{anchor_text}' points to '{reg_dom}'")
            ev_ids.append(
                add_ev(
                    "critical",
                    "Anchor Text vs. Destination Mismatch",
                    f"Visible link text '{anchor_text}' deceives user into visiting '{reg_dom}'.",
                    f"The link looks like '{anchor_text}', but actually sends you to '{reg_dom}'.",
                    f"text='{anchor_text}' -> href='{norm_url}'",
                    24,
                    "deterministic_fact",
                    "anchor_mismatch",
                )
            )
        if is_ip:
            reasons.append("Raw IP-literal URL host")
            ev_ids.append(
                add_ev(
                    "high",
                    "IP-Literal URL Detected",
                    f"Link uses raw IP host '{host}' instead of a registered domain.",
                    f"The link points directly to a raw server IP address ({host}) instead of a real company website.",
                    norm_url,
                    18,
                    "deterministic_fact",
                    "ip_literal_url",
                )
            )
        if is_puny or has_confusable:
            reasons.append("Punycode / Unicode homoglyph characters in host")
            ev_ids.append(
                add_ev(
                    "high",
                    "Punycode / IDN Confusable Hostname",
                    f"Hostname '{host}' uses IDN Punycode or non-ASCII confusable characters (skeleton: '{skeleton}').",
                    f"The website address uses lookalike Unicode/Punycode characters ({host}) to impersonate a trusted site.",
                    norm_url,
                    20,
                    "deterministic_fact",
                    "idn_confusable",
                )
            )
        if brand:
            reasons.append(f"{imp_type} impersonation of {brand}")
            ev_ids.append(
                add_ev(
                    "critical" if imp_type in ("homograph", "typosquat") else "high",
                    f"Brand Impersonation ({brand} — {imp_type})",
                    f"Domain '{reg_dom}' closely mimics protected brand '{brand}' via {imp_type}.",
                    f"The website '{reg_dom}' mimics '{brand}' using a lookalike spelling trick.",
                    norm_url,
                    22 if imp_type in ("homograph", "typosquat") else 16,
                    "static_heuristic",
                    f"brand_{imp_type}",
                )
            )
        if has_userinfo_trick:
            reasons.append("URL '@' userinfo obfuscation")
            ev_ids.append(
                add_ev(
                    "high",
                    "URL Userinfo '@' Obfuscation",
                    "URL contains '@' before host, disguising the real destination domain.",
                    "This link uses an '@' symbol trick to hide the real website it opens.",
                    norm_url,
                    18,
                    "deterministic_fact",
                    "userinfo_trick",
                )
            )
        if redirects:
            reasons.append(f"Open-redirect / wrapper parameter -> {redirects[0]}")
            ev_ids.append(
                add_ev(
                    "medium",
                    "Redirect Wrapper Parameter Detected",
                    f"URL statically unwraps redirect target(s): {', '.join(redirects[:2])}.",
                    "This link bounces through a redirect wrapper to forward you to another website.",
                    norm_url,
                    12,
                    "deterministic_fact",
                    "redirect_wrapper",
                )
            )
        if is_suspicious_tld and path_tokens and not brand:
            reasons.append(f"High-risk TLD '.{tld}' with lure tokens: {', '.join(path_tokens[:4])}")
            ev_ids.append(
                add_ev(
                    "high",
                    f"Suspicious Domain / High-Risk TLD (.{tld})",
                    f"URL '{reg_dom}' combines high-abuse TLD '.{tld}' with phishing lure keywords ({', '.join(path_tokens[:4])}).",
                    f"This link uses a risky '.{tld}' domain with account/payment lure wording.",
                    norm_url,
                    18,
                    "static_heuristic",
                    "suspicious_tld_url",
                )
            )
        elif is_plain_http and path_tokens and not brand:
            reasons.append(f"Unencrypted HTTP link with auth/lure tokens: {', '.join(path_tokens[:4])}")
            ev_ids.append(
                add_ev(
                    "medium",
                    "Unencrypted HTTP Credential / Lure Link",
                    f"Plain HTTP link '{reg_dom}' contains sensitive keywords ({', '.join(path_tokens[:4])}).",
                    "This link uses unencrypted HTTP (not HTTPS) while asking for login, payment, or account action.",
                    norm_url,
                    14,
                    "static_heuristic",
                    "http_lure_url",
                )
            )
        if path_tokens and (brand or anchor_mismatch or is_ip or is_puny):
            reasons.append(f"Credential/auth path tokens: {', '.join(path_tokens)}")

        findings.append(
            UrlFinding(
                url=raw_url,
                normalized_url=norm_url,
                domain=host,
                registered_domain=reg_dom,
                anchor_text=anchor_text,
                anchor_mismatch=anchor_mismatch,
                is_ip_literal=is_ip,
                is_punycode=is_puny,
                has_confusable_chars=has_confusable,
                confusable_skeleton=skeleton,
                impersonated_brand=brand,
                impersonation_type=imp_type,
                edit_distance=edit_dist,
                redirect_targets=redirects,
                suspicious_tokens=path_tokens,
                risk_reasons=reasons,
                evidence_ids=ev_ids,
            )
        )

    return findings, evidence
