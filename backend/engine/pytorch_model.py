from __future__ import annotations

import hashlib
import math
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import numpy as np
import torch
import torch.nn as nn
from transformers import AutoModelForSequenceClassification, AutoTokenizer

from backend.engine.safety_gate import sanitize_untrusted_text
from backend.schemas import (
    AttachmentFinding,
    ContentIntentResult,
    EvidenceItem,
    HeaderForensicsResult,
    IntentSpan,
    UrlFinding,
)

MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "phishing_model.pt"
DISTILBERT_REPO_ID = "cybersectony/phishing-email-detection-distilbert_v2.4.1"
DISTILBERT_DIR = Path(__file__).resolve().parent.parent / "models" / "distilbert_phishing"
DISTILBERT_LABELS = ("legitimate_email", "phishing_url", "legitimate_url", "phishing_url_alt")

TEXT_BUCKETS = 512
STRUCTURAL_FEATURES = [
    ("spf_fail", "Sender failed the mail server SPF check"),
    ("dkim_fail", "Email cryptographic signature (DKIM) failed or was missing"),
    ("dmarc_fail", "Domain protection policy (DMARC) reported failure"),
    ("return_path_mismatch", "Hidden return address differs from visible sender"),
    ("reply_to_mismatch", "Replies are routed to a different domain than the sender"),
    ("href_text_mismatch", "Link text hides a different web address"),
    ("lookalike_domain", "Website domain mimics a known brand"),
    ("ip_or_punycode_url", "Link uses raw IP address or lookalike Unicode/Punycode"),
    ("risky_attachment", "Attachment has disguised file type or script/smuggling risk"),
    ("urgency_ratio", "Message uses high-pressure or urgent manipulation wording"),
]

_CATEGORY_RULES: list[tuple[str, int, str, str, list[re.Pattern[str]]]] = [
    (
        "urgency",
        14,
        "Artificial time pressure compressing verification time",
        "The message pressures you to act immediately so you don't pause to verify.",
        [
            re.compile(
                r"\b(within\s+\d+\s+(?:hours?|minutes?)|expires?\s+in\s+\d+\s+(?:hours?|minutes?)|immediately|immediate\s+attention|urgent(?:ly)?|(?:act|respond|verify|confirm|update|pay|click|sign\s+in|log\s*in)\s+right\s+now|act\s+now|expires?\s+today|before\s+midnight|final\s+(?:notice|warning)|before\s+close\s+of\s+business)\b",
                re.I,
            ),
        ],
    ),
    (
        "authority",
        14,
        "Executive or institutional authority appeal to bypass checks",
        "The sender invokes an executive, bank, or IT authority figure to encourage blind compliance.",
        [
            re.compile(
                r"\b(ceo|cfo|chief\s+executive|security\s+team|it\s+helpdesk|compliance\s+department|fraud\s+department|managing\s+director)\b",
                re.I,
            ),
        ],
    ),
    (
        "fear_threat",
        14,
        "Account suspension, legal penalty, or loss threat",
        "The message threatens account lock, termination, or legal trouble to create panic.",
        [
            re.compile(
                r"\b(suspended|locked|terminated|deactivated|unauthorized\s+access|unusual\s+(?:activity|login|sign-?in)|could\s+not\s+be\s+delivered|mailbox\s+(?:storage\s+)?is\s+full|legal\s+action|penalty|compromised)\b",
                re.I,
            ),
        ],
    ),
    (
        "credential_harvest",
        18,
        "Direct credential, OTP, or login verification solicitation",
        "The email asks you to confirm passwords, passcodes, or login credentials.",
        [
            re.compile(
                r"\b((?:verify|confirm)\s+your\s+(?:account|identity|password|credentials|login)|unlock\s+your\s+account|reset\s+your\s+password|keep\s+your\s+(?:same\s+)?password|enter\s+your\s+(?:otp|pin|passcode)|sign(?:ing)?\s+in\s+(?:below|at)|log\s*in\s+(?:here|now|immediately|to\s+restore)|click\s+the\s+link\s+below)\b",
                re.I,
            ),
        ],
    ),
    (
        "payment_diversion",
        18,
        "Financial transfer, wire, or banking detail change request",
        "The message requests a wire transfer, gift card, or changed bank payment details.",
        [
            re.compile(
                r"\b(wire\s+transfer|bank\s+details\s+(?:changed|updated)|invoice\s+attached|process\s+(?:this\s+)?payment|redelivery\s+fee|pay\s+the\s+[$₹€£]?\d|claim\s+your\s+(?:reward|prize)|you\s+won\s+(?:a|an)|email\s+me\s+the\s+codes|gift\s+cards?|remittance)\b",
                re.I,
            ),
        ],
    ),
    (
        "secrecy",
        12,
        "Secrecy or out-of-band isolation instruction (classic BEC cue)",
        "The sender asks you to keep this secret or avoid calling to verify.",
        [
            re.compile(
                r"\b(keep\s+this\s+confidential|do\s+not\s+(?:call|discuss|share)|between\s+us\s+only|handle\s+discreetly)\b",
                re.I,
            ),
        ],
    ),
]


class PhishingDetectorNet(nn.Module):
    """Two-branch PyTorch CPU neural network fusing hashed text n-grams and structural forensic signals."""

    def __init__(self, text_dim: int = TEXT_BUCKETS, struct_dim: int = len(STRUCTURAL_FEATURES)) -> None:
        super().__init__()
        self.text_branch = nn.Sequential(
            nn.Linear(text_dim, 64),
            nn.ReLU(),
            nn.Dropout(0.15),
            nn.Linear(64, 24),
            nn.ReLU(),
        )
        self.struct_branch = nn.Sequential(
            nn.Linear(struct_dim, 24),
            nn.ReLU(),
        )
        self.classifier = nn.Sequential(
            nn.Linear(48, 16),
            nn.ReLU(),
            nn.Linear(16, 1),
        )

    def forward(self, text_vec: torch.Tensor, struct_vec: torch.Tensor) -> torch.Tensor:
        t_feat = self.text_branch(text_vec)
        s_feat = self.struct_branch(struct_vec)
        return self.classifier(torch.cat([t_feat, s_feat], dim=1))


def vectorize_text(text: str, buckets: int = TEXT_BUCKETS) -> np.ndarray:
    """Hash unigrams and bigrams into an L2-normalized fixed-width vector without external tokenizers."""
    vec = np.zeros(buckets, dtype=np.float32)
    tokens = re.findall(r"[a-z0-9']+", (text or "").lower())
    grams = list(tokens) + [f"{tokens[i]}_{tokens[i + 1]}" for i in range(len(tokens) - 1)]
    for gram in grams:
        idx = int.from_bytes(hashlib.blake2b(gram.encode("utf-8"), digest_size=4).digest(), "little") % buckets
        vec[idx] += 1.0
    norm = float(np.linalg.norm(vec))
    if norm > 0:
        vec /= norm
    return vec


def train_and_save_model(save_path: Path = MODEL_PATH) -> PhishingDetectorNet:
    """Train PhishingDetectorNet deterministically on CPU (<2s) and persist weights."""
    torch.manual_seed(2026)
    np.random.seed(2026)
    save_path.parent.mkdir(parents=True, exist_ok=True)

    benign_texts = [
        "weekly engineering standup notes pull request merged repository build passed",
        "monthly cloud billing receipt invoice attached thank you for your subscription",
        "team calendar invite updated meeting room agenda document review",
        "github pull request approved ci checks passed cleanly",
        "quarterly product roadmap summary slides shared in workspace",
        "welcome aboard orientation schedule tomorrow morning coffee",
    ]
    phish_texts = [
        "urgent action required account suspended within 2 hours verify password credentials immediately",
        "final notice wire transfer bank details changed keep this confidential ceo request",
        "unauthorized login detected confirm otp passcode sign in below immediately",
        "overdue invoice attached open remittance form verify credentials today",
        "security alert account terminated legal action act now reset password",
        "handle discreetly do not call process payment gift cards urgent board meeting",
    ]

    benign_structs = [
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0.0],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0.1],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0.0],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0.0],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0.0],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0.0],
    ]
    phish_structs = [
        [1, 1, 1, 1, 1, 1, 1, 1, 0, 0.9],
        [0, 0, 0, 0, 1, 0, 0, 0, 0, 0.9],
        [1, 0, 1, 1, 0, 1, 1, 1, 0, 0.8],
        [0, 1, 0, 1, 0, 0, 1, 0, 1, 0.6],
        [1, 1, 1, 0, 1, 1, 1, 1, 0, 0.8],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0.9],
    ]

    x_t_list, x_s_list, y_list = [], [], []
    # Replicate with tiny deterministic feature jitter for stable generalization
    for rep in range(6):
        for txt, st in zip(benign_texts, benign_structs):
            x_t_list.append(vectorize_text(txt))
            s_arr = np.array(st, dtype=np.float32)
            if rep > 0:
                s_arr[9] = min(0.2, s_arr[9] + 0.02 * rep)
            x_s_list.append(s_arr)
            y_list.append([0.0])
        for txt, st in zip(phish_texts, phish_structs):
            x_t_list.append(vectorize_text(txt))
            s_arr = np.array(st, dtype=np.float32)
            if rep > 0:
                s_arr[9] = max(0.3, s_arr[9] - 0.03 * rep)
            x_s_list.append(s_arr)
            y_list.append([1.0])

    t_tensor = torch.tensor(np.array(x_t_list), dtype=torch.float32)
    s_tensor = torch.tensor(np.array(x_s_list), dtype=torch.float32)
    y_tensor = torch.tensor(np.array(y_list), dtype=torch.float32)

    model = PhishingDetectorNet()
    opt = torch.optim.Adam(model.parameters(), lr=0.015)
    loss_fn = nn.BCEWithLogitsLoss()

    model.train()
    for _ in range(90):
        opt.zero_grad()
        logits = model(t_tensor, s_tensor)
        loss = loss_fn(logits, y_tensor)
        loss.backward()
        opt.step()

    model.eval()
    torch.save(model.state_dict(), save_path)
    return model


@lru_cache(maxsize=1)
def get_model() -> PhishingDetectorNet:
    model = PhishingDetectorNet()
    if MODEL_PATH.exists():
        try:
            state = torch.load(MODEL_PATH, map_location="cpu", weights_only=True)
            model.load_state_dict(state)
            model.eval()
            return model
        except Exception:
            pass
    return train_and_save_model(MODEL_PATH)


@lru_cache(maxsize=1)
def get_distilbert_model() -> tuple[Any, Any] | None:
    """Load locally installed cybersectony DistilBERT phishing model (or cache from HF Hub)."""
    try:
        if (DISTILBERT_DIR / "config.json").exists():
            tokenizer = AutoTokenizer.from_pretrained(DISTILBERT_DIR, local_files_only=True)
            model = AutoModelForSequenceClassification.from_pretrained(DISTILBERT_DIR, local_files_only=True)
        else:
            DISTILBERT_DIR.mkdir(parents=True, exist_ok=True)
            tokenizer = AutoTokenizer.from_pretrained(DISTILBERT_REPO_ID)
            model = AutoModelForSequenceClassification.from_pretrained(DISTILBERT_REPO_ID)
            tokenizer.save_pretrained(DISTILBERT_DIR)
            model.save_pretrained(DISTILBERT_DIR)
        model.eval()
        return tokenizer, model
    except Exception:
        return None


def predict_distilbert_phishing(text: str) -> tuple[float | None, dict[str, float]]:
    """Run DistilBERT sequence classification and return combined phishing probability (classes 1 + 3)."""
    loaded = get_distilbert_model()
    if loaded is None or not (text or "").strip():
        return None, {}
    tokenizer, model = loaded
    inputs = tokenizer(text, return_tensors="pt", truncation=True, max_length=512)
    with torch.no_grad():
        logits = model(**inputs).logits
        probs = torch.softmax(logits, dim=-1)[0].tolist()
    label_probs = {label: round(float(probs[idx]), 4) for idx, label in enumerate(DISTILBERT_LABELS) if idx < len(probs)}
    phish_prob = min(1.0, max(0.0, float(probs[1] + probs[3]))) if len(probs) >= 4 else 0.0
    return phish_prob, label_probs


def analyze_content_and_intent(
    subject: str,
    body_text: str,
    headers: HeaderForensicsResult,
    urls: list[UrlFinding],
    attachments: list[AttachmentFinding],
    evidence_counter_start: int = 1,
) -> tuple[ContentIntentResult, list[EvidenceItem]]:
    """Run span-level persuasion extractor + PhishingDetectorNet with grad*input explanations."""
    combined = f"{subject}\n{body_text}".strip()
    sanitized, inj_flags = sanitize_untrusted_text(combined)

    spans: list[IntentSpan] = []
    cat_scores: dict[str, float] = {cat: 0.0 for cat, _, _, _, _ in _CATEGORY_RULES}
    evidence: list[EvidenceItem] = []
    ev_num = evidence_counter_start

    for cat, base_w, reason, plain, patterns in _CATEGORY_RULES:
        cat_hits: list[IntentSpan] = []
        for pat in patterns:
            for m in pat.finditer(sanitized):
                snippet = sanitized[max(0, m.start() - 35):min(len(sanitized), m.end() + 45)].replace("\n", " ").strip()
                span = IntentSpan(
                    category=cat,  # type: ignore[arg-type]
                    text=m.group(0),
                    start=m.start(),
                    end=m.end(),
                    weight=base_w,
                    reason=reason,
                )
                cat_hits.append(span)
                if len(spans) < 25:
                    spans.append(span)
                if len(cat_hits) == 1:
                    evidence.append(
                        EvidenceItem(
                            id=f"EVID-{ev_num:02d}",
                            pillar="content_intent",
                            severity="high" if base_w >= 16 else "medium",
                            title=f"Psychological Cue: {cat.replace('_', ' ').title()}",
                            detail=f"{reason}. Triggered by phrase '{m.group(0)}'.",
                            plain_english=f"{plain} (Phrase: \"{m.group(0)}\")",
                            artifact_snippet=snippet[:280],
                            weight=base_w,
                            confidence="Medium",
                            epistemic_type="ml_signal",
                            category=f"intent_{cat}",
                        )
                    )
                    ev_num += 1
        cat_scores[cat] = min(1.0, len(cat_hits) * 0.45)

    if inj_flags:
        evidence.append(
            EvidenceItem(
                id=f"EVID-{ev_num:02d}",
                pillar="content_intent",
                severity="high",
                title="Prompt-Injection Directive Detected in Email Text",
                detail="Untrusted message body contains instruction-override phrasing; isolated by safety gate.",
                plain_english="Hidden text inside the email tried to manipulate AI analysis rules and was blocked.",
                artifact_snippet="; ".join(inj_flags)[:280],
                weight=14,
                confidence="High",
                epistemic_type="deterministic_fact",
                category="prompt_injection",
            )
        )
        ev_num += 1

    auth_map = {a.mechanism: a.status for a in headers.auth_results}
    urgency_ratio = min(1.0, (sum(cat_scores.values()) / 2.2) + (0.25 if inj_flags else 0.0))

    struct_vec_list = [
        1.0 if auth_map.get("SPF") in ("fail", "softfail", "permerror") else 0.0,
        1.0 if auth_map.get("DKIM") in ("fail", "permerror") else 0.0,
        1.0 if auth_map.get("DMARC") in ("fail", "permerror") else 0.0,
        1.0 if not headers.alignment.get("from_vs_return_path", True) else 0.0,
        1.0 if not headers.alignment.get("from_vs_reply_to", True) else 0.0,
        1.0 if any(u.anchor_mismatch for u in urls) else 0.0,
        1.0 if any(u.impersonated_brand for u in urls) or headers.display_name_spoof else 0.0,
        1.0 if any(u.is_ip_literal or u.is_punycode or u.has_confusable_chars for u in urls) else 0.0,
        1.0 if any(a.indicators or a.extension_mismatch or a.double_extension for a in attachments) else 0.0,
        float(round(urgency_ratio, 4)),
    ]

    model = get_model()
    t_in = torch.tensor(np.array([vectorize_text(sanitized)]), dtype=torch.float32)
    s_in = torch.tensor([struct_vec_list], dtype=torch.float32, requires_grad=True)

    logit = model(t_in, s_in)[0, 0]
    struct_prob = float(torch.sigmoid(logit).detach().item())
    logit.backward()

    distilbert_prob, distilbert_probs = predict_distilbert_phishing(sanitized)
    distilbert_top = max(distilbert_probs, key=lambda k: distilbert_probs[k]) if distilbert_probs else ""
    verified_clean_auth = (
        headers.has_transport_headers
        and all(auth_map.get(k) == "pass" for k in ("SPF", "DKIM", "DMARC"))
        and all(headers.alignment.values())
        and not headers.display_name_spoof
        and not any(u.risk_reasons for u in urls)
        and not any(a.indicators for a in attachments)
    )

    has_corroboration = bool(
        spans
        or inj_flags
        or any(u.risk_reasons for u in urls)
        or any(a.indicators or a.extension_mismatch or a.double_extension for a in attachments)
        or headers.display_name_spoof
        or not all(headers.alignment.values())
        or any(auth_map.get(k) in ("fail", "softfail", "permerror") for k in ("SPF", "DKIM", "DMARC"))
    )

    if distilbert_prob is not None:
        # Short URL-bearing notifications with verified SPF/DKIM/DMARC can trip text-only DistilBERT;
        # down-weight text-only score when transport authentication and link checks are all clean.
        if verified_clean_auth:
            prob = 0.5 * distilbert_prob + 0.5 * struct_prob
        elif not has_corroboration and struct_prob < 0.25:
            prob = 0.45 * distilbert_prob + 0.55 * struct_prob
        else:
            prob = 0.75 * distilbert_prob + 0.25 * struct_prob
        if distilbert_prob >= 0.80 and not verified_clean_auth:
            # Uncorroborated text-only alerts stay informational (weight=0) so verified senders/newsletters show 0% risk.
            alert_weight = (14 if distilbert_prob >= 0.90 else 10) if has_corroboration else 0
            evidence.append(
                EvidenceItem(
                    id=f"EVID-{ev_num:02d}",
                    pillar="content_intent",
                    severity=("high" if distilbert_prob >= 0.90 else "medium") if has_corroboration else "info",
                    title="DistilBERT Neural Phishing Classifier Alert",
                    detail=(
                        f"Transformer classifier ({DISTILBERT_REPO_ID}) flagged message text as phishing "
                        f"({distilbert_prob:.1%} combined phishing probability)."
                        + ("" if has_corroboration else " Uncorroborated by header, URL, attachment, or intent cues.")
                    ),
                    plain_english=(
                        f"Our AI language detector flagged this message's wording as phishing "
                        f"({distilbert_prob:.0%} confidence)."
                        + ("" if has_corroboration else " No other technical red flags were found, so treat as a light caution.")
                    ),
                    artifact_snippet=sanitized[:220].replace("\n", " ").strip(),
                    weight=alert_weight,
                    confidence="Medium" if has_corroboration else "Low",
                    epistemic_type="ml_signal",
                    category="distilbert_phishing",
                )
            )
            ev_num += 1
    else:
        prob = struct_prob

    grads = s_in.grad[0].detach().tolist() if s_in.grad is not None else [0.0] * len(STRUCTURAL_FEATURES)
    attributions: list[dict[str, Any]] = []
    for (fname, plain_desc), val, grad in zip(STRUCTURAL_FEATURES, struct_vec_list, grads):
        contrib = round(val * grad, 4)
        if val > 0 or abs(contrib) > 0.005:
            attributions.append(
                {
                    "feature": fname,
                    "plain_english": plain_desc,
                    "value": round(val, 3),
                    "attribution": contrib,
                }
            )
    attributions.sort(key=lambda item: abs(item["attribution"]), reverse=True)

    result = ContentIntentResult(
        ml_phishing_probability=round(prob, 4),
        distilbert_model=DISTILBERT_REPO_ID if distilbert_prob is not None else "",
        distilbert_prediction=distilbert_top,
        distilbert_phishing_probability=round(distilbert_prob, 4) if distilbert_prob is not None else None,
        distilbert_class_probabilities=distilbert_probs,
        structural_phishing_probability=round(struct_prob, 4),
        category_scores=cat_scores,
        feature_attributions=attributions[:8],
        highlighted_spans=spans,
        sanitized_body_preview=sanitized[:2500],
        prompt_injection_flags=inj_flags,
    )
    return result, evidence
