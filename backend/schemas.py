from __future__ import annotations

from typing import Any, Literal, Optional
from pydantic import BaseModel, Field

PillarType = Literal["headers", "urls_domains", "attachments", "content_intent", "threat_intel"]
SeverityType = Literal["info", "low", "medium", "high", "critical"]
ConfidenceLevel = Literal["High", "Medium", "Low"]
EpistemicType = Literal[
    "deterministic_fact",
    "header_claim",
    "static_heuristic",
    "ml_signal",
    "threat_intel",
]

GEO_IDENTITY_GUARDRAIL = (
    "FORENSIC GUARDRAIL: Server IP addresses and locations in email routing headers show mail relay "
    "routing only and are NOT proof of sender identity."
)


class EvidenceItem(BaseModel):
    id: str
    pillar: PillarType
    severity: SeverityType
    title: str
    detail: str
    plain_english: str = ""
    artifact_snippet: str = ""
    weight: int = 0
    confidence: ConfidenceLevel = "High"
    epistemic_type: EpistemicType = "deterministic_fact"
    category: str = ""


class SimpleCheckItem(BaseModel):
    key: Literal["sender_identity", "links_websites", "message_tone"]
    label: str
    status: Literal["pass", "warn", "fail"]
    headline: str
    detail: str


class AuthResult(BaseModel):
    mechanism: Literal["SPF", "DKIM", "DMARC", "ARC"]
    status: str
    detail: str
    epistemic_note: str = "Recorded in Authentication-Results header only (header claim; unverified offline)."


class ReceivedHop(BaseModel):
    hop_index: int
    from_host: str = ""
    by_host: str = ""
    with_proto: str = ""
    relay_ip: str = ""
    timestamp_utc: str = ""
    delay_seconds: Optional[float] = None
    raw_header: str = ""
    geo_note: str = GEO_IDENTITY_GUARDRAIL


class HeaderForensicsResult(BaseModel):
    from_display: str = ""
    from_address: str = ""
    from_domain: str = ""
    reply_to_address: str = ""
    reply_to_domain: str = ""
    return_path_address: str = ""
    return_path_domain: str = ""
    message_id: str = ""
    date: str = ""
    subject: str = ""
    has_transport_headers: bool = False
    alignment: dict[str, bool] = Field(default_factory=dict)
    auth_results: list[AuthResult] = Field(default_factory=list)
    received_hops: list[ReceivedHop] = Field(default_factory=list)
    display_name_spoof: Optional[dict[str, str]] = None
    raw_headers: list[dict[str, str]] = Field(default_factory=list)
    geo_identity_notice: str = GEO_IDENTITY_GUARDRAIL


class UrlFinding(BaseModel):
    url: str
    normalized_url: str
    domain: str
    registered_domain: str
    anchor_text: str = ""
    anchor_mismatch: bool = False
    is_ip_literal: bool = False
    is_punycode: bool = False
    has_confusable_chars: bool = False
    confusable_skeleton: str = ""
    impersonated_brand: Optional[str] = None
    impersonation_type: Optional[str] = None
    edit_distance: Optional[int] = None
    redirect_targets: list[str] = Field(default_factory=list)
    suspicious_tokens: list[str] = Field(default_factory=list)
    risk_reasons: list[str] = Field(default_factory=list)
    vt_reputation: Optional[dict[str, Any]] = None
    evidence_ids: list[str] = Field(default_factory=list)


class AttachmentFinding(BaseModel):
    filename: str
    declared_mime: str
    detected_type: str
    sha256: str
    size_bytes: int
    extension_mismatch: bool = False
    double_extension: bool = False
    is_archive: bool = False
    archive_members: list[str] = Field(default_factory=list)
    archive_truncated: bool = False
    indicators: list[str] = Field(default_factory=list)
    vt_reputation: Optional[dict[str, Any]] = None
    evidence_ids: list[str] = Field(default_factory=list)


class IntentSpan(BaseModel):
    category: Literal[
        "urgency",
        "authority",
        "fear_threat",
        "credential_harvest",
        "payment_diversion",
        "secrecy",
    ]
    text: str
    start: int
    end: int
    weight: int
    reason: str


class ContentIntentResult(BaseModel):
    ml_phishing_probability: float = 0.0
    distilbert_model: str = ""
    distilbert_prediction: str = ""
    distilbert_phishing_probability: Optional[float] = None
    distilbert_class_probabilities: dict[str, float] = Field(default_factory=dict)
    structural_phishing_probability: Optional[float] = None
    category_scores: dict[str, float] = Field(default_factory=dict)
    feature_attributions: list[dict[str, Any]] = Field(default_factory=list)
    highlighted_spans: list[IntentSpan] = Field(default_factory=list)
    sanitized_body_preview: str = ""
    prompt_injection_flags: list[str] = Field(default_factory=list)


class GraphNode(BaseModel):
    id: str
    label: str
    node_type: str
    risk_level: SeverityType = "info"
    evidence_ids: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    id: str
    source: str
    target: str
    relation: str
    suspicious: bool = False
    evidence_ids: list[str] = Field(default_factory=list)


class EvidenceGraphData(BaseModel):
    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)


class AnalysisReport(BaseModel):
    investigation_id: str
    analyzed_at: str
    input_mode: Literal["eml", "raw_paste"]
    risk_score: int = Field(ge=0, le=100)
    verdict: Literal["Benign", "Suspicious", "High-Risk Phishing"]
    plain_verdict: Literal[
        "Looks Safe",
        "Suspicious — Double-Check First",
        "High Scam Risk — Do Not Click or Reply",
    ]
    recommended_action: str
    simple_checks: list[SimpleCheckItem] = Field(default_factory=list)
    confidence: ConfidenceLevel
    confidence_reason: str
    pillar_scores: dict[str, int] = Field(default_factory=dict)
    attack_narrative: list[str] = Field(default_factory=list)
    sandbox_notice: str = (
        "Zero-Click Static Sandbox: No outbound links fetched, no remote tracking pixels loaded, and no attachments executed."
    )
    geo_identity_notice: str = GEO_IDENTITY_GUARDRAIL
    offline_mode: bool = True
    vt_enabled: bool = False
    headers: HeaderForensicsResult
    urls: list[UrlFinding] = Field(default_factory=list)
    attachments: list[AttachmentFinding] = Field(default_factory=list)
    content_intent: ContentIntentResult
    evidence: list[EvidenceItem] = Field(default_factory=list)
    graph: EvidenceGraphData = Field(default_factory=EvidenceGraphData)


class RawEmailRequest(BaseModel):
    raw_text: str = Field(min_length=1)
    source_name: Optional[str] = None


class CounterfactualRequest(BaseModel):
    report: AnalysisReport
    disabled_evidence_ids: list[str] = Field(default_factory=list)


class CounterfactualResponse(BaseModel):
    original_score: int
    simulated_score: int
    delta: int
    original_verdict: str
    simulated_verdict: str
    simulated_pillar_scores: dict[str, int]
    disabled_evidence_ids: list[str]
    explanation: str


class CopilotRequest(BaseModel):
    report: AnalysisReport
    question: str = Field(min_length=1, max_length=1000)


class CopilotResponse(BaseModel):
    answer: str
    cited_evidence_ids: list[str] = Field(default_factory=list)
    prompt_injection_blocked: bool = False
    grounding_notice: str = (
        "Grounded strictly in verified [EVID-xx] artifacts; raw email text is isolated as untrusted data."
    )
