export type PillarType = "headers" | "urls_domains" | "attachments" | "content_intent" | "threat_intel";
export type SeverityType = "info" | "low" | "medium" | "high" | "critical";
export type ConfidenceLevel = "High" | "Medium" | "Low";

export interface EvidenceItem {
  id: string;
  pillar: PillarType;
  severity: SeverityType;
  title: string;
  detail: string;
  plain_english: string;
  artifact_snippet: string;
  weight: number;
  confidence: ConfidenceLevel;
  epistemic_type: string;
  category: string;
}

export interface SimpleCheckItem {
  key: "sender_identity" | "links_websites" | "message_tone";
  label: string;
  status: "pass" | "warn" | "fail";
  headline: string;
  detail: string;
}

export interface AuthResult {
  mechanism: "SPF" | "DKIM" | "DMARC" | "ARC";
  status: string;
  detail: string;
  epistemic_note: string;
}

export interface ReceivedHop {
  hop_index: number;
  from_host: string;
  by_host: string;
  with_proto: string;
  relay_ip: string;
  timestamp_utc: string;
  delay_seconds: number | null;
  raw_header: string;
  geo_note: string;
}

export interface HeaderForensicsResult {
  from_display: string;
  from_address: string;
  from_domain: string;
  reply_to_address: string;
  reply_to_domain: string;
  return_path_address: string;
  return_path_domain: string;
  message_id: string;
  date: string;
  subject: string;
  has_transport_headers: boolean;
  alignment: Record<string, boolean>;
  auth_results: AuthResult[];
  received_hops: ReceivedHop[];
  display_name_spoof: Record<string, string> | null;
  raw_headers: Array<{ name: string; value: string }>;
  geo_identity_notice: string;
}

export interface UrlFinding {
  url: string;
  normalized_url: string;
  domain: string;
  registered_domain: string;
  anchor_text: string;
  anchor_mismatch: boolean;
  is_ip_literal: boolean;
  is_punycode: boolean;
  has_confusable_chars: boolean;
  confusable_skeleton: string;
  impersonated_brand: string | null;
  impersonation_type: string | null;
  edit_distance: number | null;
  redirect_targets: string[];
  suspicious_tokens: string[];
  risk_reasons: string[];
  vt_reputation: Record<string, unknown> | null;
  evidence_ids: string[];
}

export interface AttachmentFinding {
  filename: string;
  declared_mime: string;
  detected_type: string;
  sha256: string;
  size_bytes: number;
  extension_mismatch: boolean;
  double_extension: boolean;
  is_archive: boolean;
  archive_members: string[];
  archive_truncated: boolean;
  indicators: string[];
  vt_reputation: Record<string, unknown> | null;
  evidence_ids: string[];
}

export interface IntentSpan {
  category: string;
  text: string;
  start: number;
  end: number;
  weight: number;
  reason: string;
}

export interface ContentIntentResult {
  ml_phishing_probability: number;
  distilbert_model?: string;
  distilbert_prediction?: string;
  distilbert_phishing_probability?: number | null;
  distilbert_class_probabilities?: Record<string, number>;
  structural_phishing_probability?: number | null;
  category_scores: Record<string, number>;
  feature_attributions: Array<{ feature: string; plain_english?: string; value: number; attribution: number }>;
  highlighted_spans: IntentSpan[];
  sanitized_body_preview: string;
  prompt_injection_flags: string[];
}

export interface GraphNode {
  id: string;
  label: string;
  node_type: string;
  risk_level: SeverityType;
  evidence_ids: string[];
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  relation: string;
  suspicious: boolean;
  evidence_ids: string[];
}

export interface EvidenceGraphData {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export interface AnalysisReport {
  investigation_id: string;
  analyzed_at: string;
  input_mode: "eml" | "raw_paste";
  risk_score: number;
  verdict: "Benign" | "Suspicious" | "High-Risk Phishing";
  plain_verdict: "Looks Safe" | "Suspicious — Double-Check First" | "High Scam Risk — Do Not Click or Reply";
  recommended_action: string;
  simple_checks: SimpleCheckItem[];
  confidence: ConfidenceLevel;
  confidence_reason: string;
  pillar_scores: Record<string, number>;
  attack_narrative: string[];
  sandbox_notice: string;
  geo_identity_notice: string;
  offline_mode: boolean;
  vt_enabled: boolean;
  headers: HeaderForensicsResult;
  urls: UrlFinding[];
  attachments: AttachmentFinding[];
  content_intent: ContentIntentResult;
  evidence: EvidenceItem[];
  graph: EvidenceGraphData;
}

export interface HistoryItem {
  id: string;
  input_mode: string;
  subject: string;
  sender: string;
  risk_score: number;
  verdict: string;
  confidence: ConfidenceLevel;
  created_at: string;
}

export type VoiceRiskCategory = "LOW" | "MEDIUM" | "HIGH";
export type VoiceClassification = "REAL-LIKE" | "FAKE-LIKE";

export interface VoiceEvidenceItem {
  id: string;
  severity: "info" | "low" | "medium" | "high";
  title: string;
  detail: string;
  epistemic_type: "ml_signal" | "deterministic_fact" | "static_heuristic";
  metric: string;
}

export interface VoiceAnalysisReport {
  investigation_id: string;
  analyzed_at: string;
  filename: string;
  file_size_bytes: number;
  sha256: string;
  declared_content_type: string;
  detected_format: string;
  codec: string;
  duration_seconds: number;
  original_sample_rate: number;
  original_channels: number;
  processed_sample_rate: number;
  risk_score: number;
  risk_category: VoiceRiskCategory;
  classification: VoiceClassification;
  model_confidence: number;
  real_probability: number;
  fake_probability: number;
  calibrated_fake_probability: number;
  analysis_confidence: ConfidenceLevel;
  confidence_reason: string;
  explanation: string;
  calibration_method: string;
  model_id: string;
  model_version: string;
  inference_backend: string;
  device: string;
  processing_time_ms: number;
  chunk_count: number;
  chunk_fake_probabilities: number[];
  waveform_peaks: number[];
  signal_metrics: Record<string, number>;
  evidence: VoiceEvidenceItem[];
  limitations: string[];
  correlated_email_investigation_id?: string | null;
  epistemic_notice: string;
  sandbox_notice: string;
}

export interface VoiceHistoryItem {
  id: string;
  filename: string;
  risk_score: number;
  risk_category: VoiceRiskCategory;
  classification: VoiceClassification;
  duration_seconds: number;
  analyzed_at: string;
}
