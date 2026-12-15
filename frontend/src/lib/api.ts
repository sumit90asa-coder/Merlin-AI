import type {
  AnalysisReport,
  CopilotResponse,
  CounterfactualResponse,
  HistoryItem,
} from "../types";
import { getAnalystSession } from "./supabase";

const BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.replace(/\/$/, "") || "";

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const session = await getAnalystSession();
  const headers = new Headers(init?.headers || {});
  if (session.accessToken) {
    headers.set("Authorization", `Bearer ${session.accessToken}`);
  }
  const res = await fetch(`${BASE}${path}`, { ...init, headers });
  if (!res.ok) {
    const errText = await res.text();
    throw new Error(errText || `HTTP ${res.status}`);
  }
  return (await res.json()) as T;
}

export function fetchHealth() {
  return request<{
    status: string;
    offline_ready: boolean;
    vt_configured: boolean;
    supabase_configured: boolean;
  }>("/api/health");
}

export function fetchHistory() {
  return request<HistoryItem[]>("/api/history");
}

export function fetchInvestigation(id: string) {
  return request<AnalysisReport>(`/api/investigations/${encodeURIComponent(id)}`);
}

export function deleteInvestigation(id: string) {
  return request<{ status: string; id: string }>(`/api/investigations/${encodeURIComponent(id)}`, {
    method: "DELETE",
  });
}

export function analyzeEmlFile(file: File) {
  const form = new FormData();
  form.append("file", file);
  return request<AnalysisReport>("/api/analyze/eml", { method: "POST", body: form });
}

export function analyzeRawText(rawText: string) {
  return request<AnalysisReport>("/api/analyze/raw", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ raw_text: rawText }),
  });
}

export function simulateCounterfactual(report: AnalysisReport, disabledEvidenceIds: string[]) {
  return request<CounterfactualResponse>("/api/simulate", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ report, disabled_evidence_ids: disabledEvidenceIds }),
  });
}

export function askCopilot(report: AnalysisReport, question: string) {
  return request<CopilotResponse>("/api/copilot", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ report, question }),
  });
}

export function getHtmlReportUrl(investigationId: string): string {
  return `${BASE}/api/report/${encodeURIComponent(investigationId)}/html`;
}

export async function downloadPdfReport(report: AnalysisReport): Promise<void> {
  const res = await fetch(`${BASE}/api/report/pdf`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(report),
  });
  if (!res.ok) {
    throw new Error(`PDF export failed (HTTP ${res.status})`);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `merlin-ai-${report.investigation_id}.pdf`;
  a.click();
  URL.revokeObjectURL(url);
}
