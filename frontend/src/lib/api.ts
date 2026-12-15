import type {
  AnalysisReport,
  HistoryItem,
  VoiceAnalysisReport,
  VoiceHistoryItem,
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

export function getHtmlReportUrl(investigationId: string): string {
  return `${BASE}/api/report/${encodeURIComponent(investigationId)}/html`;
}

export async function downloadPdfReport(report: AnalysisReport): Promise<void> {
  const session = await getAnalystSession();
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (session.accessToken) headers.Authorization = `Bearer ${session.accessToken}`;
  const res = await fetch(`${BASE}/api/report/pdf`, {
    method: "POST",
    headers,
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

export async function analyzeVoiceAudio(
  file: File,
  onProgress?: (pct: number) => void,
): Promise<VoiceAnalysisReport> {
  const session = await getAnalystSession();
  const form = new FormData();
  form.append("file", file);

  return new Promise<VoiceAnalysisReport>((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", `${BASE}/api/voice/analyze`);
    if (session.accessToken) {
      xhr.setRequestHeader("Authorization", `Bearer ${session.accessToken}`);
    }
    xhr.upload.onprogress = (evt) => {
      if (evt.lengthComputable && onProgress) {
        onProgress(Math.round((evt.loaded / evt.total) * 100));
      }
    };
    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300) {
        try {
          resolve(JSON.parse(xhr.responseText) as VoiceAnalysisReport);
        } catch {
          reject(new Error("Invalid JSON response from voice analysis API."));
        }
        return;
      }
      let message = `HTTP ${xhr.status}`;
      try {
        const parsed = JSON.parse(xhr.responseText) as { detail?: string };
        if (parsed.detail) message = parsed.detail;
      } catch {
        if (xhr.responseText) message = xhr.responseText;
      }
      reject(new Error(message));
    };
    xhr.onerror = () => reject(new Error("Network error uploading audio file."));
    xhr.send(form);
  });
}

export function fetchVoiceHistory() {
  return request<VoiceHistoryItem[]>("/api/voice/history");
}

export function fetchVoiceInvestigation(id: string) {
  return request<VoiceAnalysisReport>(`/api/voice/investigations/${encodeURIComponent(id)}`);
}

export function deleteVoiceInvestigation(id: string) {
  return request<{ status: string; id: string }>(`/api/voice/investigations/${encodeURIComponent(id)}`, {
    method: "DELETE",
  });
}

export async function downloadVoicePdfReport(report: VoiceAnalysisReport): Promise<void> {
  const session = await getAnalystSession();
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (session.accessToken) headers.Authorization = `Bearer ${session.accessToken}`;
  const res = await fetch(`${BASE}/api/voice/report/pdf`, {
    method: "POST",
    headers,
    body: JSON.stringify(report),
  });
  if (!res.ok) {
    throw new Error(`Voice PDF export failed (HTTP ${res.status})`);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `roottrace-voice-${report.investigation_id}.pdf`;
  a.click();
  URL.revokeObjectURL(url);
}
