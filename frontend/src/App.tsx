import { useEffect, useState } from "react";
import { CopilotDrawer } from "./components/CopilotDrawer";
import { CounterfactualLab } from "./components/CounterfactualLab";
import { EvidenceGraph } from "./components/EvidenceGraph";
import { IngestWorkspace } from "./components/IngestWorkspace";
import { IntentAiPanel } from "./components/IntentAiPanel";
import { RoutingTimeline } from "./components/RoutingTimeline";
import { SimpleVerdictCard } from "./components/SimpleVerdictCard";
import { UrlAttachmentLab } from "./components/UrlAttachmentLab";
import {
  analyzeEmlFile,
  analyzeRawText,
  fetchHealth,
  fetchHistory,
  fetchInvestigation,
} from "./lib/api";
import {
  getAnalystSession,
  isSupabaseEnabled,
  signInAnalyst,
  signOutAnalyst,
  type AnalystSession,
} from "./lib/supabase";
import type { AnalysisReport, HistoryItem } from "./types";

type TabKey = "headers" | "urls" | "intent" | "graph" | "counterfactual" | "copilot";

export default function App() {
  const [history, setHistory] = useState<HistoryItem[]>([]);
  const [report, setReport] = useState<AnalysisReport | null>(null);
  const [showDeepDive, setShowDeepDive] = useState(false);
  const [activeTab, setActiveTab] = useState<TabKey>("headers");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [vtConfigured, setVtConfigured] = useState(false);
  const [supabaseConfigured, setSupabaseConfigured] = useState(false);
  const [session, setSession] = useState<AnalystSession>({
    mode: "guest",
    label: "Offline / Guest Analyst",
    accessToken: null,
  });
  const [showAuth, setShowAuth] = useState(false);
  const [authEmail, setAuthEmail] = useState("");
  const [authPassword, setAuthPassword] = useState("");

  const refreshMeta = async () => {
    try {
      const [h, hist] = await Promise.all([fetchHealth(), fetchHistory()]);
      setVtConfigured(h.vt_configured);
      setSupabaseConfigured(h.supabase_configured);
      setHistory(hist);
    } catch {
      setError("Backend API unreachable. Start FastAPI on port 8000.");
    }
  };

  useEffect(() => {
    refreshMeta();
    getAnalystSession().then(setSession);
  }, []);

  const handleAnalyzeFile = async (file: File) => {
    setLoading(true);
    setError(null);
    try {
      const res = await analyzeEmlFile(file);
      setReport(res);
      setHistory(await fetchHistory());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to analyze .eml file");
    } finally {
      setLoading(false);
    }
  };

  const handleAnalyzeRaw = async (rawText: string) => {
    setLoading(true);
    setError(null);
    try {
      const res = await analyzeRawText(rawText);
      setReport(res);
      setHistory(await fetchHistory());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to analyze pasted email");
    } finally {
      setLoading(false);
    }
  };

  const handleLoadHistory = async (id: string) => {
    setLoading(true);
    setError(null);
    try {
      setReport(await fetchInvestigation(id));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load investigation");
    } finally {
      setLoading(false);
    }
  };

  const handleLogin = async () => {
    const errMsg = await signInAnalyst(authEmail, authPassword);
    if (errMsg) {
      setError(errMsg);
      return;
    }
    setShowAuth(false);
    setSession(await getAnalystSession());
    refreshMeta();
  };

  const tabs: Array<{ key: TabKey; label: string }> = [
    { key: "headers", label: "Technical Headers & Routing" },
    { key: "urls", label: "Links & Attachments" },
    { key: "intent", label: "PyTorch AI & Tone Analysis" },
    { key: "graph", label: "Evidence Relationship Graph" },
    { key: "counterfactual", label: 'What-If Simulator' },
    { key: "copilot", label: "Evidence Q&A Copilot" },
  ];

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800 bg-slate-900/90 px-4 py-3">
        <div className="mx-auto max-w-7xl flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <svg className="w-7 h-7 text-cyan-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M12 2L4 5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5l-8-3z" />
              <circle cx="12" cy="11" r="2.5" />
            </svg>
            <div>
              <h1 className="text-base font-bold tracking-wide text-slate-100">
                Merlin-AI <span className="text-xs font-normal text-cyan-400">Plain-English Email Forensics</span>
              </h1>
              <p className="text-[11px] text-slate-400">
                Two-Layer Phishing Investigation Platform • Cyberstrike 2026
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-[11px]">
            <span className="rounded-full border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-0.5 text-emerald-300">
              100% Offline Core Ready
            </span>
            <span className="rounded-full border border-slate-700 bg-slate-800 px-2.5 py-0.5 text-slate-300">
              VT: {vtConfigured ? "Configured" : "Offline Fallback"}
            </span>
            <span className="rounded-full border border-slate-700 bg-slate-800 px-2.5 py-0.5 text-slate-300">
              DB: {supabaseConfigured ? "Supabase" : "Local Memory"}
            </span>
            {isSupabaseEnabled ? (
              session.accessToken ? (
                <button
                  type="button"
                  onClick={async () => {
                    await signOutAnalyst();
                    setSession(await getAnalystSession());
                  }}
                  className="rounded-full border border-cyan-500/40 bg-cyan-500/10 px-2.5 py-0.5 text-cyan-300"
                >
                  {session.label} (Sign out)
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => setShowAuth((v) => !v)}
                  className="rounded-full border border-cyan-500/40 bg-cyan-500/10 px-2.5 py-0.5 text-cyan-300"
                >
                  {session.label} • Sign In
                </button>
              )
            ) : (
              <span className="rounded-full border border-slate-700 bg-slate-800 px-2.5 py-0.5 text-slate-300">
                {session.label}
              </span>
            )}
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl px-4 py-5 space-y-5">
        {showAuth && isSupabaseEnabled && (
          <div className="rounded-lg border border-slate-800 bg-slate-900 p-3 flex flex-wrap gap-2 items-center text-xs">
            <input
              type="email"
              value={authEmail}
              onChange={(e) => setAuthEmail(e.target.value)}
              placeholder="Analyst email"
              className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
            />
            <input
              type="password"
              value={authPassword}
              onChange={(e) => setAuthPassword(e.target.value)}
              placeholder="Password"
              className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
            />
            <button
              type="button"
              onClick={handleLogin}
              className="rounded bg-cyan-500 px-3 py-1.5 font-semibold text-slate-950"
            >
              Sign In
            </button>
          </div>
        )}

        <IngestWorkspace
          history={history}
          loading={loading}
          onAnalyzeFile={handleAnalyzeFile}
          onAnalyzeRaw={handleAnalyzeRaw}
          onLoadHistory={handleLoadHistory}
        />

        {error && (
          <div className="rounded-lg border border-rose-500/40 bg-rose-950/40 px-4 py-2.5 text-xs text-rose-200">
            {error}
          </div>
        )}

        {report && (
          <>
            <SimpleVerdictCard
              report={report}
              showDeepDive={showDeepDive}
              onToggleDeepDive={() => setShowDeepDive((v) => !v)}
            />

            {showDeepDive && (
              <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
                  <div className="flex flex-wrap gap-1.5">
                    {tabs.map((t) => (
                      <button
                        key={t.key}
                        type="button"
                        onClick={() => setActiveTab(t.key)}
                        className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                          activeTab === t.key
                            ? "bg-cyan-500 text-slate-950 font-semibold"
                            : "bg-slate-950/70 text-slate-300 hover:bg-slate-800"
                        }`}
                      >
                        {t.label}
                      </button>
                    ))}
                  </div>
                  <span className="font-mono text-[11px] text-slate-500">
                    Layer 2 • {report.investigation_id}
                  </span>
                </div>

                {activeTab === "headers" && <RoutingTimeline headers={report.headers} />}
                {activeTab === "urls" && (
                  <UrlAttachmentLab
                    urls={report.urls}
                    attachments={report.attachments}
                    vtEnabled={report.vt_enabled}
                  />
                )}
                {activeTab === "intent" && <IntentAiPanel intent={report.content_intent} />}
                {activeTab === "graph" && <EvidenceGraph graph={report.graph} evidence={report.evidence} />}
                {activeTab === "counterfactual" && <CounterfactualLab report={report} />}
                {activeTab === "copilot" && <CopilotDrawer report={report} />}
              </section>
            )}
          </>
        )}
      </main>
    </div>
  );
}
