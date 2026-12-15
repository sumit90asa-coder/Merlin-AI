import { useEffect, useState } from "react";
import { AuthPage } from "./components/AuthPage";
import { CopilotDrawer } from "./components/CopilotDrawer";
import { CounterfactualLab } from "./components/CounterfactualLab";
import { EmailPreviewCard } from "./components/EmailPreviewCard";
import { EvidenceGraph } from "./components/EvidenceGraph";
import { HeroSection } from "./components/HeroSection";
import { IngestWorkspace } from "./components/IngestWorkspace";
import { IntentAiPanel } from "./components/IntentAiPanel";
import { RoutingTimeline } from "./components/RoutingTimeline";
import { SimpleVerdictCard } from "./components/SimpleVerdictCard";
import { UrlAttachmentLab } from "./components/UrlAttachmentLab";
import {
  analyzeEmlFile,
  analyzeRawText,
  deleteInvestigation,
  fetchHealth,
  fetchHistory,
  fetchInvestigation,
} from "./lib/api";
import {
  getAnalystSession,
  signOutAnalyst,
  type AnalystSession,
} from "./lib/supabase";
import type { AnalysisReport, HistoryItem } from "./types";

type PageView = "landing" | "scanner" | "login" | "register";
type TabKey = "headers" | "urls" | "intent" | "graph" | "counterfactual" | "copilot";

function readHashView(): PageView {
  const hash = window.location.hash.replace(/^#\/?/, "").toLowerCase();
  if (hash === "scanner" || hash === "upload-eml" || hash === "paste-email" || hash === "history") {
    return "scanner";
  }
  if (hash === "login") return "login";
  if (hash === "register") return "register";
  return "landing";
}

export default function App() {
  const [view, setView] = useState<PageView>(() => readHashView());
  const [history, setHistory] = useState<HistoryItem[]>([]);
  const [report, setReport] = useState<AnalysisReport | null>(null);
  const [showDeepDive, setShowDeepDive] = useState(false);
  const [activeTab, setActiveTab] = useState<TabKey>("headers");
  const [loading, setLoading] = useState(false);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [vtConfigured, setVtConfigured] = useState(false);
  const [supabaseConfigured, setSupabaseConfigured] = useState(false);
  const [session, setSession] = useState<AnalystSession>({
    mode: "guest",
    label: "Guest",
    email: null,
    accessToken: null,
  });

  const navigate = (next: PageView, scrollTarget?: string) => {
    setError(null);
    setView(next);
    const nextHash = next === "landing" ? "#/" : `#/${next}`;
    if (window.location.hash !== nextHash) {
      window.history.pushState(null, "", nextHash);
    }
    setTimeout(() => {
      if (scrollTarget) {
        document.getElementById(scrollTarget)?.scrollIntoView({ behavior: "smooth", block: "start" });
      } else {
        window.scrollTo({ top: 0, behavior: "smooth" });
      }
    }, 50);
  };

  const refreshMeta = async () => {
    try {
      const [h, hist] = await Promise.all([fetchHealth(), fetchHistory()]);
      setVtConfigured(h.vt_configured);
      setSupabaseConfigured(h.supabase_configured);
      setHistory(hist);
    } catch {
      setError("Backend API unreachable. Ensure the FastAPI server is running.");
    }
  };

  useEffect(() => {
    refreshMeta();
    getAnalystSession().then(setSession);
    const onHashChange = () => setView(readHashView());
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  const scrollToId = (id: string) => {
    document.getElementById(id)?.scrollIntoView({ behavior: "smooth", block: "start" });
  };

  const handleAnalyzeFile = async (file: File) => {
    setLoading(true);
    setError(null);
    try {
      const res = await analyzeEmlFile(file);
      setReport(res);
      setHistory(await fetchHistory());
      setTimeout(() => scrollToId("results"), 80);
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
      setTimeout(() => scrollToId("results"), 80);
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
      setTimeout(() => scrollToId("results"), 80);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load investigation");
    } finally {
      setLoading(false);
    }
  };

  const handleDeleteHistory = async (id: string) => {
    setDeletingId(id);
    setError(null);
    try {
      await deleteInvestigation(id);
      setHistory((prev) => prev.filter((item) => item.id !== id));
      setReport((prev) => (prev?.investigation_id === id ? null : prev));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete investigation");
    } finally {
      setDeletingId(null);
    }
  };

  const handleAuthSuccess = async () => {
    setSession(await getAnalystSession());
    await refreshMeta();
    navigate("scanner");
  };

  const handleSignOut = async () => {
    await signOutAnalyst();
    setSession(await getAnalystSession());
    await refreshMeta();
  };

  const isSignedIn = session.mode !== "guest";

  const tabs: Array<{ key: TabKey; label: string }> = [
    { key: "headers", label: "Headers & Routing" },
    { key: "urls", label: "Links & Attachments" },
    { key: "intent", label: "AI Model & Tone" },
    { key: "graph", label: "Evidence Graph" },
    { key: "counterfactual", label: "What-If Simulator" },
    { key: "copilot", label: "Evidence Copilot" },
  ];

  return (
    <div id="top" className="min-h-screen flex flex-col bg-[#0a0a0a] text-neutral-100">
      <header className="sticky top-0 z-30 border-b border-neutral-900 bg-[#0a0a0a]/90 backdrop-blur-md">
        <div className="mx-auto max-w-7xl px-6 h-16 flex items-center justify-between gap-4">
          <button
            type="button"
            onClick={() => navigate("landing")}
            className="flex items-center gap-2.5 cursor-pointer"
          >
            <svg className="w-6 h-6 text-white" viewBox="0 0 28 28" fill="none">
              <path d="M14 2L25 8.5V19.5L14 26L3 19.5V8.5L14 2Z" stroke="currentColor" strokeWidth="1.8" />
              <path d="M14 7L20 10.5V17.5L14 21L8 17.5V10.5L14 7Z" fill="currentColor" />
            </svg>
            <div className="leading-none text-left">
              <div className="text-[15px] font-bold tracking-tight text-white">merlin-ai</div>
              <div className="text-[9px] text-neutral-500 text-right tracking-wide">security.</div>
            </div>
          </button>

          <nav className="hidden md:flex items-center gap-7 text-[13px] text-neutral-400">
            <button
              type="button"
              onClick={() => navigate("landing")}
              className={`hover:text-white transition cursor-pointer ${view === "landing" ? "text-white font-medium" : ""}`}
            >
              Home
            </button>
            <button
              type="button"
              onClick={() => navigate("landing", "capabilities")}
              className="hover:text-white transition cursor-pointer"
            >
              Capabilities
            </button>
            <button
              type="button"
              onClick={() => navigate("scanner")}
              className={`hover:text-white transition cursor-pointer ${view === "scanner" ? "text-white font-medium" : ""}`}
            >
              Scanner
            </button>
            <button
              type="button"
              onClick={() => navigate("scanner", "history")}
              className="hover:text-white transition cursor-pointer"
            >
              History
            </button>
          </nav>

          <div className="flex items-center gap-2">
            {isSignedIn ? (
              <>
                <span className="hidden sm:inline-flex items-center gap-1.5 rounded-[4px] border border-neutral-800 bg-[#111111] px-2.5 py-1.5 text-[11px] text-neutral-300">
                  <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
                  <span className="max-w-[140px] truncate">{session.label}</span>
                </span>
                <button
                  type="button"
                  onClick={handleSignOut}
                  className="rounded-[4px] border border-neutral-700 bg-transparent px-3 py-2 text-xs text-neutral-300 hover:border-white hover:text-white transition cursor-pointer"
                >
                  Sign Out
                </button>
              </>
            ) : (
              <>
                <button
                  type="button"
                  onClick={() => navigate("login")}
                  className="px-3 py-2 text-xs font-medium text-neutral-300 hover:text-white transition cursor-pointer"
                >
                  Login
                </button>
                <button
                  type="button"
                  onClick={() => navigate("register")}
                  className="hidden sm:inline-flex rounded-[4px] border border-neutral-700 px-3.5 py-2 text-xs font-medium text-neutral-200 hover:border-white hover:text-white transition cursor-pointer"
                >
                  Register
                </button>
              </>
            )}
            <button
              type="button"
              onClick={() => navigate("scanner")}
              className="rounded-[4px] bg-white px-4 py-2 text-xs font-semibold text-black hover:bg-neutral-200 transition cursor-pointer"
            >
              Scan Email
            </button>
          </div>
        </div>
      </header>

      <div className="flex-1">
        {view === "landing" && (
          <HeroSection
            isSignedIn={isSignedIn}
            onOpenScanner={() => navigate("scanner")}
            onOpenRegister={() => navigate("register")}
            onOpenLogin={() => navigate("login")}
          />
        )}

        {(view === "login" || view === "register") && (
          <AuthPage
            initialMode={view}
            onModeChange={(nextMode) => navigate(nextMode)}
            onSuccess={handleAuthSuccess}
            onBackHome={() => navigate("landing")}
          />
        )}

        {view === "scanner" && (
          <main className="mx-auto max-w-7xl px-6 py-10 space-y-8">
            <div className="flex flex-wrap items-end justify-between gap-4 border-b border-neutral-900 pb-5">
              <div className="space-y-1">
                <div className="font-mono text-[10px] uppercase tracking-[0.18em] text-neutral-500">
                  Merlin-AI Forensic Workspace
                </div>
                <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-white">
                  Inspect any suspicious email.
                </h1>
              </div>
              <div className="flex items-center gap-2 text-xs">
                <button
                  type="button"
                  onClick={() => scrollToId("upload-eml")}
                  className="rounded-[4px] border border-neutral-800 bg-[#111111] px-3 py-1.5 text-neutral-300 hover:border-neutral-500 hover:text-white cursor-pointer"
                >
                  .eml Upload
                </button>
                <button
                  type="button"
                  onClick={() => scrollToId("paste-email")}
                  className="rounded-[4px] border border-neutral-800 bg-[#111111] px-3 py-1.5 text-neutral-300 hover:border-neutral-500 hover:text-white cursor-pointer"
                >
                  Mail Text Box
                </button>
                <button
                  type="button"
                  onClick={() => scrollToId("history")}
                  className="rounded-[4px] border border-neutral-800 bg-[#111111] px-3 py-1.5 text-neutral-300 hover:border-neutral-500 hover:text-white cursor-pointer"
                >
                  Saved ({history.length})
                </button>
              </div>
            </div>

            {error && (
              <div className="rounded-md border border-rose-500/40 bg-rose-950/30 px-4 py-3 text-xs text-rose-200">
                {error}
              </div>
            )}

            <IngestWorkspace
              history={history}
              activeInvestigationId={report?.investigation_id ?? null}
              loading={loading}
              deletingId={deletingId}
              onAnalyzeFile={handleAnalyzeFile}
              onAnalyzeRaw={handleAnalyzeRaw}
              onLoadHistory={handleLoadHistory}
              onDeleteHistory={handleDeleteHistory}
            />

            {report && (
              <div id="results" className="scroll-mt-20 space-y-6 pt-2">
                <SimpleVerdictCard
                  report={report}
                  showDeepDive={showDeepDive}
                  onToggleDeepDive={() => setShowDeepDive((v) => !v)}
                  onOpenAiTab={() => {
                    setShowDeepDive(true);
                    setActiveTab("intent");
                  }}
                />

                <EmailPreviewCard report={report} />

                {showDeepDive && (
                  <section className="rounded-md border border-neutral-800 bg-[#111111] p-5 space-y-4">
                    <div className="flex flex-wrap items-center justify-between gap-3 border-b border-neutral-800 pb-3">
                      <div className="flex flex-wrap gap-1.5">
                        {tabs.map((t) => (
                          <button
                            key={t.key}
                            type="button"
                            onClick={() => setActiveTab(t.key)}
                            className={`rounded-[4px] px-3 py-1.5 text-xs font-medium transition cursor-pointer ${
                              activeTab === t.key
                                ? "bg-white text-black font-semibold"
                                : "border border-neutral-800 bg-[#0a0a0a] text-neutral-300 hover:border-neutral-600 hover:text-white"
                            }`}
                          >
                            {t.label}
                          </button>
                        ))}
                      </div>
                      <span className="font-mono text-[11px] text-neutral-500">
                        Layer 2 &bull; {report.investigation_id}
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
              </div>
            )}
          </main>
        )}
      </div>

      <footer className="border-t border-neutral-900 bg-[#0a0a0a]">
        <div className="mx-auto max-w-7xl px-6 py-5 flex flex-wrap items-center justify-between gap-3 text-[11px] text-neutral-500">
          <span>Merlin-AI Security &bull; Trust headers, not hype.</span>
          <div className="flex flex-wrap items-center gap-2">
            <span className="rounded-[4px] border border-neutral-800 bg-[#111111] px-2.5 py-1 text-neutral-300">
              Core: Offline Ready
            </span>
            <span className="rounded-[4px] border border-neutral-800 bg-[#111111] px-2.5 py-1 text-neutral-400">
              VT: {vtConfigured ? "Configured" : "Offline Fallback"}
            </span>
            <span className="rounded-[4px] border border-neutral-800 bg-[#111111] px-2.5 py-1 text-neutral-400">
              DB: {supabaseConfigured ? "Supabase" : "Local Memory"}
            </span>
            <span className="rounded-[4px] border border-neutral-800 bg-[#111111] px-2.5 py-1 text-neutral-400">
              Auth: {session.mode === "supabase" ? "Supabase" : session.mode === "local" ? "Local Account" : "Guest"}
            </span>
          </div>
        </div>
      </footer>
    </div>
  );
}
