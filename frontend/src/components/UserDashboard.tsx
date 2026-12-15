import { useMemo, useState, type ReactNode } from "react";
import type { AnalystSession } from "../lib/supabase";
import type { AnalysisReport, HistoryItem } from "../types";
import { EmailPreviewCard } from "./EmailPreviewCard";
import { IngestWorkspace } from "./IngestWorkspace";
import { IntentAiPanel } from "./IntentAiPanel";
import { PieChart } from "./PieChart";
import { RoutingTimeline } from "./RoutingTimeline";
import { SimpleVerdictCard } from "./SimpleVerdictCard";
import { ThemeToggle } from "./ThemeToggle";
import { UrlAttachmentLab } from "./UrlAttachmentLab";
import { VoiceIntelWorkspace } from "./VoiceIntelWorkspace";

export type DashboardSection = "dashboard" | "scanner" | "audio" | "settings";
type ReportTab = "preview" | "headers" | "urls" | "intent";

interface Props {
  session: AnalystSession;
  history: HistoryItem[];
  report: AnalysisReport | null;
  loading: boolean;
  deletingId: string | null;
  error: string | null;
  vtConfigured: boolean;
  supabaseConfigured: boolean;
  initialSection?: DashboardSection;
  onAnalyzeFile: (file: File) => void;
  onAnalyzeRaw: (rawText: string) => void;
  onLoadHistory: (id: string) => void;
  onDeleteHistory: (id: string) => void;
  onBackHome: () => void;
  onSignOut: () => void;
}

function getInitials(label: string): string {
  const clean = label.replace(/@.*/, "").trim();
  const parts = clean.split(/[\s._-]+/).filter(Boolean);
  if (parts.length >= 2) return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
  return (clean.slice(0, 2) || "U").toUpperCase();
}

export function UserDashboard({
  session,
  history,
  report,
  loading,
  deletingId,
  error,
  vtConfigured,
  supabaseConfigured,
  initialSection = "dashboard",
  onAnalyzeFile,
  onAnalyzeRaw,
  onLoadHistory,
  onDeleteHistory,
  onBackHome,
  onSignOut,
}: Props) {
  const [section, setSection] = useState<DashboardSection>(initialSection);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [showMoreInfo, setShowMoreInfo] = useState(false);
  const [activeTab, setActiveTab] = useState<ReportTab>("preview");

  const counts = useMemo(() => {
    let high = 0;
    let warn = 0;
    let safe = 0;
    history.forEach((h) => {
      if (h.risk_score >= 60) high += 1;
      else if (h.risk_score >= 25) warn += 1;
      else safe += 1;
    });
    return { total: history.length, high, warn, safe };
  }, [history]);

  const goSection = (next: DashboardSection) => {
    setSection(next);
    setMobileNavOpen(false);
    const nextHash = next === "dashboard" ? "#/dashboard" : `#/${next}`;
    if (window.location.hash !== nextHash) {
      window.history.replaceState(null, "", nextHash);
    }
  };

  const navItems: Array<{ key: DashboardSection; label: string; icon: ReactNode }> = [
    {
      key: "dashboard",
      label: "Security",
      icon: (
        <svg className="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
          <path d="M12 3l8 3v6c0 4.8-3.2 8.2-8 9-4.8-.8-8-4.2-8-9V6l8-3z" strokeLinejoin="round" />
        </svg>
      ),
    },
    {
      key: "scanner",
      label: "Email Scanner",
      icon: (
        <svg className="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
          <path d="M12 16V4m0 0l-4 4m4-4l4 4M4 16v2a2 2 0 002 2h12a2 2 0 002-2v-2" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      ),
    },
    {
      key: "audio",
      label: "Audio Check",
      icon: (
        <svg className="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
          <path d="M12 3a3 3 0 00-3 3v6a3 3 0 006 0V6a3 3 0 00-3-3z" />
          <path d="M19 10v2a7 7 0 01-14 0v-2M12 19v3m-4 0h8" strokeLinecap="round" />
        </svg>
      ),
    },
    {
      key: "settings",
      label: "Settings",
      icon: (
        <svg className="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
          <circle cx="12" cy="12" r="3" />
          <path d="M19.4 15a1.65 1.65 0 00.33 1.82l.06.06a2 2 0 01-2.83 2.83l-.06-.06a1.65 1.65 0 00-1.82-.33 1.65 1.65 0 00-1 1.51V21a2 2 0 01-4 0v-.09A1.65 1.65 0 009 19.4a1.65 1.65 0 00-1.82.33l-.06.06a2 2 0 01-2.83-2.83l.06-.06a1.65 1.65 0 00.33-1.82 1.65 1.65 0 00-1.51-1H3a2 2 0 010-4h.09A1.65 1.65 0 004.6 9a1.65 1.65 0 00-.33-1.82l-.06-.06a2 2 0 012.83-2.83l.06.06a1.65 1.65 0 001.82.33H9a1.65 1.65 0 001-1.51V3a2 2 0 014 0v.09a1.65 1.65 0 001 1.51 1.65 1.65 0 001.82-.33l.06-.06a2 2 0 012.83 2.83l-.06.06a1.65 1.65 0 00-.33 1.82V9c.26.6.85 1 1.51 1H21a2 2 0 010 4h-.09a1.65 1.65 0 00-1.51 1z" />
        </svg>
      ),
    },
  ];

  const reportTabs: Array<{ key: ReportTab; label: string }> = [
    { key: "preview", label: "Email Preview" },
    { key: "headers", label: "Sender Checks" },
    { key: "urls", label: "Links & Files" },
    { key: "intent", label: "AI Check" },
  ];

  const pageTitle: Record<DashboardSection, string> = {
    dashboard: "Security",
    scanner: "Email Scanner",
    audio: "Audio Check",
    settings: "Settings",
  };

  const renderReportViewer = () => {
    if (!report) return null;
    return (
      <div id="results" className="rounded-lg bg-[#0a0a0a] p-5 space-y-4 text-neutral-100 border border-neutral-800">
        <SimpleVerdictCard
          report={report}
          showDeepDive={showMoreInfo}
          deleting={deletingId === report.investigation_id}
          onToggleDeepDive={() => setShowMoreInfo((v) => !v)}
          onOpenTab={(tab) => {
            setShowMoreInfo(true);
            setActiveTab(tab);
          }}
          onDelete={() => onDeleteHistory(report.investigation_id)}
        />

        {showMoreInfo && (
          <section className="rounded-md border border-neutral-800 bg-[#111111] p-5 space-y-4">
            <div className="flex flex-wrap items-center gap-1.5 border-b border-neutral-800 pb-3">
              {reportTabs.map((t) => (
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

            {activeTab === "preview" && <EmailPreviewCard report={report} />}
            {activeTab === "headers" && <RoutingTimeline headers={report.headers} />}
            {activeTab === "urls" && (
              <UrlAttachmentLab
                urls={report.urls}
                attachments={report.attachments}
                vtEnabled={report.vt_enabled}
              />
            )}
            {activeTab === "intent" && <IntentAiPanel intent={report.content_intent} />}
          </section>
        )}
      </div>
    );
  };

  return (
    <div className="min-h-screen flex bg-[#f7f6f2] text-neutral-900">
      <aside
        className={`fixed inset-y-0 left-0 z-40 w-[240px] bg-[#111111] text-neutral-300 flex flex-col justify-between transition-transform lg:static lg:translate-x-0 ${
          mobileNavOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="p-5 space-y-6">
          <div className="flex items-center gap-2.5">
            <svg className="w-6 h-6 text-white" viewBox="0 0 28 28" fill="none">
              <path d="M14 2L25 8.5V19.5L14 26L3 19.5V8.5L14 2Z" stroke="currentColor" strokeWidth="1.8" />
              <path d="M14 7L20 10.5V17.5L14 21L8 17.5V10.5L14 7Z" fill="currentColor" />
            </svg>
            <div className="leading-none">
              <div className="text-sm font-bold text-white tracking-tight">merlin-ai</div>
              <div className="text-[0.8125rem] text-neutral-400 mt-0.5">Security Console</div>
            </div>
          </div>

          <nav className="space-y-1 text-[0.95rem]">
            {navItems.map((item) => {
              const active = section === item.key;
              return (
                <button
                  key={item.key}
                  type="button"
                  onClick={() => goSection(item.key)}
                  className={`w-full flex items-center gap-3 rounded-md px-3 py-2 text-left transition cursor-pointer ${
                    active
                      ? "bg-[#262626] text-white font-semibold"
                      : "text-neutral-400 hover:bg-[#1b1b1b] hover:text-neutral-100"
                  }`}
                >
                  {item.icon}
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>
        </div>

        <div className="p-5 border-t border-neutral-800 space-y-2 text-sm">
          <button
            type="button"
            onClick={onSignOut}
            className="w-full text-left px-2 py-1.5 text-neutral-400 hover:text-white transition cursor-pointer"
          >
            Sign out
          </button>
          <button
            type="button"
            onClick={onBackHome}
            className="w-full flex items-center gap-2 px-2 py-1.5 text-neutral-300 hover:text-white transition cursor-pointer"
          >
            <span>&larr;</span>
            <span>Back to Home</span>
          </button>
        </div>
      </aside>

      {mobileNavOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/50 lg:hidden"
          onClick={() => setMobileNavOpen(false)}
        />
      )}

      <div className="flex-1 min-w-0 flex flex-col">
        <header className="px-6 lg:px-10 py-5 flex items-center justify-between gap-4 border-b border-neutral-200/80 bg-[#f7f6f2]">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation"
              className="lg:hidden rounded border border-neutral-300 bg-white px-2.5 py-1.5 text-xs font-medium text-neutral-800"
            >
              Menu
            </button>
            <h1 className="text-2xl font-bold tracking-tight text-neutral-900">
              {pageTitle[section]}
            </h1>
          </div>

          <div className="flex items-center gap-3">
            <ThemeToggle />
            <button
              type="button"
              onClick={() => goSection("settings")}
              title={session.label}
              className="inline-flex h-8 w-8 items-center justify-center rounded-full bg-rose-200 text-xs font-bold text-black cursor-pointer"
            >
              {getInitials(session.label)}
            </button>
          </div>
        </header>

        <main className="flex-1 px-6 lg:px-10 py-6 space-y-6 max-w-[1280px] w-full">
          {error && (
            <div className="rounded-md border border-rose-300 bg-rose-50 px-4 py-3 text-xs text-rose-800">
              {error}
            </div>
          )}

          {section === "dashboard" && (
            <>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3.5">
                {[
                  { label: "Total Scans", value: `${counts.total}`, dot: "bg-neutral-400" },
                  { label: "High Risk", value: `${counts.high}`, dot: "bg-rose-500" },
                  { label: "Looks Safe", value: `${counts.safe}`, dot: "bg-emerald-500" },
                  {
                    label: "VirusTotal",
                    value: vtConfigured ? "Active" : "Inactive",
                    dot: vtConfigured ? "bg-emerald-500" : "bg-neutral-400",
                  },
                ].map((card) => (
                  <div
                    key={card.label}
                    className="rounded-md border border-neutral-200 bg-white p-4 flex flex-col justify-between gap-2"
                  >
                    <div className="text-xs font-medium text-neutral-500">{card.label}</div>
                    <div className="flex items-center gap-2 text-xl font-bold text-neutral-900">
                      <span className={`h-2.5 w-2.5 rounded-full ${card.dot}`} />
                      {card.value}
                    </div>
                  </div>
                ))}
              </div>

              <div className="rounded-lg bg-[#0a0a0a] p-5 border border-neutral-800">
                <PieChart
                  centerValue={`${counts.total}`}
                  centerLabel="Scans"
                  slices={[
                    { label: "Safe", value: counts.safe, color: "#10b981" },
                    { label: "Caution", value: counts.warn, color: "#f59e0b" },
                    { label: "High Risk", value: counts.high, color: "#f43f5e" },
                  ]}
                />
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <button
                  type="button"
                  onClick={() => goSection("scanner")}
                  className="text-left rounded-lg border border-neutral-200 bg-white p-6 hover:border-neutral-400 transition cursor-pointer"
                >
                  <div className="text-lg font-bold text-neutral-900">Email Scanner &rarr;</div>
                </button>
                <button
                  type="button"
                  onClick={() => goSection("audio")}
                  className="text-left rounded-lg border border-neutral-200 bg-white p-6 hover:border-neutral-400 transition cursor-pointer"
                >
                  <div className="text-lg font-bold text-neutral-900">Audio Check &rarr;</div>
                </button>
              </div>

              {renderReportViewer()}
            </>
          )}

          {section === "scanner" && (
            <div className="space-y-6">
              <div className="rounded-lg bg-[#0a0a0a] p-5 border border-neutral-800">
                <IngestWorkspace
                  history={history}
                  activeInvestigationId={report?.investigation_id ?? null}
                  showHistory={false}
                  loading={loading}
                  deletingId={deletingId}
                  onAnalyzeFile={(f) => {
                    setShowMoreInfo(false);
                    onAnalyzeFile(f);
                  }}
                  onAnalyzeRaw={(t) => {
                    setShowMoreInfo(false);
                    onAnalyzeRaw(t);
                  }}
                  onLoadHistory={onLoadHistory}
                  onDeleteHistory={onDeleteHistory}
                />
              </div>
              {renderReportViewer()}
            </div>
          )}

          {section === "audio" && <VoiceIntelWorkspace embedded />}

          {section === "settings" && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="rounded-md border border-neutral-200 bg-white p-5 space-y-3">
                <h2 className="text-sm font-semibold text-neutral-900">Account</h2>
                <div className="flex items-center gap-3">
                  <span className="inline-flex h-11 w-11 items-center justify-center rounded-full bg-rose-200 text-sm font-bold text-black">
                    {getInitials(session.label)}
                  </span>
                  <div>
                    <div className="text-sm font-semibold text-neutral-900">{session.label}</div>
                    <div className="text-xs text-neutral-500">{session.email || "No email"}</div>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={onSignOut}
                  className="rounded-md border border-neutral-300 bg-white px-4 py-2 text-xs font-medium text-neutral-900 hover:bg-neutral-100 cursor-pointer"
                >
                  Sign Out
                </button>
              </div>

              <div className="rounded-md border border-neutral-200 bg-white p-5 space-y-3">
                <h2 className="text-sm font-semibold text-neutral-900">System Status</h2>
                <dl className="space-y-2 text-xs">
                  <div className="flex justify-between border-b border-neutral-100 pb-2">
                    <dt className="text-neutral-500">Email &amp; Audio Models</dt>
                    <dd className="font-semibold text-emerald-700">Active</dd>
                  </div>
                  <div className="flex justify-between border-b border-neutral-100 pb-2">
                    <dt className="text-neutral-500">VirusTotal</dt>
                    <dd className={`font-semibold ${vtConfigured ? "text-emerald-700" : "text-neutral-600"}`}>
                      {vtConfigured ? "Active" : "Inactive"}
                    </dd>
                  </div>
                  <div className="flex justify-between">
                    <dt className="text-neutral-500">Storage</dt>
                    <dd className="font-medium text-neutral-900">
                      {supabaseConfigured ? "Supabase" : "Local Memory"}
                    </dd>
                  </div>
                </dl>
              </div>
            </div>
          )}
        </main>
      </div>
    </div>
  );
}
