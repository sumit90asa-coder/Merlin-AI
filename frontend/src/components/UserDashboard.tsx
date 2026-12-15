import { useMemo, useState, type ReactNode } from "react";
import { downloadPdfReport } from "../lib/api";
import type { AnalystSession } from "../lib/supabase";
import type { AnalysisReport, HistoryItem } from "../types";
import { EmailPreviewCard } from "./EmailPreviewCard";
import { IngestWorkspace } from "./IngestWorkspace";
import { IntentAiPanel } from "./IntentAiPanel";
import { RoutingTimeline } from "./RoutingTimeline";
import { SimpleVerdictCard } from "./SimpleVerdictCard";
import { ThemeToggle } from "./ThemeToggle";
import { UrlAttachmentLab } from "./UrlAttachmentLab";

export type DashboardSection = "dashboard" | "scanner" | "history" | "settings";
type ReportTab = "headers" | "urls" | "intent";
type VerdictFilter = "all" | "high" | "suspicious" | "benign";
type SourceFilter = "all" | "eml" | "raw_paste";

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

function formatDateCell(iso: string): { date: string; time: string } {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return { date: iso.slice(0, 10) || "-", time: "" };
  return {
    date: d.toLocaleDateString(undefined, { month: "2-digit", day: "2-digit", year: "numeric" }),
    time: d.toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" }),
  };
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
  const [showDeepDive, setShowDeepDive] = useState(false);
  const [activeTab, setActiveTab] = useState<ReportTab>("headers");

  // Monitoring table filters
  const [verdictTab, setVerdictTab] = useState<VerdictFilter>("all");
  const [sourceFilter, setSourceFilter] = useState<SourceFilter>("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [openMenuId, setOpenMenuId] = useState<string | null>(null);

  const counts = useMemo(() => {
    let high = 0;
    let suspicious = 0;
    let benign = 0;
    history.forEach((h) => {
      if (h.risk_score >= 60) high += 1;
      else if (h.risk_score >= 25) suspicious += 1;
      else benign += 1;
    });
    return { total: history.length, high, suspicious, benign };
  }, [history]);

  const filteredHistory = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return history.filter((h) => {
      if (verdictTab === "high" && h.risk_score < 60) return false;
      if (verdictTab === "suspicious" && (h.risk_score < 25 || h.risk_score >= 60)) return false;
      if (verdictTab === "benign" && h.risk_score >= 25) return false;
      if (sourceFilter !== "all" && h.input_mode !== sourceFilter) return false;
      if (q) {
        const hay = `${h.id} ${h.subject} ${h.sender} ${h.verdict}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [history, verdictTab, sourceFilter, searchQuery]);

  const goSection = (next: DashboardSection) => {
    setSection(next);
    setMobileNavOpen(false);
    setOpenMenuId(null);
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
      label: "Scanner",
      icon: (
        <svg className="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
          <path d="M12 16V4m0 0l-4 4m4-4l4 4M4 16v2a2 2 0 002 2h12a2 2 0 002-2v-2" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      ),
    },
    {
      key: "history",
      label: "Mail History",
      icon: (
        <svg className="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
          <rect x="3" y="5" width="18" height="14" rx="2" />
          <path d="M3 7l9 6 9-6" strokeLinecap="round" strokeLinejoin="round" />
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
    { key: "headers", label: "Headers & Routing" },
    { key: "urls", label: "Links & Attachments" },
    { key: "intent", label: "AI Model & Tone" },
  ];

  const pageTitle: Record<DashboardSection, string> = {
    dashboard: "Security",
    scanner: "Email Scanner",
    history: "Mail History",
    settings: "Settings",
  };

  const renderMonitoringTable = () => (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <h2 className="text-lg font-bold tracking-tight text-neutral-900">Monitoring</h2>
        <span
          className="inline-flex h-4 w-4 items-center justify-center rounded-full border border-neutral-400 text-xs text-neutral-600"
          title="Live activity log of uploaded .eml files and pasted email scans"
        >
          i
        </span>
      </div>

      {/* Underline tabs */}
      <div className="flex items-center gap-6 border-b border-neutral-200 text-xs font-medium overflow-x-auto">
        {(
          [
            ["all", "Activity"],
            ["high", `High Risk (${counts.high})`],
            ["suspicious", `Suspicious (${counts.suspicious})`],
            ["benign", `Looks Safe (${counts.benign})`],
          ] as Array<[VerdictFilter, string]>
        ).map(([key, label]) => (
          <button
            key={key}
            type="button"
            onClick={() => setVerdictTab(key)}
            className={`pb-2.5 whitespace-nowrap border-b-2 transition cursor-pointer ${
              verdictTab === key
                ? "border-neutral-900 text-neutral-900 font-semibold"
                : "border-transparent text-neutral-500 hover:text-neutral-800"
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {/* Filter pills row */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <input
            type="search"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search subject, sender, or ID..."
            className="rounded-full border border-neutral-900 bg-white px-3.5 py-1.5 text-xs text-neutral-900 placeholder:text-neutral-400 focus:outline-none w-56"
          />

          <select
            aria-label="Filter by input type"
            value={sourceFilter}
            onChange={(e) => setSourceFilter(e.target.value as SourceFilter)}
            className="rounded-full border border-neutral-300 bg-[#eeece6] px-3.5 py-1.5 text-xs font-medium text-neutral-800 focus:outline-none cursor-pointer"
          >
            <option value="all">Content: All</option>
            <option value="eml">.eml Upload</option>
            <option value="raw_paste">Mail Text</option>
          </select>
        </div>

        <div className="flex items-center gap-4 text-xs font-medium">
          <button
            type="button"
            onClick={() => {
              setVerdictTab("all");
              setSourceFilter("all");
              setSearchQuery("");
            }}
            className="text-neutral-800 underline underline-offset-4 hover:text-black cursor-pointer"
          >
            Clear
          </button>
          <button
            type="button"
            onClick={() => {
              if (report) {
                downloadPdfReport(report).catch(() => undefined);
              } else {
                goSection("scanner");
              }
            }}
            className="text-neutral-900 font-semibold underline underline-offset-4 hover:text-black cursor-pointer"
          >
            {report ? "Create report" : "New scan"}
          </button>
        </div>
      </div>

      {/* Crisp white data table */}
      <div className="rounded-md border border-neutral-200 bg-white overflow-x-auto">
        <table className="w-full text-left border-collapse text-xs min-w-[700px]">
          <thead>
            <tr className="border-b border-neutral-200 text-[0.8125rem] font-medium text-neutral-500">
              <th className="py-3 px-4">Date</th>
              <th className="py-3 px-4">Activity</th>
              <th className="py-3 px-4">Details</th>
              <th className="py-3 px-4">Sender</th>
              <th className="py-3 px-4">Content</th>
              <th className="py-3 px-4 text-right w-36">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-neutral-200">
            {filteredHistory.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-10 px-4 text-center text-neutral-500">
                  {history.length === 0 ? (
                    <span>
                      No emails scanned yet.{" "}
                      <button
                        type="button"
                        onClick={() => goSection("scanner")}
                        className="font-semibold text-neutral-900 underline underline-offset-4 cursor-pointer"
                      >
                        Upload an .eml file or paste mail text
                      </button>{" "}
                      to begin.
                    </span>
                  ) : (
                    "No scans match your current filters."
                  )}
                </td>
              </tr>
            ) : (
              filteredHistory.map((h) => {
                const { date, time } = formatDateCell(h.created_at);
                const isHigh = h.risk_score >= 60;
                const isMed = h.risk_score >= 25 && h.risk_score < 60;
                const pillCls = isHigh
                  ? "bg-rose-50 text-rose-700 border-rose-200"
                  : isMed
                  ? "bg-amber-50 text-amber-700 border-amber-200"
                  : "bg-emerald-50 text-emerald-700 border-emerald-200";
                const isConfirming = confirmDeleteId === h.id;
                const isDeleting = deletingId === h.id;
                const senderLabel = h.sender || "No sender header";

                return (
                  <tr
                    key={h.id}
                    className={`hover:bg-[#faf9f6] transition ${
                      report?.investigation_id === h.id ? "bg-[#f4f2ec]" : ""
                    }`}
                  >
                    <td className="py-3.5 px-4 align-top whitespace-nowrap text-neutral-800">
                      <div className="font-medium">{date}</div>
                      <div className="text-[0.8125rem] text-neutral-500">{time}</div>
                    </td>

                    <td className="py-3.5 px-4 align-top max-w-[230px]">
                      <button
                        type="button"
                        onClick={() => {
                          onLoadHistory(h.id);
                        }}
                        className="text-left group cursor-pointer"
                      >
                        <div className="font-medium text-neutral-900 group-hover:underline truncate max-w-[210px]">
                          {h.subject || "(No Subject)"}
                        </div>
                        <div className="text-[0.8125rem] text-neutral-500 font-mono">{h.id}</div>
                      </button>
                    </td>

                    <td className="py-3.5 px-4 align-top">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className={`rounded-full border px-2 py-0.5 text-xs font-semibold ${pillCls}`}>
                          {h.risk_score}/100 &bull; {isHigh ? "High Risk" : isMed ? "Suspicious" : "Safe"}
                        </span>
                      </div>
                      <div className="mt-1 text-[0.8125rem] text-neutral-500">
                        Confidence: {h.confidence}
                      </div>
                    </td>

                    <td className="py-3.5 px-4 align-top">
                      <div className="flex items-center gap-2.5">
                        <span className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-rose-200 text-xs font-bold text-neutral-900">
                          {getInitials(h.sender || h.id)}
                        </span>
                        <div className="min-w-0">
                          <div className="font-medium text-neutral-900 truncate max-w-[160px]">
                            {senderLabel}
                          </div>
                          <div className="text-[0.8125rem] text-neutral-500 truncate max-w-[160px]">
                            {h.verdict}
                          </div>
                        </div>
                      </div>
                    </td>

                    <td className="py-3.5 px-4 align-top text-neutral-600 whitespace-nowrap">
                      {h.input_mode === "eml" ? ".eml file" : "Mail text"}
                    </td>

                    <td className="py-3.5 px-4 align-top text-right whitespace-nowrap">
                      {isConfirming ? (
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => setConfirmDeleteId(null)}
                            className="rounded border border-neutral-300 bg-white px-2 py-1 text-[0.8125rem] text-neutral-700 hover:bg-neutral-100 cursor-pointer"
                          >
                            Cancel
                          </button>
                          <button
                            type="button"
                            disabled={isDeleting}
                            onClick={() => {
                              setConfirmDeleteId(null);
                              setOpenMenuId(null);
                              onDeleteHistory(h.id);
                            }}
                            className="rounded bg-rose-600 px-2 py-1 text-[0.8125rem] font-semibold text-white hover:bg-rose-700 disabled:opacity-50 cursor-pointer"
                          >
                            {isDeleting ? "..." : "Delete"}
                          </button>
                        </div>
                      ) : (
                        <div className="relative inline-flex items-center gap-1">
                          <button
                            type="button"
                            onClick={() => onLoadHistory(h.id)}
                            className="rounded border border-neutral-200 bg-white px-2.5 py-1 text-[0.8125rem] font-medium text-neutral-800 hover:border-neutral-400 cursor-pointer"
                          >
                            View
                          </button>
                          <button
                            type="button"
                            aria-label={`More actions for ${h.id}`}
                            onClick={() => setOpenMenuId((prev) => (prev === h.id ? null : h.id))}
                            className="rounded px-1.5 py-1 text-neutral-600 hover:bg-neutral-100 font-bold tracking-widest cursor-pointer"
                          >
                            &hellip;
                          </button>
                          {openMenuId === h.id && (
                            <div className="absolute right-0 top-8 z-20 w-36 rounded-md border border-neutral-200 bg-white shadow-lg py-1 text-left">
                              <button
                                type="button"
                                onClick={() => {
                                  setOpenMenuId(null);
                                  onLoadHistory(h.id);
                                }}
                                className="block w-full px-3 py-1.5 text-xs text-neutral-800 hover:bg-neutral-100 cursor-pointer"
                              >
                                View Report
                              </button>
                              <button
                                type="button"
                                onClick={() => {
                                  setOpenMenuId(null);
                                  setConfirmDeleteId(h.id);
                                }}
                                className="block w-full px-3 py-1.5 text-xs font-medium text-rose-600 hover:bg-rose-50 cursor-pointer"
                              >
                                Delete Mail
                              </button>
                            </div>
                          )}
                        </div>
                      )}
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );

  const renderReportViewer = () => {
    if (!report) return null;
    const vtUrlHits = report.urls.filter((u) => u.vt_reputation);
    const vtAttHits = report.attachments.filter((a) => a.vt_reputation);
    const vtRows = [
      ...vtUrlHits.map((u) => ({
        kind: "Domain",
        target: u.registered_domain || u.domain,
        malicious: Number(u.vt_reputation?.malicious ?? 0),
        suspicious: Number(u.vt_reputation?.suspicious ?? 0),
        harmless: Number(u.vt_reputation?.harmless ?? 0),
        status: String(u.vt_reputation?.status ?? "unknown"),
      })),
      ...vtAttHits.map((a) => ({
        kind: "File",
        target: a.filename,
        malicious: Number(a.vt_reputation?.malicious ?? 0),
        suspicious: Number(a.vt_reputation?.suspicious ?? 0),
        harmless: Number(a.vt_reputation?.harmless ?? 0),
        status: String(a.vt_reputation?.status ?? "unknown"),
      })),
    ];
    const vtTotalMalicious = vtRows.reduce((sum, r) => sum + r.malicious, 0);
    const vtTotalSuspicious = vtRows.reduce((sum, r) => sum + r.suspicious, 0);
    const vtTotalHarmless = vtRows.reduce((sum, r) => sum + r.harmless, 0);
    return (
      <div id="results" className="rounded-lg bg-[#0a0a0a] p-5 space-y-5 text-neutral-100 border border-neutral-800">
        {report.vt_enabled && (
          <div className="rounded-md border border-neutral-800 bg-[#111111] p-4 space-y-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span
                  className={`h-2 w-2 rounded-full ${
                    vtTotalMalicious > 0
                      ? "bg-rose-500"
                      : vtTotalSuspicious > 0
                      ? "bg-amber-400"
                      : "bg-emerald-400"
                  }`}
                />
                <span className="font-mono text-[0.8125rem] font-semibold uppercase tracking-[0.14em] text-white">
                  VirusTotal
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-4 font-mono text-[0.8125rem]">
                <span className="text-neutral-400">
                  Checked <strong className="text-white">{vtRows.length}</strong>
                </span>
                <span className={vtTotalMalicious > 0 ? "text-rose-400 font-semibold" : "text-neutral-400"}>
                  Malicious <strong className={vtTotalMalicious > 0 ? "text-rose-400" : "text-neutral-200"}>{vtTotalMalicious}</strong>
                </span>
                <span className={vtTotalSuspicious > 0 ? "text-amber-300 font-semibold" : "text-neutral-400"}>
                  Suspicious <strong className={vtTotalSuspicious > 0 ? "text-amber-300" : "text-neutral-200"}>{vtTotalSuspicious}</strong>
                </span>
                <span className="text-neutral-400">
                  Harmless <strong className="text-emerald-400">{vtTotalHarmless}</strong>
                </span>
              </div>
            </div>

            {vtRows.length === 0 ? (
              <p className="text-[0.8125rem] text-neutral-500">No external domains or attachments to check.</p>
            ) : (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                {vtRows.map((row, idx) => {
                  const badge =
                    row.malicious > 0
                      ? { label: `${row.malicious} Malicious`, cls: "border-rose-500/40 bg-rose-950/40 text-rose-300" }
                      : row.suspicious > 0
                      ? { label: `${row.suspicious} Suspicious`, cls: "border-amber-500/40 bg-amber-950/40 text-amber-300" }
                      : row.status === "ok"
                      ? { label: "Clean", cls: "border-emerald-500/40 bg-emerald-950/40 text-emerald-300" }
                      : row.status === "not_found"
                      ? { label: "No Record", cls: "border-neutral-700 bg-neutral-900 text-neutral-300" }
                      : { label: "Skipped", cls: "border-neutral-800 bg-neutral-900 text-neutral-400" };
                  return (
                    <div
                      key={`${row.kind}-${row.target}-${idx}`}
                      className="flex items-center justify-between gap-2 rounded-[4px] border border-neutral-800 bg-[#0a0a0a] px-3 py-2"
                    >
                      <div className="min-w-0">
                        <span className="text-xs uppercase tracking-wider text-neutral-500">{row.kind}</span>
                        <div className="font-mono text-xs text-neutral-200 truncate">{row.target}</div>
                      </div>
                      <span className={`shrink-0 rounded-[3px] border px-2 py-0.5 text-xs font-semibold ${badge.cls}`}>
                        {badge.label}
                      </span>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}

        <SimpleVerdictCard
          report={report}
          showDeepDive={showDeepDive}
          onToggleDeepDive={() => setShowDeepDive((v) => !v)}
          onOpenTab={(tab) => {
            setShowDeepDive(true);
            setActiveTab(tab);
          }}
        />

        <EmailPreviewCard report={report} />

        {showDeepDive && (
          <section className="rounded-md border border-neutral-800 bg-[#111111] p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-neutral-800 pb-3">
              <div className="flex flex-wrap gap-1.5">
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
              <span className="font-mono text-[0.8125rem] text-neutral-500">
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
          </section>
        )}
      </div>
    );
  };

  return (
    <div className="min-h-screen flex bg-[#f7f6f2] text-neutral-900">
      {/* Dark matte left sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 w-[252px] bg-[#111111] text-neutral-300 flex flex-col justify-between transition-transform lg:static lg:translate-x-0 ${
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
              <div className="text-[0.8125rem] text-neutral-400 mt-0.5">User console</div>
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
            <span>Back to Merlin-AI</span>
          </button>
        </div>
      </aside>

      {mobileNavOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/50 lg:hidden"
          onClick={() => setMobileNavOpen(false)}
        />
      )}

      {/* Main light content workspace */}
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
              onClick={() => goSection("scanner")}
              className="hidden sm:inline-flex items-center gap-1.5 rounded-full border border-neutral-300 bg-white px-3.5 py-1.5 text-xs font-medium text-neutral-800 hover:border-neutral-500 cursor-pointer"
            >
              + New Scan
            </button>
            <button
              type="button"
              onClick={() => goSection("settings")}
              title={session.label}
              className="inline-flex h-8 w-8 items-center justify-center rounded-full bg-rose-200 text-xs font-bold text-neutral-900 cursor-pointer"
            >
              {getInitials(session.label)}
            </button>
          </div>
        </header>

        <main className="flex-1 px-6 lg:px-10 py-6 space-y-8 max-w-[1400px] w-full">
          {error && (
            <div className="rounded-md border border-rose-300 bg-rose-50 px-4 py-3 text-xs text-rose-800">
              {error}
            </div>
          )}

          {/* Top 6-card summary strip (matches console screenshot) */}
          {(section === "dashboard" || section === "history") && (
            <div className="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-6 gap-3">
              {[
                { label: "Total scans", value: `${counts.total}`, dot: "bg-neutral-400" },
                { label: "High risk", value: `${counts.high}`, dot: "bg-rose-500" },
                { label: "Suspicious", value: `${counts.suspicious}`, dot: "bg-amber-400" },
                { label: "Looks safe", value: `${counts.benign}`, dot: "bg-emerald-500" },
                {
                  label: "VirusTotal",
                  value: vtConfigured ? "Active" : "Inactive",
                  dot: vtConfigured ? "bg-emerald-500" : "bg-neutral-400",
                },
              ].map((card) => (
                <div
                  key={card.label}
                  className="rounded-md border border-neutral-200 bg-white p-3.5 flex flex-col justify-between gap-2.5"
                >
                  <div className="text-[0.8125rem] font-medium text-neutral-500">{card.label}</div>
                  <div className="flex items-center gap-1.5 text-sm font-semibold text-neutral-900">
                    <span className={`h-2 w-2 rounded-full ${card.dot}`} />
                    {card.value}
                  </div>
                </div>
              ))}

              <button
                type="button"
                onClick={() => goSection("settings")}
                className="rounded-md border border-neutral-200 bg-[#eeece6] p-3.5 flex flex-col justify-between text-left hover:border-neutral-400 transition cursor-pointer"
              >
                <svg className="h-4 w-4 text-neutral-800" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
                  <circle cx="12" cy="12" r="3" />
                  <path d="M19.4 15a1.65 1.65 0 00.33 1.82l.06.06a2 2 0 01-2.83 2.83l-.06-.06a1.65 1.65 0 00-1.82-.33 1.65 1.65 0 00-1 1.51V21a2 2 0 01-4 0v-.09A1.65 1.65 0 009 19.4a1.65 1.65 0 00-1.82.33l-.06.06a2 2 0 01-2.83-2.83l.06-.06a1.65 1.65 0 00.33-1.82 1.65 1.65 0 00-1.51-1H3a2 2 0 010-4h.09A1.65 1.65 0 004.6 9a1.65 1.65 0 00-.33-1.82l-.06-.06a2 2 0 012.83-2.83l.06.06a1.65 1.65 0 001.82.33H9a1.65 1.65 0 001-1.51V3a2 2 0 014 0v.09a1.65 1.65 0 001 1.51 1.65 1.65 0 001.82-.33l.06-.06a2 2 0 012.83 2.83l-.06.06a1.65 1.65 0 00-.33 1.82V9c.26.6.85 1 1.51 1H21a2 2 0 010 4h-.09a1.65 1.65 0 00-1.51 1z" />
                </svg>
                <span className="text-sm font-semibold text-neutral-900">Settings</span>
              </button>
            </div>
          )}

          {(section === "dashboard" || section === "history") && (
            <>
              {renderMonitoringTable()}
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
                  onAnalyzeFile={onAnalyzeFile}
                  onAnalyzeRaw={onAnalyzeRaw}
                  onLoadHistory={onLoadHistory}
                  onDeleteHistory={onDeleteHistory}
                />
              </div>
              {renderReportViewer()}
            </div>
          )}

          {section === "settings" && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="rounded-md border border-neutral-200 bg-white p-5 space-y-3">
                <h2 className="text-sm font-semibold text-neutral-900">Analyst Profile</h2>
                <div className="flex items-center gap-3">
                  <span className="inline-flex h-11 w-11 items-center justify-center rounded-full bg-rose-200 text-sm font-bold text-neutral-900">
                    {getInitials(session.label)}
                  </span>
                  <div>
                    <div className="text-sm font-semibold text-neutral-900">{session.label}</div>
                    <div className="text-xs text-neutral-500">{session.email || "No email"}</div>
                  </div>
                </div>
                <div className="text-xs text-neutral-600 pt-1">
                  Auth mode:{" "}
                  <strong className="text-neutral-900">
                    {session.mode === "supabase" ? "Supabase Auth" : "Local Account"}
                  </strong>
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
                    <dt className="text-neutral-500">Forensic Core &amp; DistilBERT</dt>
                    <dd className="font-semibold text-emerald-700">Active</dd>
                  </div>
                  <div className="flex justify-between border-b border-neutral-100 pb-2">
                    <dt className="text-neutral-500">VirusTotal Threat Intel</dt>
                    <dd className={`font-semibold ${vtConfigured ? "text-emerald-700" : "text-neutral-600"}`}>
                      {vtConfigured ? "Active" : "Inactive"}
                    </dd>
                  </div>
                  <div className="flex justify-between">
                    <dt className="text-neutral-500">Investigation Storage</dt>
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
