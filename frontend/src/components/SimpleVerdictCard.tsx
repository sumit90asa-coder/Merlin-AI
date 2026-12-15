import { useState } from "react";
import { downloadPdfReport } from "../lib/api";
import type { AnalysisReport } from "../types";

interface Props {
  report: AnalysisReport;
  showDeepDive: boolean;
  onToggleDeepDive: () => void;
}

export function SimpleVerdictCard({ report, showDeepDive, onToggleDeepDive }: Props) {
  const [downloading, setDownloading] = useState(false);
  const [pdfError, setPdfError] = useState<string | null>(null);

  const isHigh = report.risk_score >= 60;
  const isMed = report.risk_score >= 25 && report.risk_score < 60;

  const bannerTheme = isHigh
    ? "border-rose-500/50 bg-rose-950/40 text-rose-100"
    : isMed
    ? "border-amber-500/50 bg-amber-950/30 text-amber-100"
    : "border-emerald-500/50 bg-emerald-950/30 text-emerald-100";

  const dotColor = isHigh ? "bg-rose-500" : isMed ? "bg-amber-400" : "bg-emerald-400";

  const confBadge =
    report.confidence === "High"
      ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
      : report.confidence === "Medium"
      ? "border-amber-500/40 bg-amber-500/10 text-amber-300"
      : "border-rose-500/40 bg-rose-500/10 text-rose-300";

  const handleDownloadPdf = async () => {
    setDownloading(true);
    setPdfError(null);
    try {
      await downloadPdfReport(report);
    } catch (err) {
      setPdfError(err instanceof Error ? err.message : "Failed to download PDF");
    } finally {
      setDownloading(false);
    }
  };

  const flagged = report.evidence.filter((e) => e.weight > 0);

  return (
    <section className="space-y-4">
      <div className={`rounded-xl border p-5 space-y-4 ${bannerTheme}`}>
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2.5">
              <span className={`inline-block h-3.5 w-3.5 rounded-full ${dotColor}`} />
              <span className="text-xs font-semibold uppercase tracking-wider opacity-80">
                Email Safety Check • Score {report.risk_score}/100
              </span>
              <span className={`rounded border px-2 py-0.5 text-[11px] font-medium ${confBadge}`}>
                Confidence: {report.confidence}
              </span>
            </div>
            <h2 className="text-2xl font-bold tracking-tight">{report.plain_verdict}</h2>
            <p className="text-xs opacity-80">{report.confidence_reason}</p>
          </div>

          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={downloading}
              onClick={handleDownloadPdf}
              className="rounded-lg bg-cyan-400 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-300 disabled:opacity-50"
            >
              {downloading ? "Building PDF..." : "Download PDF Report"}
            </button>
            <button
              type="button"
              onClick={onToggleDeepDive}
              className="rounded-lg border border-slate-600 bg-slate-900/80 px-3.5 py-2 text-xs font-medium text-slate-100 hover:border-cyan-400"
            >
              {showDeepDive ? "Hide Technical Deep-Dive" : "Open Technical Deep-Dive (Analysts)"}
            </button>
          </div>
        </div>

        {pdfError && <div className="text-xs text-rose-300">{pdfError}</div>}

        <div className="rounded-lg border border-slate-700/70 bg-slate-950/70 p-3.5">
          <div className="text-xs font-semibold uppercase tracking-wider text-cyan-300 mb-1">
            What Should I Do?
          </div>
          <p className="text-sm text-slate-100">{report.recommended_action}</p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {report.simple_checks.map((chk) => {
            const stStyle =
              chk.status === "pass"
                ? "border-emerald-500/30 bg-emerald-950/20 text-emerald-300"
                : chk.status === "warn"
                ? "border-amber-500/30 bg-amber-950/20 text-amber-300"
                : "border-rose-500/30 bg-rose-950/20 text-rose-300";
            return (
              <div key={chk.key} className={`rounded-lg border p-3 space-y-1 ${stStyle}`}>
                <div className="text-[11px] uppercase tracking-wider opacity-80">{chk.label}</div>
                <div className="text-sm font-semibold">{chk.headline}</div>
                <p className="text-xs text-slate-300">{chk.detail}</p>
              </div>
            );
          })}
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3.5 space-y-2">
          <div className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Why We Flagged This ({flagged.length})
          </div>
          {flagged.length === 0 ? (
            <p className="text-xs text-slate-400">
              No red flags were detected across sender headers, links, attachments, or message tone.
            </p>
          ) : (
            <ul className="space-y-1.5 text-xs">
              {flagged.map((ev) => (
                <li
                  key={ev.id}
                  className="flex flex-wrap items-start gap-2 rounded border border-slate-800 bg-slate-900/70 px-2.5 py-2"
                >
                  <span className="rounded bg-cyan-500/15 border border-cyan-500/30 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300">
                    {ev.id}
                  </span>
                  <div className="flex-1">
                    <span className="font-semibold text-slate-100">{ev.title}:</span>{" "}
                    <span className="text-slate-300">{ev.plain_english || ev.detail}</span>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px]">
          <div className="rounded border border-amber-500/30 bg-amber-950/20 px-3 py-1.5 text-amber-200">
            {report.geo_identity_notice}
          </div>
          <div className="rounded border border-cyan-500/30 bg-cyan-950/20 px-3 py-1.5 text-cyan-200">
            {report.sandbox_notice}
          </div>
        </div>
      </div>
    </section>
  );
}
