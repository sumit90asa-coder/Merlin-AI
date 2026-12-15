import { useState } from "react";
import { downloadPdfReport } from "../lib/api";
import type { AnalysisReport } from "../types";
import { CLASS_META } from "./IntentAiPanel";

interface Props {
  report: AnalysisReport;
  showDeepDive: boolean;
  onToggleDeepDive: () => void;
  onOpenAiTab?: () => void;
}

export function SimpleVerdictCard({ report, showDeepDive, onToggleDeepDive, onOpenAiTab }: Props) {
  const [downloading, setDownloading] = useState(false);
  const [pdfError, setPdfError] = useState<string | null>(null);

  const isHigh = report.risk_score >= 60;
  const isMed = report.risk_score >= 25 && report.risk_score < 60;

  const accentBorder = isHigh
    ? "border-t-rose-500"
    : isMed
    ? "border-t-amber-400"
    : "border-t-emerald-400";

  const dotColor = isHigh ? "bg-rose-500" : isMed ? "bg-amber-400" : "bg-emerald-400";
  const scoreColor = isHigh ? "text-rose-400" : isMed ? "text-amber-300" : "text-emerald-400";

  const confBadge =
    report.confidence === "High"
      ? "border-neutral-700 bg-neutral-900 text-emerald-300"
      : report.confidence === "Medium"
      ? "border-neutral-700 bg-neutral-900 text-amber-300"
      : "border-neutral-700 bg-neutral-900 text-rose-300";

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
  const intent = report.content_intent;
  const distilMeta = intent.distilbert_prediction
    ? CLASS_META[intent.distilbert_prediction] || null
    : null;
  const mlPct = Math.round(intent.ml_phishing_probability * 1000) / 10;

  return (
    <section className={`rounded-md border border-neutral-800 border-t-2 ${accentBorder} bg-[#111111] p-6 space-y-5`}>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center gap-2.5">
            <span className={`inline-block h-2.5 w-2.5 rounded-full ${dotColor}`} />
            <span className="font-mono text-[11px] font-medium uppercase tracking-[0.14em] text-neutral-400">
              Safety Check &bull; Risk Score{" "}
              <span className={`font-semibold ${scoreColor}`}>{report.risk_score}/100</span>
            </span>
            <span className={`rounded-[4px] border px-2 py-0.5 text-[11px] font-medium ${confBadge}`}>
              Confidence: {report.confidence}
            </span>
          </div>
          <h2 className="text-2xl sm:text-3xl font-bold tracking-tight text-white">
            {report.plain_verdict}
          </h2>
          <p className="text-xs text-neutral-400">{report.confidence_reason}</p>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            disabled={downloading}
            onClick={handleDownloadPdf}
            className="rounded-[4px] bg-white px-4 py-2.5 text-xs font-semibold text-black hover:bg-neutral-200 disabled:opacity-50 transition cursor-pointer"
          >
            {downloading ? "Building PDF..." : "Download PDF Report"}
          </button>
          <button
            type="button"
            onClick={onToggleDeepDive}
            className="rounded-[4px] border border-neutral-700 bg-[#0a0a0a] px-4 py-2.5 text-xs font-medium text-neutral-200 hover:border-white hover:text-white transition cursor-pointer"
          >
            {showDeepDive ? "Hide Technical Deep-Dive" : "Technical Deep-Dive →"}
          </button>
        </div>
      </div>

      {pdfError && <div className="text-xs text-rose-300">{pdfError}</div>}

      <div className="rounded-md border border-neutral-800 bg-[#0a0a0a] p-4">
        <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-neutral-500 mb-1">
          Recommended Action
        </div>
        <p className="text-sm text-neutral-100 leading-relaxed">{report.recommended_action}</p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
        {report.simple_checks.map((chk) => {
          const stDot =
            chk.status === "pass"
              ? "bg-emerald-400"
              : chk.status === "warn"
              ? "bg-amber-400"
              : "bg-rose-500";
          const stText =
            chk.status === "pass"
              ? "text-emerald-300"
              : chk.status === "warn"
              ? "text-amber-300"
              : "text-rose-300";
          return (
            <div key={chk.key} className="rounded-md border border-neutral-800 bg-[#0a0a0a] p-3.5 space-y-1.5">
              <div className="flex items-center gap-2 font-mono text-[10px] uppercase tracking-[0.14em] text-neutral-500">
                <span className={`inline-block h-1.5 w-1.5 rounded-full ${stDot}`} />
                {chk.label}
              </div>
              <div className={`text-sm font-semibold ${stText}`}>{chk.headline}</div>
              <p className="text-xs text-neutral-400 leading-relaxed">{chk.detail}</p>
            </div>
          );
        })}
      </div>

      <div className="rounded-md border border-neutral-800 bg-[#0a0a0a] p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-[11px] font-semibold uppercase tracking-[0.14em] text-neutral-300">
              AI Model Threat Detection
            </span>
            {intent.distilbert_model && (
              <span className="rounded-[4px] border border-neutral-800 bg-[#141414] px-2 py-0.5 font-mono text-[10px] text-neutral-400">
                {intent.distilbert_model}
              </span>
            )}
            {distilMeta && (
              <span
                className={`rounded-[4px] border px-2 py-0.5 text-[11px] font-semibold ${
                  distilMeta.isPhish
                    ? "border-rose-500/40 bg-rose-950/30 text-rose-300"
                    : "border-emerald-500/40 bg-emerald-950/30 text-emerald-300"
                }`}
              >
                {distilMeta.label}
              </span>
            )}
          </div>
          {onOpenAiTab && (
            <button
              type="button"
              onClick={onOpenAiTab}
              className="text-[11px] font-medium text-neutral-200 hover:text-white underline underline-offset-4 cursor-pointer"
            >
              View Full AI Breakdown
            </button>
          )}
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 text-xs">
          <div className="rounded-[4px] border border-neutral-800 bg-[#111111] px-3.5 py-2.5">
            <div className="text-[11px] text-neutral-500">Fused AI Phishing Score</div>
            <div className="mt-1.5 flex items-center gap-2.5">
              <span className="font-mono text-sm font-bold text-white">{mlPct.toFixed(1)}%</span>
              <div className="h-1.5 flex-1 rounded-full bg-neutral-800 overflow-hidden">
                <div
                  className={`h-full ${mlPct >= 70 ? "bg-rose-500" : mlPct >= 35 ? "bg-amber-400" : "bg-emerald-400"}`}
                  style={{ width: `${mlPct > 0 ? Math.min(100, Math.max(3, mlPct)) : 0}%` }}
                />
              </div>
            </div>
          </div>
          <div className="rounded-[4px] border border-neutral-800 bg-[#111111] px-3.5 py-2.5">
            <div className="text-[11px] text-neutral-500">DistilBERT Phishing Prob</div>
            <div className="mt-1.5 font-mono text-sm font-bold text-white">
              {intent.distilbert_phishing_probability != null
                ? `${(intent.distilbert_phishing_probability * 100).toFixed(1)}%`
                : "N/A"}
            </div>
          </div>
          <div className="rounded-[4px] border border-neutral-800 bg-[#111111] px-3.5 py-2.5">
            <div className="text-[11px] text-neutral-500">Structural Net Score</div>
            <div className="mt-1.5 font-mono text-sm font-bold text-white">
              {intent.structural_phishing_probability != null
                ? `${(intent.structural_phishing_probability * 100).toFixed(1)}%`
                : "N/A"}
            </div>
          </div>
        </div>
      </div>

      <div className="rounded-md border border-neutral-800 bg-[#0a0a0a] p-4 space-y-2.5">
        <div className="font-mono text-[11px] font-semibold uppercase tracking-[0.14em] text-neutral-300">
          Why We Flagged This ({flagged.length})
        </div>
        {flagged.length === 0 ? (
          <p className="text-xs text-neutral-500">
            No red flags were detected across sender headers, links, attachments, or message tone.
          </p>
        ) : (
          <ul className="space-y-1.5 text-xs">
            {flagged.map((ev) => (
              <li
                key={ev.id}
                className="flex flex-wrap items-start gap-2.5 rounded-[4px] border border-neutral-800 bg-[#111111] px-3 py-2"
              >
                <span className="rounded-[3px] border border-neutral-700 bg-neutral-900 px-1.5 py-0.5 font-mono text-[10px] text-neutral-200">
                  {ev.id}
                </span>
                <div className="flex-1 leading-relaxed">
                  <span className="font-semibold text-white">{ev.title}:</span>{" "}
                  <span className="text-neutral-400">{ev.plain_english || ev.detail}</span>
                </div>
              </li>
            ))}
          </ul>
        )}
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5 text-[11px]">
        <div className="rounded-[4px] border border-neutral-800 bg-[#0a0a0a] px-3.5 py-2 text-neutral-400">
          {report.geo_identity_notice}
        </div>
        <div className="rounded-[4px] border border-neutral-800 bg-[#0a0a0a] px-3.5 py-2 text-neutral-400">
          {report.sandbox_notice}
        </div>
      </div>
    </section>
  );
}
