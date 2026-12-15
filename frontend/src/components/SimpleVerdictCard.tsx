import { useState } from "react";
import { downloadPdfReport } from "../lib/api";
import type { AnalysisReport } from "../types";
import { CLASS_META } from "./IntentAiPanel";
import { PieChart } from "./PieChart";

export type DeepDiveTabTarget = "preview" | "headers" | "urls" | "intent";

interface Props {
  report: AnalysisReport;
  showDeepDive: boolean;
  deleting?: boolean;
  onToggleDeepDive: () => void;
  onOpenTab?: (tab: DeepDiveTabTarget) => void;
  onDelete?: () => void;
}

function plainTitle(raw: string): string {
  return raw
    .replace(/Punycode \/ IDN Confusable Hostname/i, "Fake lookalike domain")
    .replace(/Anchor Text vs\. Destination Mismatch/i, "Hidden link mismatch")
    .replace(/Redirect Wrapper Parameter Detected/i, "Hidden redirect link")
    .replace(/Display-Name Spoofing/i, "Fake sender name")
    .replace(/Sender Domain Brand Impersonation/i, "Fake sender domain")
    .replace(/Brand Impersonation/i, "Fake lookalike website")
    .replace(/From vs\. Return-Path Domain Mismatch/i, "Return address mismatch")
    .replace(/From vs\. Reply-To Domain Mismatch/i, "Reply address mismatch")
    .replace(/Magic-Byte vs\. Extension Mismatch/i, "Disguised file type")
    .replace(/Double-Extension Attachment/i, "Double file extension")
    .replace(/HTML Smuggling \/ Script Lure/i, "Hidden script in file")
    .replace(/Prompt-Injection Directive Detected in Email Text/i, "Hidden prompt trick")
    .replace(/DistilBERT Neural Phishing Classifier Alert/i, "Suspicious message")
    .replace(/Psychological Cue:\s*/i, "Pressure tactic: ")
    .replace(/Missing SMTP Transport Headers/i, "Missing headers");
}

export function SimpleVerdictCard({
  report,
  showDeepDive,
  deleting,
  onToggleDeepDive,
  onOpenTab,
  onDelete,
}: Props) {
  const [downloading, setDownloading] = useState(false);
  const [pdfError, setPdfError] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);

  const isHigh = report.risk_score >= 60;
  const isMed = report.risk_score >= 25 && report.risk_score < 60;

  const accentBorder = isHigh
    ? "border-t-rose-500 border-rose-500/40"
    : isMed
      ? "border-t-amber-400 border-amber-500/35"
      : "border-t-emerald-400 border-emerald-500/30";
  const statusPill = isHigh
    ? "bg-rose-500 text-white border-rose-500"
    : isMed
      ? "bg-amber-400 text-black border-amber-400"
      : "bg-emerald-500 text-black border-emerald-500";

  const handleDownloadPdf = async () => {
    setDownloading(true);
    setPdfError(null);
    try {
      await downloadPdfReport(report);
    } catch (err) {
      setPdfError(err instanceof Error ? err.message : "PDF failed");
    } finally {
      setDownloading(false);
    }
  };

  const { headers, urls, attachments, content_intent } = report;
  const authByMech = Object.fromEntries(headers.auth_results.map((a) => [a.mechanism, a.status]));
  const failedAuth = (["SPF", "DKIM", "DMARC"] as const).filter((m) => {
    const st = (authByMech[m] || "missing").toLowerCase();
    return st !== "pass" && st !== "missing" && st !== "none";
  });
  const headerIssues = report.evidence.filter((e) => e.pillar === "headers" && e.weight > 0).length;
  const headerState: "pass" | "warn" | "fail" = !headers.has_transport_headers
    ? "warn"
    : failedAuth.length > 0 || headerIssues > 0
      ? "fail"
      : "pass";
  const senderLabel = !headers.has_transport_headers ? "Missing" : headerState === "fail" ? "Failed" : "OK";

  const riskyUrlCount = urls.filter(
    (u) =>
      u.impersonated_brand ||
      u.is_punycode ||
      u.has_confusable_chars ||
      u.redirect_targets.length > 0 ||
      u.anchor_mismatch ||
      u.risk_reasons.length > 0
  ).length;
  const urlState: "pass" | "warn" | "fail" = riskyUrlCount > 0 ? "fail" : "pass";
  const urlLabel = urls.length === 0 ? "None" : riskyUrlCount > 0 ? `${riskyUrlCount} Risky` : "OK";

  const distilMeta = content_intent.distilbert_prediction
    ? CLASS_META[content_intent.distilbert_prediction] || null
    : null;
  const cueCount = content_intent.highlighted_spans.length;
  const aiSaysRisk = Boolean(distilMeta?.isPhish && content_intent.ml_phishing_probability >= 0.7);
  const msgState: "pass" | "warn" | "fail" =
    isHigh || cueCount >= 2 ? "fail" : isMed || cueCount > 0 || aiSaysRisk ? "warn" : "pass";
  const msgLabel = msgState === "fail" ? "Risky" : msgState === "warn" ? "Caution" : "OK";

  const vtItems = [
    ...urls.filter((u) => u.vt_reputation).map((u) => u.vt_reputation),
    ...attachments.filter((a) => a.vt_reputation).map((a) => a.vt_reputation),
  ];
  const vtMalicious = vtItems.reduce((s, r) => s + Number(r?.malicious ?? 0), 0);
  const vtSuspicious = vtItems.reduce((s, r) => s + Number(r?.suspicious ?? 0), 0);
  const vtState: "pass" | "warn" | "fail" =
    vtMalicious > 0 ? "fail" : vtSuspicious > 0 ? "warn" : "pass";
  const vtLabel =
    vtMalicious > 0 ? `${vtMalicious} Unsafe` : vtSuspicious > 0 ? "Caution" : vtItems.length > 0 ? "Clean" : "None";

  const quickChecks: Array<{ label: string; value: string; state: "pass" | "warn" | "fail"; tab: DeepDiveTabTarget }> = [
    { label: "Sender", value: senderLabel, state: headerState, tab: "headers" },
    { label: "Links", value: urlLabel, state: urlState, tab: "urls" },
    { label: "Message", value: msgLabel, state: msgState, tab: "intent" },
    ...(report.vt_enabled ? [{ label: "VirusTotal", value: vtLabel, state: vtState, tab: "urls" as DeepDiveTabTarget }] : []),
  ];

  const riskPct = Math.max(0, Math.min(100, Math.round(report.risk_score)));
  const safePct = 100 - riskPct;
  const riskColor = isHigh ? "#f43f5e" : "#f59e0b";

  const issues: Array<{ id: string; tag: "Error" | "Warning" | "Missing"; title: string }> = [];
  if (!headers.has_transport_headers) {
    issues.push({ id: "missing-headers", tag: "Missing", title: "Missing headers" });
  } else {
    (["SPF", "DKIM", "DMARC"] as const).forEach((m) => {
      const st = (authByMech[m] || "missing").toLowerCase();
      if (st === "missing" || st === "none") {
        issues.push({ id: `missing-${m}`, tag: "Missing", title: `${m} missing` });
      }
    });
  }
  [...report.evidence]
    .filter((e) => e.weight > 0)
    .sort((a, b) => b.weight - a.weight)
    .forEach((ev) => {
      issues.push({
        id: ev.id,
        tag: ev.severity === "critical" || ev.severity === "high" ? "Error" : "Warning",
        title: plainTitle(ev.title),
      });
    });

  const shownIssues = issues.slice(0, 4);
  const chipRing = (st: "pass" | "warn" | "fail") =>
    st === "fail"
      ? "border-rose-500/55 bg-rose-950/30"
      : st === "warn"
        ? "border-amber-400/50 bg-amber-950/20"
        : "border-neutral-800 bg-[#0a0a0a]";
  const dotCls = (st: "pass" | "warn" | "fail") =>
    st === "fail" ? "bg-rose-500" : st === "warn" ? "bg-amber-400" : "bg-emerald-400";

  return (
    <section className={`rounded-lg border border-t-4 ${accentBorder} bg-[#111111] p-6 space-y-5`}>
      {/* Header row */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5 min-w-0">
          <span className={`rounded-[4px] border px-2.5 py-1 text-xs font-bold uppercase tracking-wider ${statusPill}`}>
            {isHigh ? "High Risk" : isMed ? "Be Careful" : "Looks Safe"}
          </span>
          <h2 className="text-xl sm:text-2xl font-bold tracking-tight text-white truncate">
            {headers.subject || report.plain_verdict}
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            disabled={downloading}
            onClick={handleDownloadPdf}
            className="rounded-[5px] bg-white px-4 py-2 text-xs font-semibold text-black hover:bg-neutral-200 disabled:opacity-50 cursor-pointer"
          >
            {downloading ? "Building..." : "Download PDF"}
          </button>
          <button
            type="button"
            onClick={onToggleDeepDive}
            className="rounded-[5px] border border-neutral-600 bg-[#0a0a0a] px-4 py-2 text-xs font-medium text-neutral-100 hover:border-white cursor-pointer"
          >
            {showDeepDive ? "Hide Info" : "More Info"}
          </button>
          {onDelete &&
            (confirmDelete ? (
              <div className="inline-flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => setConfirmDelete(false)}
                  className="rounded-[5px] border border-neutral-700 px-3 py-2 text-xs text-neutral-300 cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  disabled={deleting}
                  onClick={() => {
                    setConfirmDelete(false);
                    onDelete();
                  }}
                  className="rounded-[5px] bg-rose-600 px-3 py-2 text-xs font-semibold text-white cursor-pointer disabled:opacity-50"
                >
                  {deleting ? "..." : "Confirm"}
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setConfirmDelete(true)}
                className="rounded-[5px] border border-neutral-800 px-3 py-2 text-xs text-neutral-400 hover:border-rose-500/50 hover:text-rose-300 cursor-pointer"
              >
                Delete
              </button>
            ))}
        </div>
      </div>

      {pdfError && (
        <div className="rounded-md border border-rose-500/50 bg-rose-950/40 px-4 py-2 text-xs text-rose-200">
          {pdfError}
        </div>
      )}

      {/* Pie Chart + Quick Check Tiles */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-center">
        <div className="lg:col-span-5 rounded-md border border-neutral-800 bg-[#0a0a0a] p-4 flex justify-center sm:justify-start">
          <PieChart
            centerValue={isHigh || isMed ? `${riskPct}%` : `${safePct}%`}
            centerLabel={isHigh || isMed ? "Risk" : "Safe"}
            slices={[
              { label: "Risk", value: riskPct, color: riskColor },
              { label: "Safe", value: safePct, color: "#10b981" },
            ]}
          />
        </div>

        <div className={`lg:col-span-7 grid grid-cols-2 gap-3`}>
          {quickChecks.map((check) => (
            <button
              key={check.label}
              type="button"
              onClick={() => onOpenTab?.(check.tab)}
              className={`text-left rounded-md border p-3.5 space-y-1 transition hover:border-neutral-400 cursor-pointer ${chipRing(check.state)}`}
            >
              <div className="flex items-center gap-2 text-xs text-neutral-400">
                <span className={`h-2 w-2 rounded-full ${dotCls(check.state)}`} />
                {check.label}
              </div>
              <div className="text-sm font-bold text-white">{check.value}</div>
            </button>
          ))}
        </div>
      </div>

      {/* Compact Problem Tags Only */}
      {shownIssues.length > 0 && (
        <div className="flex flex-wrap gap-2">
          {shownIssues.map((item) => {
            const cls =
              item.tag === "Error"
                ? "border-rose-500/50 bg-rose-950/35 text-rose-200"
                : item.tag === "Warning"
                  ? "border-amber-400/45 bg-amber-950/25 text-amber-200"
                  : "border-neutral-700 bg-neutral-900 text-neutral-300";
            return (
              <span key={item.id} className={`inline-flex items-center gap-2 rounded-[4px] border px-3 py-1.5 text-xs font-semibold ${cls}`}>
                <span className="uppercase text-[0.7rem] opacity-80">{item.tag}</span>
                <span>{item.title}</span>
              </span>
            );
          })}
        </div>
      )}
    </section>
  );
}
