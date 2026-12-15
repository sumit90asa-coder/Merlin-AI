import { useState } from "react";
import { downloadPdfReport } from "../lib/api";
import type { AnalysisReport } from "../types";
import { CLASS_META } from "./IntentAiPanel";

export type DeepDiveTabTarget = "headers" | "urls" | "intent";

interface Props {
  report: AnalysisReport;
  showDeepDive: boolean;
  onToggleDeepDive: () => void;
  onOpenTab?: (tab: DeepDiveTabTarget) => void;
}

function authLabel(status: string | undefined): { text: string; cls: string } {
  const st = (status || "missing").toLowerCase();
  if (st === "pass") return { text: "Pass", cls: "border-emerald-500/45 bg-emerald-500/15 text-emerald-200" };
  if (st === "missing" || st === "none") return { text: "Missing", cls: "border-neutral-600 bg-neutral-800/80 text-neutral-300" };
  return { text: "Failed", cls: "border-rose-500 bg-rose-500/25 text-rose-100 font-semibold" };
}

function plainTitle(raw: string): string {
  return raw
    .replace(/Punycode \/ IDN Confusable Hostname/i, "Fake lookalike web address")
    .replace(/Anchor Text vs\. Destination Mismatch/i, "Link text hides a different website")
    .replace(/Redirect Wrapper Parameter Detected/i, "Link redirects to another website")
    .replace(/Display-Name Spoofing/i, "Fake sender name")
    .replace(/Sender Domain Brand Impersonation/i, "Fake sender website domain")
    .replace(/Brand Impersonation/i, "Fake lookalike website")
    .replace(/From vs\. Return-Path Domain Mismatch/i, "Return address doesn't match sender")
    .replace(/From vs\. Reply-To Domain Mismatch/i, "Reply address goes somewhere else")
    .replace(/Magic-Byte vs\. Extension Mismatch/i, "File type disguised as something else")
    .replace(/Double-Extension Attachment/i, "Disguised double file ending")
    .replace(/HTML Smuggling \/ Script Lure/i, "Hidden script or fake login inside file")
    .replace(/Prompt-Injection Directive Detected in Email Text/i, "Hidden text tried to trick the check")
    .replace(/DistilBERT Neural Phishing Classifier Alert/i, "AI flagged suspicious wording")
    .replace(/Psychological Cue:\s*/i, "Pressure tactic: ")
    .replace(/Missing SMTP Transport Headers/i, "Email headers are missing");
}

export function SimpleVerdictCard({ report, showDeepDive, onToggleDeepDive, onOpenTab }: Props) {
  const [downloading, setDownloading] = useState(false);
  const [pdfError, setPdfError] = useState<string | null>(null);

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
      setPdfError(err instanceof Error ? err.message : "Failed to download PDF");
    } finally {
      setDownloading(false);
    }
  };

  const { headers, urls, attachments, content_intent } = report;
  const authByMech = Object.fromEntries(headers.auth_results.map((a) => [a.mechanism, a.status]));
  const spf = authLabel(authByMech.SPF);
  const dkim = authLabel(authByMech.DKIM);
  const dmarc = authLabel(authByMech.DMARC);

  const headerIssues = report.evidence.filter((e) => e.pillar === "headers" && e.weight > 0).length;
  const headerState: "pass" | "warn" | "fail" = !headers.has_transport_headers
    ? "warn"
    : headerIssues > 0
    ? "fail"
    : "pass";

  const lookalikeCount = urls.filter((u) => u.impersonated_brand || u.is_punycode || u.has_confusable_chars).length;
  const redirectCount = urls.filter((u) => u.redirect_targets.length > 0).length;
  const mismatchCount = urls.filter((u) => u.anchor_mismatch).length;
  const urlIssueCount = lookalikeCount + redirectCount + mismatchCount;
  const urlState: "pass" | "warn" | "fail" =
    urlIssueCount > 0 ? "fail" : urls.some((u) => u.risk_reasons.length > 0) ? "warn" : "pass";

  const distilMeta = content_intent.distilbert_prediction
    ? CLASS_META[content_intent.distilbert_prediction] || null
    : null;
  const cueCount = content_intent.highlighted_spans.length;
  const aiSaysRisk = Boolean(distilMeta?.isPhish && content_intent.ml_phishing_probability >= 0.7);
  const contentState: "pass" | "warn" | "fail" =
    isHigh || cueCount >= 2 ? "fail" : isMed || cueCount > 0 || aiSaysRisk ? "warn" : "pass";

  // Collect everything missing or wrong (no points shown)
  const items: Array<{ id: string; tag: "Error" | "Warning" | "Missing"; title: string; detail: string }> = [];
  if (!headers.has_transport_headers) {
    items.push({
      id: "missing-headers",
      tag: "Missing",
      title: "Email headers are missing",
      detail: "Only text was pasted, so we cannot verify who sent it or check SPF, DKIM, or DMARC.",
    });
  } else {
    (["SPF", "DKIM", "DMARC"] as const).forEach((m) => {
      const st = (authByMech[m] || "missing").toLowerCase();
      if (st === "missing" || st === "none") {
        items.push({
          id: `missing-${m}`,
          tag: "Missing",
          title: `${m} check is missing`,
          detail: `This email did not include a ${m} verification result.`,
        });
      }
    });
    if (headers.received_hops.length === 0) {
      items.push({
        id: "missing-hops",
        tag: "Missing",
        title: "Mail server path is missing",
        detail: "No server routing hops were included in this email.",
      });
    }
  }

  [...report.evidence]
    .filter((e) => e.weight > 0)
    .sort((a, b) => b.weight - a.weight)
    .forEach((ev) => {
      items.push({
        id: ev.id,
        tag: ev.severity === "critical" || ev.severity === "high" ? "Error" : "Warning",
        title: plainTitle(ev.title),
        detail: ev.plain_english || ev.detail,
      });
    });

  const shownItems = items.slice(0, 8);
  const hiddenCount = Math.max(0, items.length - shownItems.length);

  const cardRing = (st: "pass" | "warn" | "fail") =>
    st === "fail"
      ? "border-rose-500/60 bg-rose-950/30 hover:border-rose-400"
      : st === "warn"
      ? "border-amber-400/50 bg-amber-950/20 hover:border-amber-300"
      : "border-emerald-500/35 bg-[#0a0a0a] hover:border-emerald-400/70";

  const dotCls = (st: "pass" | "warn" | "fail") =>
    st === "fail" ? "bg-rose-500" : st === "warn" ? "bg-amber-400" : "bg-emerald-400";

  return (
    <section className={`rounded-lg border border-t-4 ${accentBorder} bg-[#111111] p-6 sm:p-7 space-y-6`}>
      {/* Verdict header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-2 min-w-0">
          <div className="flex flex-wrap items-center gap-2.5 text-xs">
            <span className={`rounded-[4px] border px-2.5 py-1 font-bold uppercase tracking-wider ${statusPill}`}>
              {isHigh ? "High Risk" : isMed ? "Warning" : "Safe"}
            </span>
            <span className={`font-medium ${items.length > 0 ? "text-rose-200" : "text-emerald-300"}`}>
              {items.length === 0 ? "Nothing wrong or missing" : `${items.length} issue(s) or missing check(s)`}
            </span>
          </div>
          <h2 className="text-2xl sm:text-3xl font-bold tracking-tight text-white">
            {report.plain_verdict}
          </h2>
          <p className="text-sm text-neutral-300 max-w-2xl leading-relaxed">
            {report.recommended_action}
          </p>
        </div>

        <div className="flex flex-wrap gap-2.5 shrink-0">
          <button
            type="button"
            disabled={downloading}
            onClick={handleDownloadPdf}
            className="rounded-[5px] bg-white px-5 py-2.5 text-sm font-semibold text-black hover:bg-neutral-200 disabled:opacity-50 transition cursor-pointer"
          >
            {downloading ? "Building PDF..." : "Download Report (PDF)"}
          </button>
          <button
            type="button"
            onClick={onToggleDeepDive}
            className="rounded-[5px] border border-neutral-600 bg-[#0a0a0a] px-5 py-2.5 text-sm font-medium text-neutral-100 hover:border-white hover:text-white transition cursor-pointer"
          >
            {showDeepDive ? "Hide Details" : "More Details →"}
          </button>
        </div>
      </div>

      {pdfError && (
        <div className="rounded-md border border-rose-500/50 bg-rose-950/40 px-4 py-2.5 text-sm text-rose-200">
          {pdfError}
        </div>
      )}

      {/* 4 Scope Areas in Larger Clear Type */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3.5">
        <button
          type="button"
          onClick={() => onOpenTab?.("headers")}
          className={`text-left rounded-md border p-4 space-y-2 transition cursor-pointer ${cardRing(
            headers.has_transport_headers ? "pass" : "warn"
          )}`}
        >
          <div className="flex items-center justify-between text-xs font-medium text-neutral-300">
            <span className="flex items-center gap-2">
              <span className={`h-2 w-2 rounded-full ${dotCls(headers.has_transport_headers ? "pass" : "warn")}`} />
              Email Input
            </span>
            <span className="text-white font-semibold">
              {report.input_mode === "eml" ? ".eml file" : "Pasted text"}
            </span>
          </div>
          <div className="text-sm font-semibold text-white truncate">
            {headers.subject || "No subject"}
          </div>
          <div className="text-xs text-neutral-400 truncate">
            {headers.has_transport_headers ? headers.from_address || "Sender missing" : "Headers missing"}
            {attachments.length > 0 ? ` • ${attachments.length} file(s)` : ""}
          </div>
        </button>

        <button
          type="button"
          onClick={() => onOpenTab?.("headers")}
          className={`text-left rounded-md border p-4 space-y-2 transition cursor-pointer ${cardRing(headerState)}`}
        >
          <div className="flex items-center justify-between text-xs font-medium text-neutral-300">
            <span className="flex items-center gap-2">
              <span className={`h-2 w-2 rounded-full ${dotCls(headerState)}`} />
              Sender &amp; Routing
            </span>
            <span className="text-white font-semibold">
              {headers.received_hops.length > 0 ? `${headers.received_hops.length} server(s)` : "No path"}
            </span>
          </div>
          <div className="flex flex-wrap gap-1.5 text-xs">
            <span className={`rounded-[3px] border px-2 py-0.5 ${spf.cls}`}>SPF: {spf.text}</span>
            <span className={`rounded-[3px] border px-2 py-0.5 ${dkim.cls}`}>DKIM: {dkim.text}</span>
            <span className={`rounded-[3px] border px-2 py-0.5 ${dmarc.cls}`}>DMARC: {dmarc.text}</span>
          </div>
          <div className={`text-xs font-semibold ${headerState === "fail" ? "text-rose-200" : headerState === "warn" ? "text-amber-200" : "text-emerald-300"}`}>
            {!headers.has_transport_headers
              ? "Cannot verify sender"
              : headerIssues > 0
              ? `${headerIssues} sender problem(s)`
              : "Sender checks look good"}
          </div>
        </button>

        <button
          type="button"
          onClick={() => onOpenTab?.("urls")}
          className={`text-left rounded-md border p-4 space-y-2 transition cursor-pointer ${cardRing(urlState)}`}
        >
          <div className="flex items-center justify-between text-xs font-medium text-neutral-300">
            <span className="flex items-center gap-2">
              <span className={`h-2 w-2 rounded-full ${dotCls(urlState)}`} />
              Links Found
            </span>
            <span className="text-white font-semibold">{urls.length} link(s)</span>
          </div>
          <div className="flex flex-wrap gap-1.5 text-xs">
            <span className={`rounded-[3px] border px-2 py-0.5 ${lookalikeCount > 0 ? "border-rose-500 bg-rose-500/25 text-rose-100 font-semibold" : "border-neutral-700 bg-neutral-900 text-neutral-400"}`}>
              Fake site: {lookalikeCount}
            </span>
            <span className={`rounded-[3px] border px-2 py-0.5 ${redirectCount > 0 ? "border-amber-400 bg-amber-500/20 text-amber-100 font-semibold" : "border-neutral-700 bg-neutral-900 text-neutral-400"}`}>
              Redirect: {redirectCount}
            </span>
            <span className={`rounded-[3px] border px-2 py-0.5 ${mismatchCount > 0 ? "border-rose-500 bg-rose-500/25 text-rose-100 font-semibold" : "border-neutral-700 bg-neutral-900 text-neutral-400"}`}>
              Mismatch: {mismatchCount}
            </span>
          </div>
          <div className={`text-xs font-semibold ${urlState === "fail" ? "text-rose-200" : urlState === "warn" ? "text-amber-200" : "text-emerald-300"}`}>
            {urlIssueCount > 0
              ? `${urlIssueCount} risky link issue(s)`
              : urls.length > 0
              ? "Links look normal"
              : "No links in email"}
          </div>
        </button>

        <button
          type="button"
          onClick={() => onOpenTab?.("intent")}
          className={`text-left rounded-md border p-4 space-y-2 transition cursor-pointer ${cardRing(contentState)}`}
        >
          <div className="flex items-center justify-between text-xs font-medium text-neutral-300">
            <span className="flex items-center gap-2">
              <span className={`h-2 w-2 rounded-full ${dotCls(contentState)}`} />
              Message Check
            </span>
            <span className={`font-semibold ${aiSaysRisk ? "text-rose-300" : "text-emerald-300"}`}>
              {aiSaysRisk ? "Risky wording" : "Normal wording"}
            </span>
          </div>
          <div className="text-sm font-semibold text-white">
            {cueCount > 0 ? `${cueCount} pressure/scam phrase(s)` : "No pressure wording"}
          </div>
          <div className="text-xs text-neutral-400">
            {items.length} issue(s) listed below &bull; PDF ready
          </div>
        </button>
      </div>

      {/* Prominently highlighted list: what is missing or wrong */}
      <div className="rounded-md border border-neutral-800 bg-[#0a0a0a] p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-base font-bold text-white">
            What Is Wrong or Missing
          </h3>
          {hiddenCount > 0 && (
            <button
              type="button"
              onClick={onToggleDeepDive}
              className="text-xs font-medium text-neutral-300 hover:text-white underline underline-offset-4 cursor-pointer"
            >
              +{hiddenCount} more in Details
            </button>
          )}
        </div>

        {shownItems.length === 0 ? (
          <div className="rounded-md border border-emerald-500/35 bg-emerald-950/25 px-4 py-3 text-sm font-medium text-emerald-200">
            Nothing wrong or missing was found in this email.
          </div>
        ) : (
          <div className="space-y-2.5">
            {shownItems.map((item) => {
              const rowCls =
                item.tag === "Error"
                  ? "border-rose-500/50 border-l-4 border-l-rose-500 bg-rose-950/35"
                  : item.tag === "Warning"
                  ? "border-amber-400/45 border-l-4 border-l-amber-400 bg-amber-950/25"
                  : "border-neutral-700 border-l-4 border-l-neutral-400 bg-neutral-900/70";
              const badgeCls =
                item.tag === "Error"
                  ? "bg-rose-500 text-white"
                  : item.tag === "Warning"
                  ? "bg-amber-400 text-black"
                  : "bg-neutral-600 text-white";
              const titleCls =
                item.tag === "Error"
                  ? "text-rose-100"
                  : item.tag === "Warning"
                  ? "text-amber-100"
                  : "text-white";
              return (
                <div key={item.id} className={`rounded-md border px-4 py-3 flex items-start gap-3.5 ${rowCls}`}>
                  <span className={`shrink-0 mt-0.5 rounded-[4px] px-2.5 py-0.5 text-xs font-bold uppercase tracking-wide ${badgeCls}`}>
                    {item.tag}
                  </span>
                  <div className="min-w-0 space-y-0.5">
                    <div className={`text-sm font-bold leading-snug ${titleCls}`}>{item.title}</div>
                    <div className="text-sm text-neutral-300 leading-relaxed">
                      {item.detail}
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-neutral-400">
        <span>Links are never opened.</span>
        <span>Server IP location does not prove who sent the email.</span>
      </div>
    </section>
  );
}
