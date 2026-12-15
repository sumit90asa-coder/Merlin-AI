import { useState } from "react";
import type { AnalysisReport } from "../types";
import { renderHighlightedBody } from "./IntentAiPanel";

interface Props {
  report: AnalysisReport;
}

type PreviewMode = "preview" | "raw";

function senderInitials(display: string, addr: string): string {
  const src = (display || addr || "?").trim();
  const words = src.split(/[\s.@_-]+/).filter(Boolean);
  if (words.length >= 2) return `${words[0][0]}${words[1][0]}`.toUpperCase();
  return src.slice(0, 2).toUpperCase() || "?";
}

export function EmailPreviewCard({ report }: Props) {
  const [expanded, setExpanded] = useState(true);
  const [mode, setMode] = useState<PreviewMode>("preview");
  const { headers, content_intent, attachments, urls } = report;

  const hasHeaderRisk =
    Boolean(headers.display_name_spoof) ||
    headers.alignment.from_vs_reply_to === false ||
    headers.alignment.from_vs_return_path === false ||
    headers.auth_results.some((a) => a.status === "fail" || a.status === "softfail");

  const avatarTheme = !headers.has_transport_headers
    ? "border-neutral-700 bg-neutral-900 text-neutral-200"
    : hasHeaderRisk
    ? "border-rose-500/50 bg-rose-950/40 text-rose-200"
    : "border-emerald-500/40 bg-emerald-950/40 text-emerald-200";

  const riskyUrls = urls.filter((u) => u.risk_reasons.length > 0).length;
  const rawHeaderBlock = headers.raw_headers
    .map((h) => `${h.name}: ${h.value}`)
    .join("\n");

  return (
    <section className="rounded-md border border-neutral-800 bg-[#111111] overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-neutral-800 bg-[#0d0d0d] px-5 py-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <h3 className="font-mono text-[0.8125rem] font-semibold uppercase tracking-[0.14em] text-white">
            Safe Email Preview
          </h3>
          <span className="rounded-[4px] border border-neutral-800 bg-[#141414] px-2.5 py-0.5 text-xs text-neutral-400">
            Zero-Click Static &bull; Scripts &amp; Images Blocked
          </span>
        </div>

        <div className="flex items-center gap-2">
          {expanded && (
            <div className="inline-flex rounded-[4px] border border-neutral-800 bg-[#0a0a0a] p-0.5 text-[0.8125rem]">
              <button
                type="button"
                onClick={() => setMode("preview")}
                className={`rounded-[3px] px-3 py-1 transition cursor-pointer ${
                  mode === "preview"
                    ? "bg-white text-black font-semibold"
                    : "text-neutral-400 hover:text-white"
                }`}
              >
                Client Preview
              </button>
              <button
                type="button"
                onClick={() => setMode("raw")}
                className={`rounded-[3px] px-3 py-1 transition cursor-pointer ${
                  mode === "raw"
                    ? "bg-white text-black font-semibold"
                    : "text-neutral-400 hover:text-white"
                }`}
              >
                Raw Source
              </button>
            </div>
          )}
          <button
            type="button"
            onClick={() => setExpanded((v) => !v)}
            className="rounded-[4px] border border-neutral-700 bg-[#0a0a0a] px-3 py-1 text-[0.8125rem] text-neutral-300 hover:border-white hover:text-white transition cursor-pointer"
          >
            {expanded ? "Collapse" : "Show Preview"}
          </button>
        </div>
      </div>

      {expanded && mode === "raw" && (
        <div className="p-5 space-y-2 bg-[#0a0a0a]/60">
          <div className="flex items-center justify-between text-[0.8125rem] text-neutral-500">
            <span>Sanitized RFC-5322 Headers ({headers.raw_headers.length}) &amp; Body Text</span>
            <span className="font-mono">{report.input_mode}</span>
          </div>
          <pre className="whitespace-pre-wrap break-words rounded-md border border-neutral-800 bg-[#0a0a0a] p-4 text-xs font-mono text-neutral-300 max-h-80 overflow-auto">
            {rawHeaderBlock ? `${rawHeaderBlock}\n\n${content_intent.sanitized_body_preview}` : content_intent.sanitized_body_preview}
          </pre>
        </div>
      )}

      {expanded && mode === "preview" && (
        <div className="p-5 space-y-4">
          <div className="rounded-md border border-neutral-800 bg-[#0a0a0a] p-4 space-y-3">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="space-y-2">
                <div className="text-base font-bold tracking-tight text-white break-words">
                  {headers.subject || "(No Subject)"}
                </div>
                <div className="flex flex-wrap items-center gap-3">
                  <span
                    className={`inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-full border text-xs font-bold ${avatarTheme}`}
                  >
                    {senderInitials(headers.from_display, headers.from_address)}
                  </span>
                  <div className="text-xs">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-white">
                        {headers.from_display || headers.from_address || "Unknown Sender"}
                      </span>
                      {headers.from_address && (
                        <span className="font-mono text-[0.8125rem] text-neutral-400">
                          &lt;{headers.from_address}&gt;
                        </span>
                      )}
                      {headers.display_name_spoof && (
                        <span className="rounded-[3px] border border-rose-500/40 bg-rose-950/40 px-1.5 py-0.5 text-xs font-semibold text-rose-300">
                          DISPLAY SPOOF
                        </span>
                      )}
                    </div>
                    <div className="mt-0.5 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[0.8125rem] text-neutral-500">
                      {!headers.has_transport_headers && (
                        <span>Raw pasted message (no SMTP headers)</span>
                      )}
                      {headers.reply_to_address && (
                        <span>
                          Reply-To: <code className="text-neutral-300">{headers.reply_to_address}</code>
                          {headers.alignment.from_vs_reply_to === false && (
                            <span className="ml-1 rounded-[3px] bg-rose-500/20 px-1 text-xs text-rose-300">
                              MISMATCH
                            </span>
                          )}
                        </span>
                      )}
                      {headers.return_path_address && (
                        <span>
                          Return-Path: <code className="text-neutral-300">{headers.return_path_address}</code>
                          {headers.alignment.from_vs_return_path === false && (
                            <span className="ml-1 rounded-[3px] bg-rose-500/20 px-1 text-xs text-rose-300">
                              MISMATCH
                            </span>
                          )}
                        </span>
                      )}
                    </div>
                  </div>
                </div>
              </div>

              <div className="flex flex-col items-end gap-1.5 text-[0.8125rem]">
                {headers.date && <span className="font-mono text-neutral-400">{headers.date}</span>}
                {headers.has_transport_headers && (
                  <div className="flex flex-wrap gap-1.5">
                    {headers.auth_results
                      .filter((a) => a.mechanism !== "ARC")
                      .map((ar) => {
                        const cls =
                          ar.status === "pass"
                            ? "border-emerald-500/35 bg-emerald-950/30 text-emerald-300"
                            : ar.status === "missing" || ar.status === "none"
                            ? "border-neutral-800 bg-[#141414] text-neutral-400"
                            : "border-rose-500/35 bg-rose-950/30 text-rose-300";
                        return (
                          <span
                            key={ar.mechanism}
                            className={`rounded-[3px] border px-2 py-0.5 font-mono text-xs uppercase ${cls}`}
                          >
                            {ar.mechanism}: {ar.status}
                          </span>
                        );
                      })}
                  </div>
                )}
              </div>
            </div>
          </div>

          {content_intent.prompt_injection_flags.length > 0 && (
            <div className="rounded-md border border-rose-500/40 bg-rose-950/25 px-3.5 py-2.5 text-xs text-rose-200">
              <strong>Prompt-Injection Quarantine:</strong> Hidden instruction-override text in this email was neutralized.
            </div>
          )}

          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-[0.8125rem] text-neutral-500">
              <span>Message Body (Plain-Text Safe Render)</span>
              {content_intent.highlighted_spans.length > 0 && (
                <span className="text-rose-300">
                  {content_intent.highlighted_spans.length} persuasion cue(s) highlighted
                </span>
              )}
            </div>
            <pre className="whitespace-pre-wrap break-words rounded-md border border-neutral-800 bg-[#0a0a0a] p-4 text-xs leading-relaxed text-neutral-200 max-h-72 overflow-auto">
              {renderHighlightedBody(
                content_intent.sanitized_body_preview,
                content_intent.highlighted_spans
              )}
            </pre>
          </div>

          {urls.length > 0 && (
            <div className="rounded-md border border-neutral-800 bg-[#0a0a0a] p-3.5 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2 text-[0.8125rem]">
                <span className="font-mono font-semibold uppercase tracking-[0.14em] text-neutral-300">
                  Links Inside Email ({urls.length})
                </span>
                <span className={riskyUrls > 0 ? "text-rose-300" : "text-emerald-300"}>
                  {riskyUrls > 0 ? `${riskyUrls} suspicious link(s) — disabled for safety` : "No static URL anomalies"}
                </span>
              </div>
              <div className="space-y-1.5">
                {urls.map((u, idx) => {
                  const isRisky = u.risk_reasons.length > 0;
                  return (
                    <div
                      key={`${u.normalized_url}-${idx}`}
                      className={`flex flex-wrap items-center justify-between gap-2 rounded-[4px] border px-3 py-2 text-xs ${
                        isRisky
                          ? "border-rose-500/35 bg-rose-950/15"
                          : "border-neutral-800 bg-[#111111]"
                      }`}
                    >
                      <div className="min-w-0 flex-1 space-y-0.5">
                        <code className="block truncate text-neutral-200" title={u.normalized_url}>
                          {u.normalized_url}
                        </code>
                        {u.anchor_mismatch && u.anchor_text && (
                          <div className="text-[0.8125rem] text-rose-300">
                            Disguised text: &ldquo;{u.anchor_text}&rdquo;
                          </div>
                        )}
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5 shrink-0 text-xs">
                        <span
                          className={`rounded-[3px] border px-2 py-0.5 font-semibold uppercase ${
                            isRisky
                              ? "border-rose-500/40 bg-rose-950/40 text-rose-300"
                              : "border-emerald-500/40 bg-emerald-950/40 text-emerald-300"
                          }`}
                        >
                          {isRisky ? "Flagged" : "Clean"}
                        </span>
                        {u.impersonated_brand && (
                          <span className="rounded-[3px] border border-rose-500/30 bg-rose-950/30 px-1.5 py-0.5 text-rose-200">
                            Mimics {u.impersonated_brand}
                          </span>
                        )}
                        {(u.is_punycode || u.has_confusable_chars) && (
                          <span className="rounded-[3px] border border-amber-500/30 bg-amber-950/30 px-1.5 py-0.5 text-amber-200">
                            Lookalike Domain
                          </span>
                        )}
                        {u.redirect_targets.length > 0 && (
                          <span className="rounded-[3px] border border-amber-500/30 bg-amber-950/30 px-1.5 py-0.5 text-amber-200">
                            Redirect Wrapper
                          </span>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {attachments.length > 0 && (
            <div className="rounded-md border border-neutral-800 bg-[#0a0a0a] p-3.5 space-y-2.5">
              <div className="font-mono text-[0.8125rem] font-semibold uppercase tracking-[0.14em] text-neutral-300">
                Attachments ({attachments.length})
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                {attachments.map((att) => {
                  const risky = att.indicators.length > 0 || att.extension_mismatch || att.double_extension;
                  return (
                    <div
                      key={`${att.filename}-${att.sha256.slice(0, 8)}`}
                      className={`flex items-center justify-between gap-2 rounded-[4px] border px-3 py-2.5 text-xs ${
                        risky
                          ? "border-rose-500/35 bg-rose-950/15"
                          : "border-neutral-800 bg-[#111111]"
                      }`}
                    >
                      <div className="min-w-0">
                        <div className="font-mono font-semibold text-white truncate">
                          {att.filename}
                        </div>
                        <div className="text-[0.8125rem] text-neutral-500">
                          {att.detected_type} &bull; {Math.max(1, Math.round(att.size_bytes / 1024))} KB
                        </div>
                      </div>
                      <span
                        className={`shrink-0 rounded-[3px] border px-2 py-0.5 text-xs font-semibold uppercase ${
                          risky
                            ? "border-rose-500/40 bg-rose-950/40 text-rose-300"
                            : "border-emerald-500/40 bg-emerald-950/40 text-emerald-300"
                        }`}
                      >
                        {risky ? "Risky" : "Clean"}
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
