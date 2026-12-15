import type { ReactNode } from "react";
import type { ContentIntentResult, IntentSpan } from "../types";

export function renderHighlightedBody(rawText: string, spans: IntentSpan[]): ReactNode {
  const text = rawText || "(empty body)";
  if (!spans.length) return text;

  const sorted = [...spans]
    .filter((s) => s.start >= 0 && s.end <= text.length && s.start < s.end)
    .sort((a, b) => a.start - b.start);

  const nodes: ReactNode[] = [];
  let cursor = 0;
  sorted.forEach((span, idx) => {
    if (span.start < cursor) return;
    if (span.start > cursor) nodes.push(text.slice(cursor, span.start));
    nodes.push(
      <mark
        key={idx}
        title={`${span.category}: ${span.reason}`}
        className="rounded-[3px] bg-rose-500/25 border border-rose-500/40 px-1 text-rose-200"
      >
        {text.slice(span.start, span.end)}
      </mark>
    );
    cursor = span.end;
  });
  if (cursor < text.length) nodes.push(text.slice(cursor));
  return nodes;
}

interface Props {
  intent: ContentIntentResult;
}

export const CLASS_META: Record<string, { label: string; isPhish: boolean }> = {
  legitimate_email: { label: "Legitimate Email", isPhish: false },
  phishing_url: { label: "Phishing Email", isPhish: true },
  legitimate_url: { label: "Legitimate URL", isPhish: false },
  phishing_url_alt: { label: "Phishing URL", isPhish: true },
};

export function IntentAiPanel({ intent }: Props) {
  const distilProbs = Object.entries(intent.distilbert_class_probabilities || {});
  const categoryEntries = Object.entries(intent.category_scores || {});
  const topClass = intent.distilbert_prediction ? CLASS_META[intent.distilbert_prediction] : null;

  return (
    <div className="space-y-4">
      {intent.prompt_injection_flags.length > 0 && (
        <div className="rounded-md border border-rose-500/40 bg-rose-950/25 p-3 text-xs text-rose-200">
          <strong>Prompt-Injection Quarantine Active:</strong> Untrusted instruction-override text inside the email body was blocked and isolated.
        </div>
      )}

      <div className="rounded-md border border-neutral-800 bg-[#0a0a0a] p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="font-mono text-[0.8125rem] font-semibold uppercase tracking-[0.14em] text-white">
              AI Threat Model Output
            </h3>
            <p className="text-[0.8125rem] text-neutral-500">
              {intent.distilbert_model || "cybersectony/phishing-email-detection-distilbert_v2.4.1"} + PyTorch Structural Net
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            {topClass && (
              <span
                className={`rounded-[4px] border px-2.5 py-0.5 font-semibold ${
                  topClass.isPhish
                    ? "border-rose-500/40 bg-rose-950/30 text-rose-300"
                    : "border-emerald-500/40 bg-emerald-950/30 text-emerald-300"
                }`}
              >
                Top Class: {topClass.label}
              </span>
            )}
            <span className="rounded-[4px] border border-neutral-700 bg-[#141414] px-2.5 py-0.5 font-mono text-white">
              Combined Score: {(intent.ml_phishing_probability * 100).toFixed(1)}%
            </span>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
          <div className="rounded-[4px] border border-neutral-800 bg-[#111111] p-3">
            <div className="text-[0.8125rem] text-neutral-500">DistilBERT Phishing Probability</div>
            <div className="mt-1 font-mono text-lg font-bold text-white">
              {intent.distilbert_phishing_probability != null
                ? `${(intent.distilbert_phishing_probability * 100).toFixed(1)}%`
                : "Unavailable"}
            </div>
          </div>
          <div className="rounded-[4px] border border-neutral-800 bg-[#111111] p-3">
            <div className="text-[0.8125rem] text-neutral-500">PyTorch Structural Net Score</div>
            <div className="mt-1 font-mono text-lg font-bold text-white">
              {intent.structural_phishing_probability != null
                ? `${(intent.structural_phishing_probability * 100).toFixed(1)}%`
                : "N/A"}
            </div>
          </div>
          <div className="rounded-[4px] border border-neutral-800 bg-[#111111] p-3">
            <div className="text-[0.8125rem] text-neutral-500">Fused Neural Phishing Score</div>
            <div className="mt-1 font-mono text-lg font-bold text-white">
              {(intent.ml_phishing_probability * 100).toFixed(1)}%
            </div>
          </div>
        </div>

        {(distilProbs.length > 0 || categoryEntries.length > 0) && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1">
            {distilProbs.length > 0 && (
              <div className="space-y-2.5 rounded-[4px] border border-neutral-800 bg-[#111111] p-3.5">
                <div className="font-mono text-xs font-semibold uppercase tracking-[0.14em] text-neutral-400">
                  DistilBERT 4-Class Probabilities
                </div>
                {distilProbs.map(([key, val]) => {
                  const meta = CLASS_META[key] || { label: key, isPhish: key.includes("phish") };
                  const pct = Math.round(val * 1000) / 10;
                  const barWidth = pct > 0 ? Math.min(100, Math.max(3, pct)) : 0;
                  return (
                    <div key={key} className="space-y-1 text-xs">
                      <div className="flex justify-between text-[0.8125rem]">
                        <span className="text-neutral-200">{meta.label}</span>
                        <span className="font-mono text-neutral-300">{pct.toFixed(1)}%</span>
                      </div>
                      <div className="h-1.5 w-full rounded-full bg-neutral-800 overflow-hidden">
                        <div
                          className={`h-full ${meta.isPhish ? "bg-rose-500" : "bg-emerald-400"}`}
                          style={{ width: `${barWidth}%` }}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            )}

            {categoryEntries.length > 0 && (
              <div className="space-y-2.5 rounded-[4px] border border-neutral-800 bg-[#111111] p-3.5">
                <div className="font-mono text-xs font-semibold uppercase tracking-[0.14em] text-neutral-400">
                  Persuasion &amp; Intent Signals
                </div>
                {categoryEntries.map(([cat, score]) => {
                  const pct = Math.round(score * 100);
                  const barWidth = pct > 0 ? Math.min(100, Math.max(4, pct)) : 0;
                  return (
                    <div key={cat} className="space-y-1 text-xs">
                      <div className="flex justify-between text-[0.8125rem]">
                        <span className="capitalize text-neutral-200">{cat.replace(/_/g, " ")}</span>
                        <span className="font-mono text-neutral-300">{pct}%</span>
                      </div>
                      <div className="h-1.5 w-full rounded-full bg-neutral-800 overflow-hidden">
                        <div
                          className="h-full bg-amber-400"
                          style={{ width: `${barWidth}%` }}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-7 rounded-md border border-neutral-800 bg-[#0a0a0a] p-4 space-y-2.5">
          <div className="flex items-center justify-between">
            <h3 className="font-mono text-[0.8125rem] font-semibold uppercase tracking-[0.14em] text-white">
              Sanitized Body with Highlighted Spans
            </h3>
            <span className="font-mono text-[0.8125rem] text-neutral-500">
              Score: {(intent.ml_phishing_probability * 100).toFixed(1)}%
            </span>
          </div>
          <pre className="whitespace-pre-wrap break-words rounded-[4px] border border-neutral-800 bg-[#111111] p-3.5 text-xs text-neutral-200 max-h-72 overflow-auto leading-relaxed">
            {renderHighlightedBody(intent.sanitized_body_preview, intent.highlighted_spans)}
          </pre>
        </div>

        <div className="lg:col-span-5 space-y-3">
          <div className="rounded-md border border-neutral-800 bg-[#0a0a0a] p-4 space-y-2.5">
            <h3 className="font-mono text-[0.8125rem] font-semibold uppercase tracking-[0.14em] text-white">
              Input-Gradient Feature Attributions
            </h3>
            {intent.feature_attributions.length === 0 ? (
              <p className="text-xs text-neutral-500">No significant phishing attribution weights activated.</p>
            ) : (
              <div className="space-y-2.5 text-xs">
                {intent.feature_attributions.map((fa) => {
                  const widthPct = Math.min(100, Math.max(6, Math.round(Math.abs(fa.attribution) * 200)));
                  return (
                    <div key={fa.feature} className="space-y-1">
                      <div className="flex justify-between text-[0.8125rem] gap-2">
                        <span className="text-neutral-200">{fa.plain_english || fa.feature}</span>
                        <span className="font-mono text-white shrink-0">
                          {fa.attribution >= 0 ? "+" : ""}
                          {fa.attribution}
                        </span>
                      </div>
                      <div className="h-1.5 w-full rounded-full bg-neutral-800 overflow-hidden">
                        <div className="h-full bg-white" style={{ width: `${widthPct}%` }} />
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          <div className="rounded-md border border-neutral-800 bg-[#0a0a0a] p-4 space-y-2.5">
            <h3 className="font-mono text-[0.8125rem] font-semibold uppercase tracking-[0.14em] text-white">
              Triggering Manipulation Spans ({intent.highlighted_spans.length})
            </h3>
            <div className="max-h-40 overflow-auto space-y-1.5 text-xs">
              {intent.highlighted_spans.map((sp, i) => (
                <div key={i} className="rounded-[4px] border border-neutral-800 bg-[#111111] p-2.5">
                  <span className="rounded-[3px] border border-rose-500/30 bg-rose-950/30 px-1.5 py-0.5 text-xs uppercase text-rose-300">
                    {sp.category}
                  </span>{" "}
                  <code className="text-white">&ldquo;{sp.text}&rdquo;</code>
                  <div className="text-[0.8125rem] text-neutral-500 mt-1">{sp.reason}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
