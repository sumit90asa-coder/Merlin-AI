import type { ReactNode } from "react";
import type { ContentIntentResult } from "../types";

interface Props {
  intent: ContentIntentResult;
}

export function IntentAiPanel({ intent }: Props) {
  const renderHighlightedText = () => {
    const text = intent.sanitized_body_preview || "(empty body)";
    if (!intent.highlighted_spans.length) return text;

    const sorted = [...intent.highlighted_spans]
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
          className="rounded bg-rose-500/25 border border-rose-500/40 px-1 text-rose-200"
        >
          {text.slice(span.start, span.end)}
        </mark>
      );
      cursor = span.end;
    });
    if (cursor < text.length) nodes.push(text.slice(cursor));
    return nodes;
  };

  return (
    <div className="space-y-4">
      {intent.prompt_injection_flags.length > 0 && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-950/30 p-3 text-xs text-rose-200">
          <strong>Prompt-Injection Quarantine Active:</strong> Untrusted instruction-override text inside the email body was blocked and isolated.
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-7 rounded-lg border border-slate-800 bg-slate-950/60 p-3 space-y-2">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-400">
              Sanitized Body with Highlighted Psychological Spans
            </h3>
            <span className="font-mono text-[11px] text-slate-400">
              DistilBERT + Neural Score: {(intent.ml_phishing_probability * 100).toFixed(1)}%
            </span>
          </div>
          <pre className="whitespace-pre-wrap break-words rounded border border-slate-800 bg-slate-900/70 p-3 text-xs text-slate-200 max-h-72 overflow-auto">
            {renderHighlightedText()}
          </pre>
        </div>

        <div className="lg:col-span-5 space-y-3">
          <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 space-y-2">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-400">
              PyTorch Input-Gradient Feature Attributions
            </h3>
            {intent.feature_attributions.length === 0 ? (
              <p className="text-xs text-slate-400">No significant phishing attribution weights activated.</p>
            ) : (
              <div className="space-y-2 text-xs">
                {intent.feature_attributions.map((fa) => {
                  const widthPct = Math.min(100, Math.max(6, Math.round(Math.abs(fa.attribution) * 200)));
                  return (
                    <div key={fa.feature} className="space-y-0.5">
                      <div className="flex justify-between text-[11px]">
                        <span className="text-slate-200">{fa.plain_english || fa.feature}</span>
                        <span className="font-mono text-cyan-300">
                          {fa.attribution >= 0 ? "+" : ""}
                          {fa.attribution}
                        </span>
                      </div>
                      <div className="h-1.5 rounded bg-slate-800 overflow-hidden">
                        <div className="h-full bg-rose-400" style={{ width: `${widthPct}%` }} />
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 space-y-2">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-400">
              Triggering Manipulation Spans ({intent.highlighted_spans.length})
            </h3>
            <div className="max-h-40 overflow-auto space-y-1.5 text-xs">
              {intent.highlighted_spans.map((sp, i) => (
                <div key={i} className="rounded border border-slate-800 bg-slate-900/70 p-2">
                  <span className="rounded bg-rose-500/20 px-1.5 py-0.5 text-[10px] uppercase text-rose-300">
                    {sp.category}
                  </span>{" "}
                  <code className="text-slate-100">&ldquo;{sp.text}&rdquo;</code>
                  <div className="text-[11px] text-slate-400 mt-0.5">{sp.reason}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
