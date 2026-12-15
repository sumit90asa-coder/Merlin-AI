import { useState } from "react";
import { askCopilot } from "../lib/api";
import type { AnalysisReport, CopilotResponse, EvidenceItem } from "../types";

interface Props {
  report: AnalysisReport;
}

export function CopilotDrawer({ report }: Props) {
  const [question, setQuestion] = useState("Why is this email flagged and what are the top [EVID] artifacts?");
  const [reply, setReply] = useState<CopilotResponse | null>(null);
  const [asking, setAsking] = useState(false);
  const [selectedEvidence, setSelectedEvidence] = useState<EvidenceItem | null>(null);

  const runAsk = async (q: string) => {
    if (!q.trim()) return;
    setAsking(true);
    try {
      const res = await askCopilot(report, q);
      setReply(res);
      setSelectedEvidence(null);
    } finally {
      setAsking(false);
    }
  };

  const quickPrompts = [
    "Why is this email suspicious?",
    "Summarize SPF/DKIM/DMARC and routing hops",
    "Check URLs, anchor mismatches, and brand spoofing",
    "Inspect attachments and hashes",
  ];

  return (
    <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-400">
          Prompt-Injection-Hardened Investigation Copilot
        </h3>
        <span className="text-[11px] text-emerald-300">Strictly [EVID-xx] Grounded</span>
      </div>

      <div className="flex flex-wrap gap-1.5">
        {quickPrompts.map((qp) => (
          <button
            key={qp}
            type="button"
            onClick={() => {
              setQuestion(qp);
              runAsk(qp);
            }}
            className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-300 hover:border-cyan-500/50"
          >
            {qp}
          </button>
        ))}
      </div>

      <div className="flex gap-2">
        <input
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
          placeholder="Ask about headers, URLs, attachments, or confidence..."
          className="flex-1 rounded-lg border border-slate-800 bg-slate-900 px-3 py-2 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
        />
        <button
          type="button"
          disabled={asking}
          onClick={() => runAsk(question)}
          className="rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-40"
        >
          {asking ? "..." : "Ask"}
        </button>
      </div>

      {reply && (
        <div className="rounded-lg border border-slate-800 bg-slate-900/80 p-3 text-xs space-y-2">
          {reply.prompt_injection_blocked && (
            <div className="rounded bg-rose-500/20 px-2 py-1 text-[11px] text-rose-300">
              Injection guard triggered: untrusted override instructions ignored.
            </div>
          )}
          <pre className="whitespace-pre-wrap font-sans text-slate-200 leading-relaxed">{reply.answer}</pre>

          {reply.cited_evidence_ids.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 pt-1">
              <span className="text-[11px] text-slate-400">Citations:</span>
              {reply.cited_evidence_ids.map((eid) => (
                <button
                  key={eid}
                  type="button"
                  onClick={() => {
                    const found = report.evidence.find((e) => e.id === eid) || null;
                    setSelectedEvidence(found);
                  }}
                  className="rounded border border-cyan-500/40 bg-cyan-500/10 px-2 py-0.5 font-mono text-[10px] text-cyan-300 hover:bg-cyan-500/20"
                >
                  {eid}
                </button>
              ))}
            </div>
          )}

          {selectedEvidence && (
            <div className="rounded border border-cyan-500/40 bg-slate-950 p-2.5 text-[11px] space-y-1">
              <div className="flex justify-between font-mono text-cyan-300">
                <span>{selectedEvidence.id} ({selectedEvidence.epistemic_type})</span>
                <span>+{selectedEvidence.weight} pts</span>
              </div>
              <div className="font-semibold text-slate-100">{selectedEvidence.title}</div>
              <div className="text-slate-300">{selectedEvidence.detail}</div>
              {selectedEvidence.artifact_snippet && (
                <code className="block text-amber-300 break-all">{selectedEvidence.artifact_snippet}</code>
              )}
            </div>
          )}

          <div className="text-[11px] text-slate-500">{reply.grounding_notice}</div>
        </div>
      )}
    </div>
  );
}
