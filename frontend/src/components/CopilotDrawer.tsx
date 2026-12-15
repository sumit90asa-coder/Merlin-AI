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
    <div className="rounded-md border border-neutral-800 bg-[#0a0a0a] p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-mono text-[11px] font-semibold uppercase tracking-[0.14em] text-white">
          Prompt-Injection-Hardened Investigation Copilot
        </h3>
        <span className="text-[11px] text-emerald-400">Strictly [EVID-xx] Grounded</span>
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
            className="rounded-[4px] border border-neutral-800 bg-[#111111] px-2.5 py-1 text-[11px] text-neutral-300 hover:border-neutral-500 hover:text-white transition cursor-pointer"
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
          className="flex-1 rounded-[4px] border border-neutral-800 bg-[#111111] px-3 py-2 text-xs text-white placeholder:text-neutral-600 focus:border-neutral-400 focus:outline-none"
        />
        <button
          type="button"
          disabled={asking}
          onClick={() => runAsk(question)}
          className="rounded-[4px] bg-white px-5 py-2 text-xs font-semibold text-black hover:bg-neutral-200 disabled:opacity-40 transition cursor-pointer"
        >
          {asking ? "..." : "Ask"}
        </button>
      </div>

      {reply && (
        <div className="rounded-[4px] border border-neutral-800 bg-[#111111] p-3.5 text-xs space-y-2.5">
          {reply.prompt_injection_blocked && (
            <div className="rounded-[3px] border border-rose-500/40 bg-rose-950/30 px-2.5 py-1 text-[11px] text-rose-300">
              Injection guard triggered: untrusted override instructions ignored.
            </div>
          )}
          <pre className="whitespace-pre-wrap font-sans text-neutral-200 leading-relaxed">{reply.answer}</pre>

          {reply.cited_evidence_ids.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 pt-1">
              <span className="text-[11px] text-neutral-500">Citations:</span>
              {reply.cited_evidence_ids.map((eid) => (
                <button
                  key={eid}
                  type="button"
                  onClick={() => {
                    const found = report.evidence.find((e) => e.id === eid) || null;
                    setSelectedEvidence(found);
                  }}
                  className="rounded-[3px] border border-neutral-700 bg-[#0a0a0a] px-2 py-0.5 font-mono text-[10px] text-white hover:border-white cursor-pointer"
                >
                  {eid}
                </button>
              ))}
            </div>
          )}

          {selectedEvidence && (
            <div className="rounded-[4px] border border-neutral-700 bg-[#0a0a0a] p-3 text-[11px] space-y-1">
              <div className="flex justify-between font-mono text-white">
                <span>{selectedEvidence.id} ({selectedEvidence.epistemic_type})</span>
                <span className="text-rose-300">+{selectedEvidence.weight} pts</span>
              </div>
              <div className="font-semibold text-neutral-100">{selectedEvidence.title}</div>
              <div className="text-neutral-400">{selectedEvidence.detail}</div>
              {selectedEvidence.artifact_snippet && (
                <code className="block text-amber-300 break-all">{selectedEvidence.artifact_snippet}</code>
              )}
            </div>
          )}

          <div className="text-[11px] text-neutral-500">{reply.grounding_notice}</div>
        </div>
      )}
    </div>
  );
}
