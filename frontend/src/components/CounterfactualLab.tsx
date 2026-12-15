import { useEffect, useState } from "react";
import { simulateCounterfactual } from "../lib/api";
import type { AnalysisReport, CounterfactualResponse } from "../types";

interface Props {
  report: AnalysisReport;
}

export function CounterfactualLab({ report }: Props) {
  const [disabledIds, setDisabledIds] = useState<string[]>([]);
  const [sim, setSim] = useState<CounterfactualResponse | null>(null);

  useEffect(() => {
    setDisabledIds([]);
    setSim(null);
  }, [report.investigation_id]);

  const toggle = async (evId: string) => {
    const next = disabledIds.includes(evId)
      ? disabledIds.filter((id) => id !== evId)
      : [...disabledIds, evId];
    setDisabledIds(next);
    try {
      const res = await simulateCounterfactual(report, next);
      setSim(res);
    } catch {
      // Preserve checkbox UI if backend request transiently fails
    }
  };

  const actionable = report.evidence.filter((e) => e.weight > 0);

  return (
    <div className="space-y-4">
      <div className="rounded-md border border-neutral-800 bg-[#0a0a0a] p-4 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h3 className="font-mono text-[11px] font-semibold uppercase tracking-[0.14em] text-white">
            Counterfactual &ldquo;What-If&rdquo; Risk Simulator
          </h3>
          <p className="text-xs text-neutral-400 mt-0.5">
            Toggle individual [EVID-xx] findings off to observe live causal score delta and verdict shift.
          </p>
        </div>
        <div className="flex items-center gap-3 text-xs">
          <div className="rounded-[4px] border border-neutral-800 bg-[#111111] px-3.5 py-2">
            <div className="text-[10px] uppercase tracking-wider text-neutral-500">Baseline</div>
            <div className="text-lg font-bold text-neutral-200 font-mono">
              {report.risk_score}/100{" "}
              <span className="text-[11px] font-sans font-normal text-neutral-400">({report.verdict})</span>
            </div>
          </div>
          <div className="text-neutral-600 font-bold">&rarr;</div>
          <div className="rounded-[4px] border border-white/30 bg-[#161616] px-3.5 py-2">
            <div className="text-[10px] uppercase tracking-wider text-neutral-400">Simulated</div>
            <div className="text-lg font-bold text-white font-mono">
              {sim ? sim.simulated_score : report.risk_score}/100{" "}
              <span className="text-[11px] font-sans font-normal text-neutral-300">
                ({sim ? sim.simulated_verdict : report.verdict})
              </span>{" "}
              {sim && sim.delta !== 0 && (
                <span className="text-xs font-mono text-emerald-400">({sim.delta})</span>
              )}
            </div>
          </div>
        </div>
      </div>

      {sim && (
        <div className="rounded-[4px] border border-neutral-700 bg-[#0a0a0a] px-3.5 py-2.5 text-xs text-neutral-200">
          {sim.explanation}
        </div>
      )}

      {actionable.length === 0 ? (
        <p className="text-xs text-neutral-500">No positive-weight evidence signals to toggle in this investigation.</p>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
          {actionable.map((ev) => {
            const isOff = disabledIds.includes(ev.id);
            return (
              <label
                key={ev.id}
                className={`flex items-start gap-2.5 rounded-[4px] border p-3 text-xs cursor-pointer transition ${
                  isOff
                    ? "border-neutral-900 bg-[#0a0a0a] opacity-55"
                    : "border-neutral-800 bg-[#111111] hover:border-neutral-500"
                }`}
              >
                <input
                  type="checkbox"
                  checked={!isOff}
                  onChange={() => toggle(ev.id)}
                  className="mt-0.5 accent-white"
                />
                <div className="flex-1 space-y-0.5">
                  <div className="flex justify-between font-mono">
                    <span className="text-white">{ev.id}</span>
                    <span className="text-rose-300">+{ev.weight} pts</span>
                  </div>
                  <div className="font-semibold text-neutral-100">{ev.title}</div>
                  <div className="text-[11px] text-neutral-400">{ev.detail}</div>
                </div>
              </label>
            );
          })}
        </div>
      )}
    </div>
  );
}
