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
      <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-4 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-400">
            Counterfactual &ldquo;What-If&rdquo; Risk Simulator
          </h3>
          <p className="text-xs text-slate-400">
            Toggle individual [EVID-xx] findings off to observe live causal score delta and verdict shift.
          </p>
        </div>
        <div className="flex items-center gap-4 text-xs">
          <div className="rounded border border-slate-800 bg-slate-900 px-3 py-2">
            <div className="text-slate-400">Baseline</div>
            <div className="text-lg font-bold text-slate-200">
              {report.risk_score}/100 <span className="text-[11px] font-normal text-slate-400">({report.verdict})</span>
            </div>
          </div>
          <div className="text-slate-500 font-bold">&rarr;</div>
          <div className="rounded border border-cyan-500/40 bg-cyan-950/30 px-3 py-2">
            <div className="text-cyan-300">Simulated</div>
            <div className="text-lg font-bold text-cyan-300">
              {sim ? sim.simulated_score : report.risk_score}/100{" "}
              <span className="text-[11px] font-normal text-cyan-200">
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
        <div className="rounded-lg border border-cyan-500/30 bg-cyan-950/20 px-3 py-2 text-xs text-cyan-200">
          {sim.explanation}
        </div>
      )}

      {actionable.length === 0 ? (
        <p className="text-xs text-slate-400">No positive-weight evidence signals to toggle in this investigation.</p>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
          {actionable.map((ev) => {
            const isOff = disabledIds.includes(ev.id);
            return (
              <label
                key={ev.id}
                className={`flex items-start gap-2.5 rounded-lg border p-3 text-xs cursor-pointer transition ${
                  isOff
                    ? "border-slate-800 bg-slate-950/40 opacity-60"
                    : "border-slate-700 bg-slate-900/80 hover:border-cyan-500/50"
                }`}
              >
                <input
                  type="checkbox"
                  checked={!isOff}
                  onChange={() => toggle(ev.id)}
                  className="mt-0.5 accent-cyan-400"
                />
                <div className="flex-1 space-y-0.5">
                  <div className="flex justify-between">
                    <span className="font-mono text-cyan-300">{ev.id}</span>
                    <span className="font-mono text-rose-300">+{ev.weight} pts</span>
                  </div>
                  <div className="font-semibold text-slate-100">{ev.title}</div>
                  <div className="text-[11px] text-slate-400">{ev.detail}</div>
                </div>
              </label>
            );
          })}
        </div>
      )}
    </div>
  );
}
