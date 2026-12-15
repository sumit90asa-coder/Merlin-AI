import { useMemo, useState } from "react";
import type { EvidenceGraphData, EvidenceItem } from "../types";

interface Props {
  graph: EvidenceGraphData;
  evidence: EvidenceItem[];
}

export function EvidenceGraph({ graph, evidence }: Props) {
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [selectedLabel, setSelectedLabel] = useState<string>(
    "Click any node or edge to inspect linked [EVID-xx] raw artifacts."
  );

  const positioned = useMemo(() => {
    const colOrder: Record<string, number> = {
      display_name: 0,
      relay_ip: 0,
      sender: 1,
      domain: 2,
      return_path: 2,
      reply_to: 2,
      url: 3,
      attachment: 3,
      impersonated_brand: 4,
      redirect_target: 4,
    };
    const buckets: Record<number, typeof graph.nodes> = { 0: [], 1: [], 2: [], 3: [], 4: [] };
    graph.nodes.forEach((n) => {
      const col = colOrder[n.node_type] ?? 2;
      buckets[col].push(n);
    });

    const coords: Record<string, { x: number; y: number }> = {};
    Object.entries(buckets).forEach(([colStr, items]) => {
      const col = Number(colStr);
      const x = 90 + col * 175;
      const step = 340 / Math.max(1, items.length + 1);
      items.forEach((n, idx) => {
        coords[n.id] = { x, y: Math.round((idx + 1) * step) };
      });
    });
    return coords;
  }, [graph]);

  const linkedEvidence = evidence.filter((e) => selectedIds.includes(e.id));

  const nodeColor = (risk: string) => {
    if (risk === "critical") return "#fb7185";
    if (risk === "high") return "#f59e0b";
    if (risk === "medium") return "#e5e5e5";
    return "#34d399";
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
      <div className="lg:col-span-8 rounded-md border border-neutral-800 bg-[#0a0a0a] p-4 overflow-x-auto">
        <div className="font-mono text-[11px] font-semibold uppercase tracking-[0.14em] text-white mb-2.5">
          Interactive Evidence Relationship Graph ({graph.nodes.length} nodes, {graph.edges.length} edges)
        </div>
        <svg viewBox="0 0 880 350" className="w-full min-w-[680px] h-80 bg-[#0d0d0d] rounded-[4px] border border-neutral-800">
          {graph.edges.map((edge) => {
            const s = positioned[edge.source];
            const t = positioned[edge.target];
            if (!s || !t) return null;
            const mx = (s.x + t.x) / 2;
            const my = (s.y + t.y) / 2;
            return (
              <g
                key={edge.id}
                className="cursor-pointer"
                onClick={() => {
                  setSelectedIds(edge.evidence_ids);
                  setSelectedLabel(`Edge: ${edge.relation}`);
                }}
              >
                <line
                  x1={s.x}
                  y1={s.y}
                  x2={t.x}
                  y2={t.y}
                  stroke={edge.suspicious ? "#fb7185" : "#404040"}
                  strokeWidth={edge.suspicious ? 2.5 : 1.5}
                  strokeDasharray={edge.suspicious ? undefined : "4 3"}
                />
                <text x={mx} y={my - 5} textAnchor="middle" fill="#a3a3a3" fontSize="9">
                  {edge.relation}
                </text>
              </g>
            );
          })}

          {graph.nodes.map((node) => {
            const p = positioned[node.id];
            if (!p) return null;
            const color = nodeColor(node.risk_level);
            return (
              <g
                key={node.id}
                className="cursor-pointer"
                onClick={() => {
                  setSelectedIds(node.evidence_ids);
                  setSelectedLabel(`${node.node_type.toUpperCase()}: ${node.label}`);
                }}
              >
                <circle cx={p.x} cy={p.y} r="15" fill="#0a0a0a" stroke={color} strokeWidth="2.5" />
                <text x={p.x} y={p.y + 3} textAnchor="middle" fill={color} fontSize="8" fontWeight="bold">
                  {node.node_type.slice(0, 4).toUpperCase()}
                </text>
                <text x={p.x} y={p.y + 27} textAnchor="middle" fill="#e5e5e5" fontSize="10">
                  {node.label.length > 22 ? `${node.label.slice(0, 20)}..` : node.label}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      <div className="lg:col-span-4 rounded-md border border-neutral-800 bg-[#0a0a0a] p-4 space-y-2.5">
        <div className="font-mono text-[11px] font-semibold uppercase tracking-[0.14em] text-white">
          Node / Edge Inspector
        </div>
        <div className="text-xs font-medium text-neutral-300 break-all">{selectedLabel}</div>
        {linkedEvidence.length === 0 ? (
          <p className="text-xs text-neutral-500">
            No risk evidence attached to this selection (click a highlighted red/amber node or edge).
          </p>
        ) : (
          <div className="space-y-2 max-h-64 overflow-auto">
            {linkedEvidence.map((ev) => (
              <div key={ev.id} className="rounded-[4px] border border-neutral-800 bg-[#111111] p-2.5 text-xs space-y-1">
                <div className="flex justify-between font-mono">
                  <span className="text-white">{ev.id}</span>
                  <span className="text-rose-300">+{ev.weight}</span>
                </div>
                <div className="font-semibold text-neutral-100">{ev.title}</div>
                <div className="text-[11px] text-neutral-400">{ev.detail}</div>
                {ev.artifact_snippet && (
                  <code className="block text-[10px] text-amber-300 break-all">{ev.artifact_snippet}</code>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
