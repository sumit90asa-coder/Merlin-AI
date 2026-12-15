import { useState } from "react";
import type { HeaderForensicsResult } from "../types";

interface Props {
  headers: HeaderForensicsResult;
}

export function RoutingTimeline({ headers }: Props) {
  const [showRaw, setShowRaw] = useState(false);

  const authBadge = (status: string) => {
    if (status === "pass") return "border-emerald-500/40 bg-emerald-500/10 text-emerald-300";
    if (status === "missing" || status === "none") return "border-slate-700 bg-slate-800 text-slate-300";
    return "border-rose-500/40 bg-rose-500/10 text-rose-300";
  };

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 space-y-2">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-400">
            Identity &amp; Domain Alignment Matrix
          </h3>
          <dl className="grid grid-cols-3 gap-1.5 text-xs">
            <dt className="text-slate-500">Subject</dt>
            <dd className="col-span-2 text-slate-200 break-words">{headers.subject || "(none)"}</dd>
            <dt className="text-slate-500">From</dt>
            <dd className="col-span-2 font-mono text-slate-200 break-all">
              {headers.from_display ? `${headers.from_display} ` : ""}&lt;{headers.from_address || "missing"}&gt;
            </dd>
            <dt className="text-slate-500">Return-Path</dt>
            <dd className="col-span-2 font-mono text-slate-300 break-all">
              {headers.return_path_address || "(missing)"}{" "}
              {!headers.alignment.from_vs_return_path && (
                <span className="ml-1 rounded bg-rose-500/20 px-1.5 py-0.5 text-[10px] text-rose-300">MISMATCH</span>
              )}
            </dd>
            <dt className="text-slate-500">Reply-To</dt>
            <dd className="col-span-2 font-mono text-slate-300 break-all">
              {headers.reply_to_address || "(same as From)"}{" "}
              {!headers.alignment.from_vs_reply_to && (
                <span className="ml-1 rounded bg-rose-500/20 px-1.5 py-0.5 text-[10px] text-rose-300">MISMATCH</span>
              )}
            </dd>
            <dt className="text-slate-500">Message-ID</dt>
            <dd className="col-span-2 font-mono text-slate-400 break-all">
              {headers.message_id || "(missing)"}{" "}
              {!headers.alignment.from_vs_message_id && (
                <span className="ml-1 rounded bg-amber-500/20 px-1.5 py-0.5 text-[10px] text-amber-300">DOMAIN DIFF</span>
              )}
            </dd>
          </dl>
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 space-y-2">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-400">
            Auth Header Claims (Unverified Offline)
          </h3>
          <div className="grid grid-cols-2 gap-2">
            {headers.auth_results.map((ar) => (
              <div key={ar.mechanism} className={`rounded border p-2 ${authBadge(ar.status)}`}>
                <div className="flex items-center justify-between text-xs font-semibold">
                  <span>{ar.mechanism}</span>
                  <span className="uppercase">{ar.status}</span>
                </div>
                <div className="mt-1 text-[10px] opacity-80 truncate" title={ar.detail}>
                  {ar.detail}
                </div>
              </div>
            ))}
          </div>
          <p className="text-[11px] text-slate-400">
            Recorded from upstream <code>Authentication-Results</code> / <code>Received-SPF</code> headers; distinguished from live cryptographic verification.
          </p>
        </div>
      </div>

      <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-400">
            Chronological Received: Routing Timeline
          </h3>
          <span className="text-[11px] text-amber-300">{headers.geo_identity_notice}</span>
        </div>
        {headers.received_hops.length === 0 ? (
          <p className="text-xs text-slate-400">No Received: transport hops present in this input.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-1.5 pr-3">Hop</th>
                  <th className="py-1.5 pr-3">From Host</th>
                  <th className="py-1.5 pr-3">By Host</th>
                  <th className="py-1.5 pr-3">Relay IP (Routing Metadata)</th>
                  <th className="py-1.5 pr-3">UTC Time</th>
                  <th className="py-1.5">Delay</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {headers.received_hops.map((hop) => (
                  <tr key={hop.hop_index}>
                    <td className="py-1.5 pr-3 font-mono text-cyan-300">#{hop.hop_index}</td>
                    <td className="py-1.5 pr-3 font-mono">{hop.from_host || "-"}</td>
                    <td className="py-1.5 pr-3 font-mono">{hop.by_host || "-"}</td>
                    <td className="py-1.5 pr-3 font-mono text-amber-300">{hop.relay_ip || "-"}</td>
                    <td className="py-1.5 pr-3 font-mono text-slate-400">{hop.timestamp_utc || "-"}</td>
                    <td className="py-1.5 font-mono text-slate-400">
                      {hop.delay_seconds !== null ? `${hop.delay_seconds}s` : "-"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div>
        <button
          type="button"
          onClick={() => setShowRaw((v) => !v)}
          className="text-xs text-cyan-400 hover:underline"
        >
          {showRaw ? "Hide" : "Show"} Parsed Raw Headers ({headers.raw_headers.length})
        </button>
        {showRaw && (
          <div className="mt-2 max-h-64 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] space-y-1">
            {headers.raw_headers.map((h, i) => (
              <div key={i}>
                <span className="text-cyan-400">{h.name}:</span>{" "}
                <span className="text-slate-300 break-all">{h.value}</span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
