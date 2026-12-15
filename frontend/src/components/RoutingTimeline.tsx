import { useState } from "react";
import type { HeaderForensicsResult } from "../types";

interface Props {
  headers: HeaderForensicsResult;
}

export function RoutingTimeline({ headers }: Props) {
  const [showRaw, setShowRaw] = useState(false);

  const authBadge = (status: string) => {
    if (status === "pass") return "border-emerald-500/35 bg-emerald-950/25 text-emerald-300";
    if (status === "missing" || status === "none") return "border-neutral-800 bg-[#111111] text-neutral-400";
    return "border-rose-500/35 bg-rose-950/25 text-rose-300";
  };

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="rounded-md border border-neutral-800 bg-[#0a0a0a] p-4 space-y-3">
          <h3 className="font-mono text-[0.8125rem] font-semibold uppercase tracking-[0.14em] text-white">
            Identity &amp; Domain Alignment Matrix
          </h3>
          <dl className="grid grid-cols-3 gap-2 text-xs">
            <dt className="text-neutral-500">Subject</dt>
            <dd className="col-span-2 text-neutral-100 break-words">{headers.subject || "(none)"}</dd>
            <dt className="text-neutral-500">From</dt>
            <dd className="col-span-2 font-mono text-neutral-200 break-all">
              {headers.from_display ? `${headers.from_display} ` : ""}&lt;{headers.from_address || "missing"}&gt;
            </dd>
            <dt className="text-neutral-500">Return-Path</dt>
            <dd className="col-span-2 font-mono text-neutral-300 break-all">
              {headers.return_path_address || "(missing)"}{" "}
              {!headers.alignment.from_vs_return_path && (
                <span className="ml-1 rounded-[3px] bg-rose-500/20 px-1.5 py-0.5 text-xs text-rose-300">MISMATCH</span>
              )}
            </dd>
            <dt className="text-neutral-500">Reply-To</dt>
            <dd className="col-span-2 font-mono text-neutral-300 break-all">
              {headers.reply_to_address || "(same as From)"}{" "}
              {!headers.alignment.from_vs_reply_to && (
                <span className="ml-1 rounded-[3px] bg-rose-500/20 px-1.5 py-0.5 text-xs text-rose-300">MISMATCH</span>
              )}
            </dd>
            <dt className="text-neutral-500">Message-ID</dt>
            <dd className="col-span-2 font-mono text-neutral-400 break-all">
              {headers.message_id || "(missing)"}{" "}
              {!headers.alignment.from_vs_message_id && (
                <span className="ml-1 rounded-[3px] bg-amber-500/20 px-1.5 py-0.5 text-xs text-amber-300">DOMAIN DIFF</span>
              )}
            </dd>
          </dl>
        </div>

        <div className="rounded-md border border-neutral-800 bg-[#0a0a0a] p-4 space-y-3">
          <h3 className="font-mono text-[0.8125rem] font-semibold uppercase tracking-[0.14em] text-white">
            Auth Header Claims (Unverified Static)
          </h3>
          <div className="grid grid-cols-2 gap-2">
            {headers.auth_results.map((ar) => (
              <div key={ar.mechanism} className={`rounded-[4px] border p-2.5 ${authBadge(ar.status)}`}>
                <div className="flex items-center justify-between text-xs font-semibold">
                  <span>{ar.mechanism}</span>
                  <span className="uppercase">{ar.status}</span>
                </div>
                <div className="mt-1 text-xs opacity-80 truncate" title={ar.detail}>
                  {ar.detail}
                </div>
              </div>
            ))}
          </div>
          <p className="text-[0.8125rem] text-neutral-500">
            Recorded from upstream <code className="text-neutral-300">Authentication-Results</code> /{" "}
            <code className="text-neutral-300">Received-SPF</code> headers; distinct from live cryptographic checks.
          </p>
        </div>
      </div>

      <div className="rounded-md border border-neutral-800 bg-[#0a0a0a] p-4 space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="font-mono text-[0.8125rem] font-semibold uppercase tracking-[0.14em] text-white">
            Chronological Received: Routing Timeline
          </h3>
          <span className="text-[0.8125rem] text-neutral-400">{headers.geo_identity_notice}</span>
        </div>
        {headers.received_hops.length === 0 ? (
          <p className="text-xs text-neutral-500">No Received: transport hops present in this input.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-neutral-500 border-b border-neutral-800">
                <tr>
                  <th className="py-2 pr-3">Hop</th>
                  <th className="py-2 pr-3">From Host</th>
                  <th className="py-2 pr-3">By Host</th>
                  <th className="py-2 pr-3">Relay IP (Routing Metadata)</th>
                  <th className="py-2 pr-3">UTC Time</th>
                  <th className="py-2">Delay</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-neutral-900">
                {headers.received_hops.map((hop) => (
                  <tr key={hop.hop_index}>
                    <td className="py-2 pr-3 font-mono text-white">#{hop.hop_index}</td>
                    <td className="py-2 pr-3 font-mono text-neutral-300">{hop.from_host || "-"}</td>
                    <td className="py-2 pr-3 font-mono text-neutral-300">{hop.by_host || "-"}</td>
                    <td className="py-2 pr-3 font-mono text-amber-300">{hop.relay_ip || "-"}</td>
                    <td className="py-2 pr-3 font-mono text-neutral-500">{hop.timestamp_utc || "-"}</td>
                    <td className="py-2 font-mono text-neutral-500">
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
          className="text-xs text-neutral-300 hover:text-white underline underline-offset-4 cursor-pointer"
        >
          {showRaw ? "Hide" : "Show"} Parsed Raw Headers ({headers.raw_headers.length})
        </button>
        {showRaw && (
          <div className="mt-2 max-h-64 overflow-auto rounded-md border border-neutral-800 bg-[#0a0a0a] p-3.5 font-mono text-[0.8125rem] space-y-1">
            {headers.raw_headers.map((h, i) => (
              <div key={i}>
                <span className="text-white">{h.name}:</span>{" "}
                <span className="text-neutral-400 break-all">{h.value}</span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
