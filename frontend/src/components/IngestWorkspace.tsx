import { useState, type DragEvent } from "react";
import type { HistoryItem } from "../types";

interface Props {
  history: HistoryItem[];
  loading: boolean;
  onAnalyzeFile: (file: File) => void;
  onAnalyzeRaw: (rawText: string) => void;
  onLoadHistory: (id: string) => void;
}

export function IngestWorkspace({
  history,
  loading,
  onAnalyzeFile,
  onAnalyzeRaw,
  onLoadHistory,
}: Props) {
  const [rawText, setRawText] = useState("");
  const [dragging, setDragging] = useState(false);

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file) onAnalyzeFile(file);
  };

  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-sm font-semibold uppercase tracking-wider text-cyan-400">
            1. Artifact Ingest Workbench
          </h2>
          <p className="text-xs text-slate-400">
            Drop or upload any real <code className="text-cyan-300">.eml</code> file (&le; 10 MB), or paste raw RFC-5322 email headers/body for live static forensics.
          </p>
        </div>
        <label className="cursor-pointer rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-300 hover:bg-cyan-500/20">
          Upload .eml File
          <input
            type="file"
            accept=".eml,.txt,message/rfc822"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) onAnalyzeFile(f);
            }}
          />
        </label>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={handleDrop}
          className={`lg:col-span-8 rounded-lg border p-3 transition ${
            dragging ? "border-cyan-400 bg-cyan-950/30" : "border-slate-800 bg-slate-950/70"
          }`}
        >
          <textarea
            value={rawText}
            onChange={(e) => setRawText(e.target.value)}
            rows={7}
            placeholder="Paste raw RFC-5322 email source (headers + MIME/body) or message text here, or drop a .eml file onto this panel..."
            className="w-full resize-y bg-transparent text-xs font-mono text-slate-200 placeholder:text-slate-500 focus:outline-none"
          />
          <div className="mt-2 flex flex-wrap items-center justify-between gap-2">
            <span className="text-[11px] text-slate-500">
              Zero-Click Static Sandbox • No Outbound Link Fetches • Max 10 MB
            </span>
            <div className="flex gap-2">
              {rawText && (
                <button
                  type="button"
                  onClick={() => setRawText("")}
                  className="rounded-lg border border-slate-700 px-2.5 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
                >
                  Clear
                </button>
              )}
              <button
                type="button"
                disabled={loading || !rawText.trim()}
                onClick={() => onAnalyzeRaw(rawText)}
                className="rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-40"
              >
                {loading ? "Analyzing..." : "Run Forensic Probe"}
              </button>
            </div>
          </div>
        </div>

        <div className="lg:col-span-4 rounded-lg border border-slate-800 bg-slate-950/60 p-3 flex flex-col">
          <div className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-2">
            Recent Investigations
          </div>
          {history.length === 0 ? (
            <p className="text-xs text-slate-500 my-auto">
              No investigations recorded yet in this session or Supabase store. Upload an <code>.eml</code> or paste email text to begin.
            </p>
          ) : (
            <div className="space-y-1.5 max-h-44 overflow-auto pr-1">
              {history.map((h) => (
                <button
                  key={h.id}
                  type="button"
                  onClick={() => onLoadHistory(h.id)}
                  className="w-full text-left rounded border border-slate-800 bg-slate-900/70 p-2 hover:border-cyan-500/50 transition"
                >
                  <div className="flex items-center justify-between text-[11px]">
                    <span className="font-mono text-cyan-300">{h.id}</span>
                    <span className="font-mono text-slate-200">{h.risk_score}/100 ({h.confidence})</span>
                  </div>
                  <div className="text-xs text-slate-200 truncate mt-0.5">
                    {h.subject || h.sender || `(${h.input_mode})`}
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
