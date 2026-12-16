import { useEffect, useRef, useState, type DragEvent } from "react";
import type { HistoryItem } from "../types";

interface Props {
  history: HistoryItem[];
  activeInvestigationId?: string | null;
  showHistory?: boolean;
  loading: boolean;
  deletingId?: string | null;
  onAnalyzeFile: (file: File) => void;
  onAnalyzeRaw: (rawText: string) => void;
  onLoadHistory: (id: string) => void;
  onDeleteHistory: (id: string) => void;
}

export function IngestWorkspace({
  history,
  activeInvestigationId,
  showHistory = true,
  loading,
  deletingId,
  onAnalyzeFile,
  onAnalyzeRaw,
  onLoadHistory,
  onDeleteHistory,
}: Props) {
  const [rawText, setRawText] = useState("");
  const [dragging, setDragging] = useState(false);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    const loadDraft = () => {
      try {
        const draft = sessionStorage.getItem("merlin_ext_draft");
        if (draft) {
          setRawText(draft);
          sessionStorage.removeItem("merlin_ext_draft");
        }
      } catch {
        // Ignore storage failures
      }
    };
    loadDraft();
    window.addEventListener("merlin-ext-draft", loadDraft);
    return () => window.removeEventListener("merlin-ext-draft", loadDraft);
  }, []);

  const handleFilePicked = (file: File | undefined) => {
    if (!file) return;
    setSelectedFile(file);
    onAnalyzeFile(file);
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragging(false);
    handleFilePicked(e.dataTransfer.files?.[0]);
  };

  return (
    <div id="scanner" className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Separate Section 01: Upload .eml Files */}
        <section
          id="upload-eml"
          className="scroll-mt-20 rounded-md border border-neutral-800 bg-[#111111] p-6 flex flex-col justify-between gap-5"
        >
          <div className="space-y-1.5">
            <div className="font-mono text-[0.8125rem] uppercase tracking-[0.18em] text-neutral-500">
              Section 01 &bull; File Upload
            </div>
            <h2 className="text-xl font-bold tracking-tight text-white">
              Upload <span className="font-mono text-neutral-300">.eml</span> Files
            </h2>
            <p className="text-xs leading-relaxed text-neutral-400">
              Drop or select a saved email file for full SMTP header, SPF/DKIM/DMARC alignment, link,
              and attachment inspection.
            </p>
          </div>

          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={handleDrop}
            onClick={() => fileInputRef.current?.click()}
            className={`cursor-pointer rounded-md border border-dashed p-8 text-center transition space-y-3 ${dragging
              ? "border-white bg-neutral-900"
              : "border-neutral-700 bg-[#0a0a0a] hover:border-neutral-400"
              }`}
          >
            <input
              ref={fileInputRef}
              type="file"
              accept=".eml,.txt,message/rfc822"
              className="hidden"
              onChange={(e) => {
                handleFilePicked(e.target.files?.[0]);
                e.currentTarget.value = "";
              }}
            />

            <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-md border border-neutral-700 bg-neutral-900 text-white">
              <svg className="h-5 w-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75">
                <path d="M12 16V4m0 0l-4 4m4-4l4 4" strokeLinecap="round" strokeLinejoin="round" />
                <path d="M4 16v2a2 2 0 002 2h12a2 2 0 002-2v-2" strokeLinecap="round" />
              </svg>
            </div>

            <div className="space-y-1">
              <p className="text-sm font-semibold text-white">
                {dragging ? "Release to scan file" : "Drag & drop your .eml file here"}
              </p>
              <p className="text-[0.8125rem] text-neutral-500">
                Supports <code className="text-neutral-300">.eml</code>,{" "}
                <code className="text-neutral-300">.txt</code>, or{" "}
                <code className="text-neutral-300">message/rfc822</code> &bull; Max 10 MB
              </p>
            </div>

            {selectedFile && (
              <div className="inline-flex items-center gap-2 rounded-[4px] border border-neutral-700 bg-neutral-900 px-3 py-1 text-[0.8125rem] font-mono text-neutral-200">
                <span className="truncate max-w-[220px]">{selectedFile.name}</span>
                <span className="text-neutral-500">
                  ({Math.max(1, Math.round(selectedFile.size / 1024))} KB)
                </span>
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <span className="text-[0.8125rem] text-neutral-500">
              Zero-Click Static Sandbox &bull; No outbound fetches
            </span>
            <button
              type="button"
              disabled={loading}
              onClick={() => fileInputRef.current?.click()}
              className="rounded-[4px] bg-white px-5 py-2.5 text-xs font-semibold text-black hover:bg-neutral-200 disabled:opacity-40 transition cursor-pointer"
            >
              {loading ? "Scanning..." : "Choose .eml File"}
            </button>
          </div>
        </section>

        {/* Separate Section 02: Mail Text Box */}
        <section
          id="paste-email"
          className="scroll-mt-20 rounded-md border border-neutral-800 bg-[#111111] p-6 flex flex-col justify-between gap-5"
        >
          <div className="space-y-1.5">
            <div className="font-mono text-[0.8125rem] uppercase tracking-[0.18em] text-neutral-500">
              Section 02 &bull; Direct Input
            </div>
            <h2 className="text-xl font-bold tracking-tight text-white">
              Mail Text Box
            </h2>
            <p className="text-xs leading-relaxed text-neutral-400">
              Paste raw RFC-5322 email source (headers + body) or plain email message text for instant
              DistilBERT and forensic analysis.
            </p>
          </div>

          <div className="rounded-md border border-neutral-800 bg-[#0a0a0a] focus-within:border-neutral-500 transition">
            <textarea
              value={rawText}
              onChange={(e) => setRawText(e.target.value)}
              rows={8}
              placeholder="Paste email headers & body or plain message text here..."
              className="w-full resize-y bg-transparent p-3.5 text-xs leading-relaxed font-mono text-neutral-200 placeholder:text-neutral-600 focus:outline-none"
            />
            <div className="flex items-center justify-between border-t border-neutral-900 px-3.5 py-2 text-[0.8125rem] text-neutral-500 font-mono">
              <span>{rawText.length.toLocaleString()} chars</span>
              <span>Max 10 MB</span>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <span className="text-[0.8125rem] text-neutral-500">
              Raw text without SMTP headers lowers sender confidence
            </span>
            <div className="flex items-center gap-2">
              {rawText && (
                <button
                  type="button"
                  onClick={() => setRawText("")}
                  className="rounded-[4px] border border-neutral-700 bg-transparent px-4 py-2.5 text-xs font-medium text-neutral-300 hover:border-neutral-400 hover:text-white transition cursor-pointer"
                >
                  Clear
                </button>
              )}
              <button
                type="button"
                disabled={loading || !rawText.trim()}
                onClick={() => onAnalyzeRaw(rawText)}
                className="rounded-[4px] bg-white px-5 py-2.5 text-xs font-semibold text-black hover:bg-neutral-200 disabled:opacity-40 transition cursor-pointer"
              >
                {loading ? "Analyzing..." : "Run Forensic Probe →"}
              </button>
            </div>
          </div>
        </section>
      </div>

      {/* Section 03: Recent Investigations */}
      {showHistory && (
        <section
          id="history"
          className="scroll-mt-20 rounded-md border border-neutral-800 bg-[#111111] p-5 space-y-3"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="font-mono text-[0.8125rem] uppercase tracking-[0.18em] text-neutral-500">
                Section 03 &bull; Audit Log
              </div>
              <h3 className="text-sm font-semibold text-white">Recent Investigations</h3>
            </div>
            <span className="font-mono text-[0.8125rem] text-neutral-500">
              {history.length} saved
            </span>
          </div>

          {history.length === 0 ? (
            <p className="text-xs text-neutral-500 py-2">
              No investigations recorded yet. Upload an <code className="text-neutral-300">.eml</code>{" "}
              file or paste email text above to run your first scan.
            </p>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
              {history.map((h) => {
                const scoreCls =
                  h.risk_score >= 60
                    ? "text-rose-400"
                    : h.risk_score >= 25
                      ? "text-amber-300"
                      : "text-emerald-400";
                const isSelected = activeInvestigationId === h.id;
                const isConfirming = confirmDeleteId === h.id;
                const isDeleting = deletingId === h.id;
                return (
                  <div
                    key={h.id}
                    className={`rounded-[4px] border p-3 transition flex flex-col justify-between gap-2.5 ${isSelected
                      ? "border-white/60 bg-[#161616]"
                      : "border-neutral-800 bg-[#0a0a0a] hover:border-neutral-600"
                      }`}
                  >
                    <button
                      type="button"
                      onClick={() => onLoadHistory(h.id)}
                      className="w-full text-left cursor-pointer"
                    >
                      <div className="flex items-center justify-between text-[0.8125rem] font-mono">
                        <span className="text-neutral-400">{h.id}</span>
                        <span className={`font-semibold ${scoreCls}`}>{h.risk_score}/100</span>
                      </div>
                      <div className="mt-1 text-xs font-medium text-neutral-100 truncate">
                        {h.subject || h.sender || `(${h.input_mode})`}
                      </div>
                      <div className="mt-0.5 text-xs text-neutral-500">
                        {h.input_mode === "eml" ? ".eml Upload" : "Mail Text"} &bull; Confidence: {h.confidence}
                      </div>
                    </button>

                    <div className="flex items-center justify-end gap-1.5 border-t border-neutral-900 pt-2 text-[0.8125rem]">
                      {isConfirming ? (
                        <>
                          <button
                            type="button"
                            onClick={() => setConfirmDeleteId(null)}
                            className="rounded-[3px] border border-neutral-700 px-2 py-0.5 text-neutral-300 hover:text-white cursor-pointer"
                          >
                            Cancel
                          </button>
                          <button
                            type="button"
                            disabled={isDeleting}
                            onClick={() => {
                              setConfirmDeleteId(null);
                              onDeleteHistory(h.id);
                            }}
                            className="rounded-[3px] border border-rose-500/50 bg-rose-950/50 px-2 py-0.5 font-semibold text-rose-300 hover:bg-rose-900/60 disabled:opacity-50 cursor-pointer"
                          >
                            {isDeleting ? "Deleting..." : "Confirm Delete"}
                          </button>
                        </>
                      ) : (
                        <button
                          type="button"
                          disabled={isDeleting}
                          aria-label={`Delete investigation ${h.id}`}
                          onClick={() => setConfirmDeleteId(h.id)}
                          className="inline-flex items-center gap-1 rounded-[3px] border border-neutral-800 bg-[#111111] px-2 py-0.5 text-neutral-400 hover:border-rose-500/40 hover:text-rose-300 transition cursor-pointer"
                        >
                          <svg className="h-3 w-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
                            <path d="M3 6h18M8 6V4h8v2m-9 0l1 14h8l1-14" strokeLinecap="round" strokeLinejoin="round" />
                          </svg>
                          Delete
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </section>
      )}
    </div>
  );
}
