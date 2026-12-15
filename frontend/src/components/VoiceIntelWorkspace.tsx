import { useEffect, useRef, useState, type DragEvent } from "react";
import {
  analyzeVoiceAudio,
  downloadVoicePdfReport,
} from "../lib/api";
import type { VoiceAnalysisReport, VoiceRiskCategory } from "../types";
import { PieChart } from "./PieChart";

const ALLOWED_EXTS = [".wav", ".mp3", ".m4a", ".aac", ".ogg", ".flac", ".webm", ".opus"];
const MAX_AUDIO_BYTES = 25 * 1024 * 1024;

function severityTheme(cat: VoiceRiskCategory) {
  if (cat === "HIGH") {
    return {
      label: "Likely Fake",
      summary: "This recording sounds AI-generated or edited.",
      stroke: "#f43f5e",
      text: "text-rose-400",
      borderTop: "border-t-rose-500 border-rose-500/40",
      badge: "bg-rose-500 text-white border-rose-500",
    };
  }
  if (cat === "MEDIUM") {
    return {
      label: "Be Careful",
      summary: "This recording has some unusual signs.",
      stroke: "#f59e0b",
      text: "text-amber-300",
      borderTop: "border-t-amber-400 border-amber-500/35",
      badge: "bg-amber-400 text-black border-amber-400",
    };
  }
  return {
    label: "Likely Real",
    summary: "This recording sounds natural and genuine.",
    stroke: "#10b981",
    text: "text-emerald-400",
    borderTop: "border-t-emerald-400 border-emerald-500/30",
    badge: "bg-emerald-500 text-black border-emerald-500",
  };
}

function formatBytes(bytes: number): string {
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${Math.max(1, Math.round(bytes / 1024))} KB`;
}

function WaveformChart({
  peaks,
  category,
  progressRatio,
}: {
  peaks: number[];
  category: VoiceRiskCategory;
  progressRatio: number;
}) {
  const theme = severityTheme(category);
  const bars = peaks.length ? peaks : Array.from({ length: 60 }, () => 0.12);
  return (
    <div className="rounded-md border border-neutral-800 bg-[#0a0a0a] p-4 space-y-2">
      <div className="text-xs font-medium text-neutral-400">Audio Waveform</div>
      <div className="flex h-20 items-center gap-[2px] overflow-hidden rounded bg-[#070707] px-2 py-2 border border-neutral-900">
        {bars.map((peak, idx) => {
          const pct = Math.max(8, Math.round(peak * 100));
          const played = idx / bars.length <= progressRatio && progressRatio > 0;
          return (
            <div
              key={idx}
              style={{
                height: `${pct}%`,
                backgroundColor: played || peak > 0.72 ? theme.stroke : "#525252",
                opacity: played ? 1 : peak > 0.72 ? 0.85 : 0.65,
              }}
              className="flex-1 rounded-[1px]"
            />
          );
        })}
      </div>
    </div>
  );
}

export function VoiceIntelWorkspace({ embedded = false }: { embedded?: boolean }) {
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [previewDuration, setPreviewDuration] = useState<number | null>(null);
  const [playbackRatio, setPlaybackRatio] = useState(0);
  const [dragging, setDragging] = useState(false);
  const [uploadPct, setUploadPct] = useState(0);
  const [analyzing, setAnalyzing] = useState(false);
  const [downloadingPdf, setDownloadingPdf] = useState(false);
  const [showMoreInfo, setShowMoreInfo] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<VoiceAnalysisReport | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const uploadSectionRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    return () => {
      if (previewUrl) URL.revokeObjectURL(previewUrl);
    };
  }, [previewUrl]);

  const validateAndStageFile = (file: File | undefined) => {
    if (!file) return;
    setError(null);
    const lower = file.name.toLowerCase();
    if (!ALLOWED_EXTS.some((ext) => lower.endsWith(ext))) {
      setError(`Unsupported file type. Use: ${ALLOWED_EXTS.join(", ")}`);
      return;
    }
    if (file.size <= 0) {
      setError("Selected audio file is empty.");
      return;
    }
    if (file.size > MAX_AUDIO_BYTES) {
      setError("Audio file exceeds the 25 MB limit.");
      return;
    }
    if (previewUrl) URL.revokeObjectURL(previewUrl);
    setSelectedFile(file);
    setPreviewDuration(null);
    setPlaybackRatio(0);
    setPreviewUrl(URL.createObjectURL(file));
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragging(false);
    validateAndStageFile(e.dataTransfer.files?.[0]);
  };

  const handleAnalyze = async () => {
    if (!selectedFile) return;
    if (previewDuration !== null && (previewDuration < 0.25 || previewDuration > 180)) {
      setError(`Audio length (${previewDuration.toFixed(1)}s) must be between 0.25s and 180s.`);
      return;
    }
    setAnalyzing(true);
    setUploadPct(0);
    setError(null);
    setShowMoreInfo(false);
    try {
      setReport(await analyzeVoiceAudio(selectedFile, (pct) => setUploadPct(pct)));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Audio check failed.");
    } finally {
      setAnalyzing(false);
    }
  };

  const handleReset = () => {
    if (previewUrl) URL.revokeObjectURL(previewUrl);
    setSelectedFile(null);
    setPreviewUrl(null);
    setPreviewDuration(null);
    setPlaybackRatio(0);
    setUploadPct(0);
    setShowMoreInfo(false);
    setError(null);
    setReport(null);
    uploadSectionRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
  };

  const handleDownloadPdf = async () => {
    if (!report) return;
    setDownloadingPdf(true);
    setError(null);
    try {
      await downloadVoicePdfReport(report);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to download PDF.");
    } finally {
      setDownloadingPdf(false);
    }
  };

  const theme = report ? severityTheme(report.risk_category) : null;
  const fakePct = report ? Math.round(report.fake_probability * 100) : 0;
  const realPct = report ? Math.round(report.real_probability * 100) : 0;

  return (
    <main className={embedded ? "space-y-6 rounded-lg bg-[#0a0a0a] p-5 border border-neutral-800 text-neutral-100" : "mx-auto max-w-4xl px-6 py-10 space-y-6"}>
      <div className="space-y-1 border-b border-neutral-900 pb-4">
        <div className="font-mono text-xs uppercase tracking-[0.16em] text-neutral-500">
          Merlin-AI &bull; Audio Check
        </div>
        <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-white">
          Audio Check
        </h1>
      </div>

      {error && (
        <div className="rounded-md border border-rose-500/40 bg-rose-950/30 px-4 py-3 text-sm text-rose-200">
          {error}
        </div>
      )}

      {/* Simple Upload Box */}
      <section ref={uploadSectionRef} className="rounded-lg border border-neutral-800 bg-[#111111] p-6 space-y-5">
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={handleDrop}
          onClick={() => fileInputRef.current?.click()}
          className={`cursor-pointer rounded-md border border-dashed p-8 text-center transition space-y-3 ${
            dragging ? "border-white bg-neutral-900" : "border-neutral-700 bg-[#0a0a0a] hover:border-neutral-400"
          }`}
        >
          <input
            ref={fileInputRef}
            type="file"
            accept="audio/*,.wav,.mp3,.m4a,.aac,.ogg,.flac,.webm,.opus"
            className="hidden"
            onChange={(e) => {
              validateAndStageFile(e.target.files?.[0]);
              e.currentTarget.value = "";
            }}
          />
          <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-md border border-neutral-700 bg-neutral-900 text-white">
            <svg className="h-5 w-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75">
              <path d="M12 3a3 3 0 00-3 3v6a3 3 0 006 0V6a3 3 0 00-3-3z" />
              <path d="M19 10v2a7 7 0 01-14 0v-2M12 19v3m-4 0h8" strokeLinecap="round" />
            </svg>
          </div>
          <div className="space-y-1">
            <p className="text-sm font-semibold text-white">
              {dragging ? "Release to add audio" : "Drop an audio file here or click to browse"}
            </p>
            <p className="text-xs text-neutral-400">
              .wav, .mp3, .m4a, .ogg, .flac, .webm &bull; Max 25 MB / 3 min
            </p>
          </div>
        </div>

        {selectedFile && previewUrl && (
          <div className="rounded-md border border-neutral-800 bg-[#0a0a0a] p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="min-w-0">
                <div className="font-mono font-semibold text-white truncate max-w-[320px]">{selectedFile.name}</div>
                <div className="text-neutral-400">
                  {formatBytes(selectedFile.size)}
                  {previewDuration !== null ? ` • ${previewDuration.toFixed(1)}s` : ""}
                </div>
              </div>
              <button
                type="button"
                onClick={handleReset}
                className="rounded-[4px] border border-neutral-700 px-3 py-1 text-xs text-neutral-300 hover:text-white cursor-pointer"
              >
                Clear
              </button>
            </div>
            <audio
              controls
              src={previewUrl}
              onLoadedMetadata={(e) => setPreviewDuration(e.currentTarget.duration)}
              onTimeUpdate={(e) => {
                const dur = e.currentTarget.duration;
                if (dur > 0) setPlaybackRatio(e.currentTarget.currentTime / dur);
              }}
              onEnded={() => setPlaybackRatio(0)}
              className="w-full h-9"
            />
          </div>
        )}

        {analyzing && (
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-xs text-neutral-400">
              <span>{uploadPct < 100 ? "Uploading audio..." : "Checking voice recording..."}</span>
              <span>{uploadPct}%</span>
            </div>
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-neutral-900">
              <div className="h-full bg-white transition-all duration-200" style={{ width: `${Math.max(8, uploadPct)}%` }} />
            </div>
          </div>
        )}

        <div className="flex flex-wrap items-center justify-end gap-2">
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="rounded-[5px] border border-neutral-700 px-4 py-2 text-xs font-medium text-neutral-200 hover:border-white hover:text-white transition cursor-pointer"
          >
            Choose File
          </button>
          <button
            type="button"
            disabled={!selectedFile || analyzing}
            onClick={handleAnalyze}
            className="rounded-[5px] bg-white px-5 py-2 text-xs font-semibold text-black hover:bg-neutral-200 disabled:opacity-40 transition cursor-pointer"
          >
            {analyzing ? "Checking..." : "Check Audio"}
          </button>
        </div>
      </section>

      {/* Simple Result Card */}
      {report && theme && (
        <section className={`rounded-lg border border-t-4 ${theme.borderTop} bg-[#111111] p-6 space-y-5`}>
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="space-y-2 min-w-0 max-w-xl">
              <div className="flex flex-wrap items-center gap-2.5 text-xs">
                <span className={`rounded-[4px] border px-2.5 py-1 font-bold uppercase tracking-wider ${theme.badge}`}>
                  {theme.label}
                </span>
                <span className="text-neutral-400 truncate max-w-[280px]">{report.filename}</span>
              </div>
              <h2 className="text-2xl font-bold tracking-tight text-white">{theme.label}</h2>
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <button
                type="button"
                disabled={downloadingPdf}
                onClick={handleDownloadPdf}
                className="rounded-[5px] bg-white px-4 py-2 text-xs font-semibold text-black hover:bg-neutral-200 disabled:opacity-50 cursor-pointer"
              >
                {downloadingPdf ? "Building PDF..." : "Download PDF"}
              </button>
              <button
                type="button"
                onClick={() => setShowMoreInfo((v) => !v)}
                className="rounded-[5px] border border-neutral-600 bg-[#0a0a0a] px-4 py-2 text-xs font-medium text-neutral-100 hover:border-white hover:text-white cursor-pointer"
              >
                {showMoreInfo ? "Hide Info" : "More Info"}
              </button>
              <button
                type="button"
                onClick={handleReset}
                className="rounded-[5px] border border-neutral-800 px-3 py-2 text-xs text-neutral-400 hover:text-white cursor-pointer"
              >
                Check Another
              </button>
            </div>
          </div>

          {/* Pie Chart */}
          <div className="rounded-md border border-neutral-800 bg-[#0a0a0a] p-5 flex justify-center sm:justify-start">
            <PieChart
              centerValue={fakePct >= realPct ? `${fakePct}%` : `${realPct}%`}
              centerLabel={fakePct >= realPct ? "Fake" : "Real"}
              slices={[
                { label: "Fake", value: fakePct, color: "#f43f5e" },
                { label: "Real", value: realPct, color: "#10b981" },
              ]}
            />
          </div>

          {/* Important extra info only when user clicks More Info */}
          {showMoreInfo && (
            <div className="space-y-4 border-t border-neutral-800 pt-5">
              <WaveformChart peaks={report.waveform_peaks} category={report.risk_category} progressRatio={playbackRatio} />

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
                <div className="rounded-md border border-neutral-800 bg-[#0a0a0a] p-3">
                  <div className="text-neutral-400">Length</div>
                  <div className="mt-0.5 font-semibold text-white">{report.duration_seconds}s</div>
                </div>
                <div className="rounded-md border border-neutral-800 bg-[#0a0a0a] p-3">
                  <div className="text-neutral-400">Format</div>
                  <div className="mt-0.5 font-semibold text-white uppercase">{report.detected_format}</div>
                </div>
                <div className="rounded-md border border-neutral-800 bg-[#0a0a0a] p-3">
                  <div className="text-neutral-400">File Size</div>
                  <div className="mt-0.5 font-semibold text-white">{formatBytes(report.file_size_bytes)}</div>
                </div>
                <div className="rounded-md border border-neutral-800 bg-[#0a0a0a] p-3">
                  <div className="text-neutral-400">Confidence</div>
                  <div className="mt-0.5 font-semibold text-white">{report.analysis_confidence}</div>
                </div>
              </div>

              {report.evidence.length > 0 && (
                <div className="space-y-2">
                  <h3 className="text-sm font-bold text-white">Key Findings</h3>
                  <div className="space-y-2">
                    {report.evidence.map((ev) => (
                      <div key={ev.id} className="rounded-md border border-neutral-800 bg-[#0a0a0a] p-3.5 space-y-1 text-xs">
                        <div className="font-semibold text-white">{ev.title}</div>
                        <p className="text-neutral-300 leading-relaxed">{ev.detail}</p>
                      </div>
                    ))}
                  </div>
                </div>
              )}

            </div>
          )}
        </section>
      )}
    </main>
  );
}
