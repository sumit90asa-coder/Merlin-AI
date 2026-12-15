import { useEffect, useRef, useState, type DragEvent } from "react";
import {
  analyzeVoiceAudio,
  deleteVoiceInvestigation,
  downloadVoicePdfReport,
  fetchVoiceHistory,
  fetchVoiceInvestigation,
} from "../lib/api";
import type { VoiceAnalysisReport, VoiceHistoryItem, VoiceRiskCategory } from "../types";

const ALLOWED_EXTS = [".wav", ".mp3", ".m4a", ".aac", ".ogg", ".flac", ".webm", ".opus"];
const MAX_AUDIO_BYTES = 25 * 1024 * 1024;

function severityTheme(cat: VoiceRiskCategory) {
  if (cat === "HIGH") {
    return {
      label: "HIGH RISK",
      summary: "Strong deepfake or audio-spoofing indicators detected.",
      stroke: "#f43f5e",
      text: "text-rose-400",
      borderTop: "border-t-rose-500",
      badge: "border-rose-500/40 bg-rose-950/40 text-rose-300",
    };
  }
  if (cat === "MEDIUM") {
    return {
      label: "MEDIUM RISK",
      summary: "Some suspicious audio characteristics detected.",
      stroke: "#fbbf24",
      text: "text-amber-300",
      borderTop: "border-t-amber-400",
      badge: "border-amber-500/40 bg-amber-950/40 text-amber-300",
    };
  }
  return {
    label: "LOW RISK",
    summary: "Audio appears more consistent with genuine speech.",
    stroke: "#34d399",
    text: "text-emerald-400",
    borderTop: "border-t-emerald-400",
    badge: "border-emerald-500/40 bg-emerald-950/40 text-emerald-300",
  };
}

function formatBytes(bytes: number): string {
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${Math.max(1, Math.round(bytes / 1024))} KB`;
}

function RiskGauge({ score, category }: { score: number; category: VoiceRiskCategory }) {
  const [animatedScore, setAnimatedScore] = useState(0);
  const theme = severityTheme(category);
  const radius = 64;
  const circumference = 2 * Math.PI * radius;

  useEffect(() => {
    setAnimatedScore(0);
    const id = requestAnimationFrame(() => setAnimatedScore(score));
    return () => cancelAnimationFrame(id);
  }, [score]);

  const offset = circumference - (animatedScore / 100) * circumference;

  return (
    <div className="relative flex flex-col items-center justify-center">
      <svg className="h-44 w-44 -rotate-90" viewBox="0 0 160 160" role="img" aria-label={`Voice risk score ${score} out of 100`}>
        <circle cx="80" cy="80" r={radius} fill="none" stroke="#1f2937" strokeWidth="12" />
        <circle
          cx="80"
          cy="80"
          r={radius}
          fill="none"
          stroke={theme.stroke}
          strokeWidth="12"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          style={{ transition: "stroke-dashoffset 850ms cubic-bezier(0.22, 1, 0.36, 1)" }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
        <span className="font-mono text-[10px] uppercase tracking-[0.18em] text-neutral-500">Risk Score</span>
        <span className={`font-mono text-4xl font-extrabold tracking-tight ${theme.text}`}>{score}</span>
        <span className="font-mono text-[11px] text-neutral-500">/ 100</span>
      </div>
    </div>
  );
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
    <div className="rounded-md border border-neutral-800 bg-[#0a0a0a] p-4 space-y-2.5">
      <div className="flex items-center justify-between text-[11px]">
        <span className="font-mono uppercase tracking-[0.14em] text-neutral-400">
          16 kHz Mono Waveform Envelope
        </span>
        <span className="font-mono text-neutral-500">{bars.length} frames</span>
      </div>
      <div className="flex h-24 items-center gap-[2px] overflow-hidden rounded bg-[#070707] px-2 py-2 border border-neutral-900">
        {bars.map((peak, idx) => {
          const pct = Math.max(6, Math.round(peak * 100));
          const played = idx / bars.length <= progressRatio && progressRatio > 0;
          return (
            <div
              key={idx}
              title={`Frame ${idx + 1}: ${(peak * 100).toFixed(0)}% peak`}
              style={{
                height: `${pct}%`,
                backgroundColor: played ? theme.stroke : peak > 0.72 ? theme.stroke : "#525252",
                opacity: played ? 1 : peak > 0.72 ? 0.85 : 0.65,
              }}
              className="flex-1 rounded-[1px] transition-colors"
            />
          );
        })}
      </div>
    </div>
  );
}

export function VoiceIntelWorkspace() {
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [previewDuration, setPreviewDuration] = useState<number | null>(null);
  const [playbackRatio, setPlaybackRatio] = useState(0);
  const [dragging, setDragging] = useState(false);
  const [uploadPct, setUploadPct] = useState(0);
  const [analyzing, setAnalyzing] = useState(false);
  const [downloadingPdf, setDownloadingPdf] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<VoiceAnalysisReport | null>(null);
  const [history, setHistory] = useState<VoiceHistoryItem[]>([]);
  const [compareReport, setCompareReport] = useState<VoiceAnalysisReport | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const audioRef = useRef<HTMLAudioElement | null>(null);
  const uploadSectionRef = useRef<HTMLElement | null>(null);

  const refreshHistory = async () => {
    try {
      setHistory(await fetchVoiceHistory());
    } catch {
      // Backend reachability is surfaced by App health banner or analyze errors
    }
  };

  useEffect(() => {
    refreshHistory();
  }, []);

  useEffect(() => {
    return () => {
      if (previewUrl) URL.revokeObjectURL(previewUrl);
    };
  }, [previewUrl]);

  const validateAndStageFile = (file: File | undefined) => {
    if (!file) return;
    setError(null);
    const lower = file.name.toLowerCase();
    const validExt = ALLOWED_EXTS.some((ext) => lower.endsWith(ext));
    if (!validExt) {
      setError(`Unsupported file type. Upload one of: ${ALLOWED_EXTS.join(", ")}`);
      return;
    }
    if (file.size <= 0) {
      setError("Selected audio file is empty.");
      return;
    }
    if (file.size > MAX_AUDIO_BYTES) {
      setError("Audio file exceeds the 25 MB safety limit.");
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
      setError(`Audio duration (${previewDuration.toFixed(1)}s) must be between 0.25s and 180s.`);
      return;
    }
    setAnalyzing(true);
    setUploadPct(0);
    setError(null);
    try {
      const res = await analyzeVoiceAudio(selectedFile, (pct) => setUploadPct(pct));
      setReport(res);
      setCompareReport(null);
      await refreshHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Voice analysis failed.");
    } finally {
      setAnalyzing(false);
    }
  };

  const handleResetForNewUpload = () => {
    if (previewUrl) URL.revokeObjectURL(previewUrl);
    setSelectedFile(null);
    setPreviewUrl(null);
    setPreviewDuration(null);
    setPlaybackRatio(0);
    setUploadPct(0);
    setError(null);
    uploadSectionRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
  };

  const handleLoadHistory = async (id: string) => {
    setError(null);
    try {
      const loaded = await fetchVoiceInvestigation(id);
      setReport(loaded);
      setCompareReport(null);
      setPlaybackRatio(0);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load voice investigation.");
    }
  };

  const handleCompareSelect = async (id: string) => {
    if (!id) {
      setCompareReport(null);
      return;
    }
    try {
      setCompareReport(await fetchVoiceInvestigation(id));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load comparison recording.");
    }
  };

  const handleDeleteHistory = async (id: string) => {
    setDeletingId(id);
    try {
      await deleteVoiceInvestigation(id);
      setHistory((prev) => prev.filter((item) => item.id !== id));
      setReport((prev) => (prev?.investigation_id === id ? null : prev));
      setCompareReport((prev) => (prev?.investigation_id === id ? null : prev));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete voice investigation.");
    } finally {
      setDeletingId(null);
    }
  };

  const handleDownloadJson = () => {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `roottrace-voice-${report.investigation_id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleDownloadPdf = async () => {
    if (!report) return;
    setDownloadingPdf(true);
    setError(null);
    try {
      await downloadVoicePdfReport(report);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to export PDF report.");
    } finally {
      setDownloadingPdf(false);
    }
  };

  const theme = report ? severityTheme(report.risk_category) : null;
  const compareOptions = report ? history.filter((h) => h.id !== report.investigation_id) : [];

  return (
    <main className="mx-auto max-w-7xl px-6 py-10 space-y-8">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-neutral-900 pb-5">
        <div className="space-y-1">
          <div className="font-mono text-[10px] uppercase tracking-[0.18em] text-neutral-500">
            ROOTTRACE &bull; Voice &amp; Audio Threat Intelligence
          </div>
          <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-white">
            Inspect suspicious voice recordings.
          </h1>
        </div>
        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-neutral-400">
          <span className="rounded-[4px] border border-neutral-800 bg-[#111111] px-2.5 py-1">
            Model: Tamarillo/voice-deepfake-guard-tiny-en
          </span>
          <span className="rounded-[4px] border border-neutral-800 bg-[#111111] px-2.5 py-1">
            ONNX INT8 &bull; 16 kHz Sandbox
          </span>
        </div>
      </div>

      {error && (
        <div className="rounded-md border border-rose-500/40 bg-rose-950/30 px-4 py-3 text-xs text-rose-200">
          {error}
        </div>
      )}

      {/* Upload + History Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <section
          ref={uploadSectionRef}
          className="lg:col-span-7 rounded-md border border-neutral-800 bg-[#111111] p-6 space-y-5"
        >
          <div className="space-y-1">
            <div className="font-mono text-[11px] uppercase tracking-[0.18em] text-neutral-500">
              Audio Ingestion &bull; DistilHuBERT INT8 ONNX
            </div>
            <h2 className="text-xl font-bold tracking-tight text-white">Upload Voice Recording</h2>
            <p className="text-xs leading-relaxed text-neutral-400">
              Drop or select a voicemail, call snippet, or voice note. Decoded strictly in-memory without shell execution.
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
                {dragging ? "Release to stage audio file" : "Drag & drop audio file or click to browse"}
              </p>
              <p className="text-[11px] text-neutral-500">
                Supports <code className="text-neutral-300">.wav</code>, <code className="text-neutral-300">.mp3</code>,{" "}
                <code className="text-neutral-300">.m4a</code>, <code className="text-neutral-300">.ogg</code>,{" "}
                <code className="text-neutral-300">.flac</code>, <code className="text-neutral-300">.webm</code> &bull; Max 25 MB / 180s
              </p>
            </div>
          </div>

          {selectedFile && previewUrl && (
            <div className="rounded-md border border-neutral-800 bg-[#0a0a0a] p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <div>
                  <div className="font-mono font-semibold text-white truncate max-w-[320px]">{selectedFile.name}</div>
                  <div className="text-[11px] text-neutral-500 font-mono">
                    {formatBytes(selectedFile.size)} &bull; {selectedFile.type || "audio/*"}
                    {previewDuration !== null ? ` • ${previewDuration.toFixed(2)}s` : ""}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={handleResetForNewUpload}
                  className="rounded-[4px] border border-neutral-700 px-2.5 py-1 text-[11px] text-neutral-300 hover:text-white cursor-pointer"
                >
                  Clear
                </button>
              </div>
              <audio
                ref={audioRef}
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
              <div className="flex items-center justify-between font-mono text-[11px] text-neutral-400">
                <span>{uploadPct < 100 ? "Uploading audio payload..." : "Running Tamarillo INT8 ONNX inference..."}</span>
                <span>{uploadPct}%</span>
              </div>
              <div className="h-1.5 w-full overflow-hidden rounded-full bg-neutral-900">
                <div
                  className="h-full bg-white transition-all duration-200"
                  style={{ width: `${Math.max(6, uploadPct)}%` }}
                />
              </div>
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-3">
            <span className="text-[11px] text-neutral-500">
              In-Memory Sandbox &bull; SHA-256 Fingerprinted
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="rounded-[4px] border border-neutral-700 px-4 py-2.5 text-xs font-medium text-neutral-200 hover:border-white hover:text-white transition cursor-pointer"
              >
                Browse File
              </button>
              <button
                type="button"
                disabled={!selectedFile || analyzing}
                onClick={handleAnalyze}
                className="rounded-[4px] bg-white px-5 py-2.5 text-xs font-semibold text-black hover:bg-neutral-200 disabled:opacity-40 transition cursor-pointer"
              >
                {analyzing ? "Analyzing Audio..." : "Analyze Audio"}
              </button>
            </div>
          </div>
        </section>

        {/* Analysis History Panel */}
        <section className="lg:col-span-5 rounded-md border border-neutral-800 bg-[#111111] p-6 flex flex-col justify-between gap-4">
          <div className="space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <div className="font-mono text-[11px] uppercase tracking-[0.18em] text-neutral-500">
                  Audit Log
                </div>
                <h2 className="text-lg font-bold text-white">Voice Analysis History</h2>
              </div>
              <span className="font-mono text-[11px] text-neutral-500">{history.length} saved</span>
            </div>

            {history.length === 0 ? (
              <p className="text-xs text-neutral-500 py-6">
                No audio recordings analyzed yet. Upload a clip on the left to inspect its deepfake risk score.
              </p>
            ) : (
              <div className="space-y-2 max-h-[320px] overflow-y-auto pr-1">
                {history.map((item) => {
                  const t = severityTheme(item.risk_category);
                  const active = report?.investigation_id === item.id;
                  return (
                    <div
                      key={item.id}
                      className={`rounded-[4px] border p-3 flex items-center justify-between gap-2 transition ${
                        active ? "border-white/60 bg-[#161616]" : "border-neutral-800 bg-[#0a0a0a] hover:border-neutral-600"
                      }`}
                    >
                      <button
                        type="button"
                        onClick={() => handleLoadHistory(item.id)}
                        className="flex-1 text-left min-w-0 cursor-pointer"
                      >
                        <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
                          <span className="text-neutral-400 truncate">{item.filename}</span>
                          <span className={`font-bold shrink-0 ${t.text}`}>{item.risk_score}/100</span>
                        </div>
                        <div className="mt-1 flex items-center gap-2 text-[10px] text-neutral-500 font-mono">
                          <span>{item.classification}</span>
                          <span>&bull;</span>
                          <span>{item.duration_seconds}s</span>
                          <span>&bull;</span>
                          <span>{new Date(item.analyzed_at).toLocaleString()}</span>
                        </div>
                      </button>
                      <button
                        type="button"
                        disabled={deletingId === item.id}
                        onClick={() => handleDeleteHistory(item.id)}
                        aria-label={`Delete ${item.id}`}
                        className="rounded-[3px] border border-neutral-800 px-2 py-1 text-[10px] text-neutral-400 hover:border-rose-500/40 hover:text-rose-300 cursor-pointer"
                      >
                        {deletingId === item.id ? "..." : "Del"}
                      </button>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          <div className="rounded-[4px] border border-neutral-800 bg-[#0a0a0a] p-3 text-[11px] text-neutral-400 leading-relaxed">
            <strong className="text-neutral-200">Severity Scale:</strong>{" "}
            <span className="text-emerald-400">0–30 LOW</span> &bull;{" "}
            <span className="text-amber-300">31–60 MEDIUM</span> &bull;{" "}
            <span className="text-rose-400">61–100 HIGH</span>
          </div>
        </section>
      </div>

      {/* Investigation Results Dashboard */}
      {report && theme && (
        <section className={`rounded-md border border-neutral-800 border-t-2 ${theme.borderTop} bg-[#111111] p-6 space-y-6`}>
          <div className="flex flex-wrap items-start justify-between gap-4 border-b border-neutral-900 pb-5">
            <div className="space-y-1.5">
              <div className="flex flex-wrap items-center gap-2">
                <span className={`rounded-[4px] border px-2.5 py-0.5 font-mono text-[11px] font-bold ${theme.badge}`}>
                  {theme.label}
                </span>
                <span className="rounded-[4px] border border-neutral-700 bg-[#0a0a0a] px-2.5 py-0.5 font-mono text-[11px] text-white">
                  {report.classification}
                </span>
                <span className="rounded-[4px] border border-neutral-800 bg-[#0a0a0a] px-2.5 py-0.5 font-mono text-[11px] text-neutral-300">
                  Reliability: {report.analysis_confidence}
                </span>
              </div>
              <h2 className="text-2xl font-bold tracking-tight text-white">{theme.summary}</h2>
              <p className="text-xs text-neutral-400 font-mono">
                {report.investigation_id} &bull; {report.filename} &bull; {report.inference_backend} &bull; {report.processing_time_ms} ms
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={handleResetForNewUpload}
                className="rounded-[4px] border border-neutral-700 bg-[#0a0a0a] px-3.5 py-2 text-xs font-medium text-neutral-200 hover:border-white hover:text-white cursor-pointer"
              >
                Upload Another
              </button>
              <button
                type="button"
                onClick={handleDownloadJson}
                className="rounded-[4px] border border-neutral-700 bg-[#0a0a0a] px-3.5 py-2 text-xs font-medium text-neutral-200 hover:border-white hover:text-white cursor-pointer"
              >
                Export JSON
              </button>
              <button
                type="button"
                disabled={downloadingPdf}
                onClick={handleDownloadPdf}
                className="rounded-[4px] bg-white px-4 py-2 text-xs font-semibold text-black hover:bg-neutral-200 disabled:opacity-50 cursor-pointer"
              >
                {downloadingPdf ? "Building PDF..." : "Download PDF"}
              </button>
            </div>
          </div>

          {/* Gauge + Probabilities + Score Explanation */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-center">
            <div className="lg:col-span-3 flex flex-col items-center justify-center rounded-md border border-neutral-800 bg-[#0a0a0a] p-5">
              <RiskGauge score={report.risk_score} category={report.risk_category} />
            </div>

            <div className="lg:col-span-5 rounded-md border border-neutral-800 bg-[#0a0a0a] p-5 space-y-4">
              <div className="flex items-center justify-between">
                <span className="font-mono text-[11px] uppercase tracking-[0.14em] text-neutral-400">
                  Class Probability Breakdown
                </span>
                <span className="font-mono text-xs text-white">
                  Confidence: {(report.model_confidence * 100).toFixed(1)}%
                </span>
              </div>

              <div className="space-y-3 text-xs">
                <div className="space-y-1">
                  <div className="flex justify-between font-mono">
                    <span className="text-rose-300">FAKE-LIKE (Raw Model Probability)</span>
                    <span className="text-white">{(report.fake_probability * 100).toFixed(1)}%</span>
                  </div>
                  <div className="h-2 rounded-full bg-neutral-900 overflow-hidden">
                    <div className="h-full bg-rose-500" style={{ width: `${Math.max(2, report.fake_probability * 100)}%` }} />
                  </div>
                </div>

                <div className="space-y-1">
                  <div className="flex justify-between font-mono">
                    <span className="text-emerald-300">REAL-LIKE (Raw Model Probability)</span>
                    <span className="text-white">{(report.real_probability * 100).toFixed(1)}%</span>
                  </div>
                  <div className="h-2 rounded-full bg-neutral-900 overflow-hidden">
                    <div className="h-full bg-emerald-400" style={{ width: `${Math.max(2, report.real_probability * 100)}%` }} />
                  </div>
                </div>

                <div className="space-y-1 pt-1 border-t border-neutral-900">
                  <div className="flex justify-between font-mono">
                    <span className="text-neutral-400">Calibrated P(fake) (T=1.6584)</span>
                    <span className={theme.text}>{(report.calibrated_fake_probability * 100).toFixed(1)}%</span>
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-3 gap-2 pt-2 border-t border-neutral-900 text-center font-mono text-[10px]">
                <div className={`rounded border p-2 ${report.risk_category === "LOW" ? "border-emerald-500/50 bg-emerald-950/30 text-emerald-300" : "border-neutral-800 text-neutral-500"}`}>
                  0–30 LOW
                </div>
                <div className={`rounded border p-2 ${report.risk_category === "MEDIUM" ? "border-amber-500/50 bg-amber-950/30 text-amber-300" : "border-neutral-800 text-neutral-500"}`}>
                  31–60 MEDIUM
                </div>
                <div className={`rounded border p-2 ${report.risk_category === "HIGH" ? "border-rose-500/50 bg-rose-950/30 text-rose-300" : "border-neutral-800 text-neutral-500"}`}>
                  61–100 HIGH
                </div>
              </div>
            </div>

            <div className="lg:col-span-4 rounded-md border border-neutral-800 bg-[#0a0a0a] p-5 space-y-2.5">
              <div className="font-mono text-[11px] uppercase tracking-[0.14em] text-neutral-400">
                Why This Score Was Assigned
              </div>
              <p className="text-xs text-neutral-200 leading-relaxed">{report.explanation}</p>
              <p className="text-[11px] text-neutral-500 font-mono">{report.calibration_method}</p>
            </div>
          </div>

          <WaveformChart peaks={report.waveform_peaks} category={report.risk_category} progressRatio={playbackRatio} />

          {/* Audio Forensics Metadata & Evidence Breakdown */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-5 rounded-md border border-neutral-800 bg-[#0a0a0a] p-5 space-y-3">
              <div className="font-mono text-[11px] uppercase tracking-[0.14em] text-neutral-400">
                File Integrity &amp; Signal Telemetry
              </div>
              <dl className="grid grid-cols-2 gap-y-2.5 gap-x-3 text-xs">
                <dt className="text-neutral-500">Duration</dt>
                <dd className="font-mono text-neutral-200">{report.duration_seconds}s ({report.chunk_count} window)</dd>
                <dt className="text-neutral-500">Format / Codec</dt>
                <dd className="font-mono text-neutral-200">{report.detected_format} / {report.codec}</dd>
                <dt className="text-neutral-500">Sample Rate</dt>
                <dd className="font-mono text-neutral-200">{report.original_sample_rate} Hz &rarr; {report.processed_sample_rate} Hz</dd>
                <dt className="text-neutral-500">File Size</dt>
                <dd className="font-mono text-neutral-200">{formatBytes(report.file_size_bytes)}</dd>
                <dt className="text-neutral-500">Model &amp; Version</dt>
                <dd className="font-mono text-neutral-200 truncate" title={`${report.model_id} (${report.model_version})`}>
                  {report.model_id}
                </dd>
                <dt className="text-neutral-500">Version / Runtime</dt>
                <dd className="font-mono text-neutral-200">{report.model_version} &bull; {report.inference_backend}</dd>
                <dt className="text-neutral-500">SHA-256</dt>
                <dd className="font-mono text-[11px] text-neutral-300 break-all col-span-2 bg-[#111111] p-2 rounded border border-neutral-800">
                  {report.sha256}
                </dd>
              </dl>
            </div>

            <div className="lg:col-span-7 rounded-md border border-neutral-800 bg-[#0a0a0a] p-5 space-y-3">
              <div className="flex items-center justify-between">
                <span className="font-mono text-[11px] uppercase tracking-[0.14em] text-neutral-400">
                  Evidence &amp; Acoustic Indicators ({report.evidence.length})
                </span>
                <span className="font-mono text-[11px] text-neutral-500">{report.confidence_reason}</span>
              </div>
              <div className="space-y-2.5">
                {report.evidence.map((ev) => (
                  <div key={ev.id} className="rounded-[4px] border border-neutral-800 bg-[#111111] p-3.5 space-y-1">
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                      <span className="font-semibold text-white">
                        <code className="text-neutral-400 mr-1.5">[{ev.id}]</code>
                        {ev.title}
                      </span>
                      <div className="flex items-center gap-1.5 font-mono text-[10px]">
                        <span className="rounded border border-neutral-700 px-1.5 py-0.5 text-neutral-300">
                          {ev.epistemic_type}
                        </span>
                        {ev.metric && (
                          <span className="rounded border border-neutral-800 bg-[#0a0a0a] px-1.5 py-0.5 text-neutral-400">
                            {ev.metric}
                          </span>
                        )}
                      </div>
                    </div>
                    <p className="text-xs text-neutral-400 leading-relaxed">{ev.detail}</p>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Compare Against Another Recording */}
          {compareOptions.length > 0 && (
            <div className="rounded-md border border-neutral-800 bg-[#0a0a0a] p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <div className="font-mono text-[11px] uppercase tracking-[0.14em] text-neutral-400">
                    Side-by-Side Comparison
                  </div>
                  <p className="text-xs text-neutral-500">Compare this recording against another analyzed audio file.</p>
                </div>
                <select
                  value={compareReport?.investigation_id || ""}
                  onChange={(e) => handleCompareSelect(e.target.value)}
                  className="rounded-[4px] border border-neutral-700 bg-[#111111] px-3 py-2 text-xs text-neutral-200"
                >
                  <option value="">Select recording to compare...</option>
                  {compareOptions.map((opt) => (
                    <option key={opt.id} value={opt.id}>
                      {opt.filename} ({opt.risk_score}/100 - {opt.classification})
                    </option>
                  ))}
                </select>
              </div>

              {compareReport && (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                  {[report, compareReport].map((item, idx) => {
                    const ct = severityTheme(item.risk_category);
                    return (
                      <div key={item.investigation_id} className="rounded-[4px] border border-neutral-800 bg-[#111111] p-4 space-y-2">
                        <div className="flex items-center justify-between font-mono">
                          <span className="text-neutral-400">{idx === 0 ? "Current" : "Comparison"} &bull; {item.filename}</span>
                          <span className={`font-bold ${ct.text}`}>{item.risk_score}/100 ({item.risk_category})</span>
                        </div>
                        <div className="text-neutral-300 font-mono">
                          {item.classification} &bull; Fake {(item.fake_probability * 100).toFixed(1)}% &bull; Real {(item.real_probability * 100).toFixed(1)}%
                        </div>
                        <div className="text-[11px] text-neutral-500 font-mono">
                          {item.duration_seconds}s &bull; {item.original_sample_rate} Hz &bull; SHA256: {item.sha256.slice(0, 16)}...
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          {/* Epistemic & Security Guardrails */}
          <div className="rounded-md border border-amber-500/30 bg-amber-950/20 p-4 space-y-2 text-xs text-amber-200/90">
            <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-amber-300">
              Model Limitations &amp; Epistemic Guardrails
            </div>
            <p>{report.epistemic_notice}</p>
            <p className="text-[11px] text-amber-200/70">{report.sandbox_notice}</p>
            {report.limitations.length > 0 && (
              <ul className="list-disc pl-4 space-y-1 text-[11px] text-amber-200/80">
                {report.limitations.map((lim, i) => (
                  <li key={i}>{lim}</li>
                ))}
              </ul>
            )}
          </div>
        </section>
      )}
    </main>
  );
}
