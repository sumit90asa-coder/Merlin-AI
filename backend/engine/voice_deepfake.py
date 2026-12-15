from __future__ import annotations

import hashlib
import io
import json
import logging
import math
import time
import uuid
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

import av
import numpy as np
import onnxruntime as ort
import torch
from huggingface_hub import hf_hub_download

from backend.schemas import VoiceAnalysisReport, VoiceEvidenceItem

logger = logging.getLogger("merlin_ai.voice")

VOICE_MODEL_ID = "Tamarillo/voice-deepfake-guard-tiny-en"
VOICE_MODEL_VERSION = "v2 (DistilHuBERT-23.7M / Apache-2.0)"
VOICE_MODEL_DIR = Path(__file__).resolve().parent.parent / "models" / "voice_deepfake_tamarillo"
ONNX_INT8_FILENAME = "onnx/model_quantized.onnx"

TARGET_SAMPLE_RATE = 16000
MAX_AUDIO_BYTES = 25 * 1024 * 1024  # 25 MB upload limit
MIN_DURATION_SECONDS = 0.25
MAX_DURATION_SECONDS = 180.0
CHUNK_SECONDS = 8.0
ALLOWED_EXTENSIONS = {".wav", ".mp3", ".m4a", ".aac", ".ogg", ".flac", ".webm", ".opus"}
WAVEFORM_BINS = 120

# Fallback calibration values matching Tamarillo/voice-deepfake-guard-tiny-en calibration.json
DEFAULT_TEMPERATURE = 1.6584
DEFAULT_THR_5PCT_FPR = 0.2915
DEFAULT_THR_1PCT_FPR = 0.6206


class AudioValidationError(ValueError):
    """Raised when uploaded audio fails size, format, container, or duration validation."""


def _ensure_local_model_files() -> tuple[Path, dict[str, Any], dict[str, Any]]:
    """Download ONNX INT8, config.json, and calibration.json once into VOICE_MODEL_DIR."""
    VOICE_MODEL_DIR.mkdir(parents=True, exist_ok=True)
    local_onnx = VOICE_MODEL_DIR / "model_quantized.onnx"
    local_cfg = VOICE_MODEL_DIR / "config.json"
    local_cal = VOICE_MODEL_DIR / "calibration.json"

    if not local_onnx.exists():
        dl = Path(hf_hub_download(repo_id=VOICE_MODEL_ID, filename=ONNX_INT8_FILENAME))
        local_onnx.write_bytes(dl.read_bytes())
    if not local_cfg.exists():
        dl = Path(hf_hub_download(repo_id=VOICE_MODEL_ID, filename="config.json"))
        local_cfg.write_bytes(dl.read_bytes())
    if not local_cal.exists():
        dl = Path(hf_hub_download(repo_id=VOICE_MODEL_ID, filename="calibration.json"))
        local_cal.write_bytes(dl.read_bytes())

    cfg = json.loads(local_cfg.read_text(encoding="utf-8"))
    cal = json.loads(local_cal.read_text(encoding="utf-8"))
    return local_onnx, cfg, cal


@lru_cache(maxsize=1)
def get_voice_runtime() -> dict[str, Any]:
    """Load Tamarillo/voice-deepfake-guard-tiny-en once at startup (INT8 ONNX primary, PyTorch GPU/fallback)."""
    onnx_path, cfg, cal = _ensure_local_model_files()
    id2label = cfg.get("id2label", {"0": "fake", "1": "real"})
    fake_idx, real_idx = _resolve_label_indices(id2label)

    # Prefer CUDA PyTorch if GPU is available; otherwise prioritize official INT8 ONNX on CPU
    if torch.cuda.is_available():
        try:
            from transformers import AutoFeatureExtractor, AutoModelForAudioClassification

            fe = AutoFeatureExtractor.from_pretrained(VOICE_MODEL_ID)
            pt_model = AutoModelForAudioClassification.from_pretrained(VOICE_MODEL_ID).to("cuda").eval()
            logger.info("Loaded %s PyTorch on CUDA", VOICE_MODEL_ID)
            return {
                "kind": "pytorch",
                "backend_label": "PyTorch FP32 (CUDA)",
                "device": "cuda",
                "extractor": fe,
                "model": pt_model,
                "fake_idx": fake_idx,
                "real_idx": real_idx,
                "calibration": cal,
            }
        except Exception as exc:
            logger.warning("CUDA PyTorch load failed, falling back to INT8 ONNX CPU: %s", exc)

    try:
        opts = ort.SessionOptions()
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        session = ort.InferenceSession(str(onnx_path), sess_options=opts, providers=["CPUExecutionProvider"])
        logger.info("Loaded %s INT8 ONNX (%s) on CPU", VOICE_MODEL_ID, onnx_path.name)
        return {
            "kind": "onnx",
            "backend_label": "ONNX Runtime INT8 (CPU)",
            "device": "cpu",
            "session": session,
            "input_name": session.get_inputs()[0].name,
            "fake_idx": fake_idx,
            "real_idx": real_idx,
            "calibration": cal,
        }
    except Exception as exc:
        logger.warning("ONNX Runtime load failed, falling back to PyTorch CPU: %s", exc)
        from transformers import AutoFeatureExtractor, AutoModelForAudioClassification

        fe = AutoFeatureExtractor.from_pretrained(VOICE_MODEL_ID)
        pt_model = AutoModelForAudioClassification.from_pretrained(VOICE_MODEL_ID).eval()
        return {
            "kind": "pytorch",
            "backend_label": "PyTorch FP32 (CPU fallback)",
            "device": "cpu",
            "extractor": fe,
            "model": pt_model,
            "fake_idx": fake_idx,
            "real_idx": real_idx,
            "calibration": cal,
        }


def _resolve_label_indices(id2label: dict[Any, str] | None) -> tuple[int, int]:
    """Resolve (fake_idx, real_idx) from model config.json id2label."""
    fake_idx, real_idx = 0, 1
    if not id2label:
        return fake_idx, real_idx
    for raw_idx, label in id2label.items():
        idx = int(raw_idx)
        low = str(label).lower()
        if any(tok in low for tok in ("fake", "spoof", "deepfake", "synth")):
            fake_idx = idx
        elif any(tok in low for tok in ("real", "bona", "genuine", "human")):
            real_idx = idx
    return fake_idx, real_idx


def _decode_and_resample_audio(raw_bytes: bytes, filename: str) -> tuple[np.ndarray, dict[str, Any]]:
    """Decode untrusted audio bytes strictly in memory with PyAV and resample to 16 kHz mono."""
    if not raw_bytes:
        raise AudioValidationError("Uploaded audio file is empty.")
    if len(raw_bytes) > MAX_AUDIO_BYTES:
        raise AudioValidationError(f"Audio file exceeds {MAX_AUDIO_BYTES // (1024 * 1024)} MB safety limit.")

    ext = Path(filename or "").suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise AudioValidationError(
            f"Unsupported audio extension '{ext or 'none'}'. Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}."
        )

    resampler = av.AudioResampler(format="flt", layout="mono", rate=TARGET_SAMPLE_RATE)
    chunks: list[np.ndarray] = []

    try:
        with av.open(io.BytesIO(raw_bytes), mode="r") as container:
            audio_streams = [s for s in container.streams if s.type == "audio"]
            if not audio_streams:
                raise AudioValidationError("No valid audio stream found inside uploaded file.")

            stream = audio_streams[0]
            meta = {
                "detected_format": (container.format.name or ext.lstrip(".")).split(",")[0],
                "codec": stream.codec_context.name or "unknown",
                "original_sample_rate": int(stream.codec_context.sample_rate or 0),
                "original_channels": int(stream.codec_context.channels or 1),
            }

            for frame in container.decode(stream):
                for resampled in resampler.resample(frame):
                    chunks.append(np.asarray(resampled.to_ndarray(), dtype=np.float32).reshape(-1))
            for resampled in resampler.resample(None):
                chunks.append(np.asarray(resampled.to_ndarray(), dtype=np.float32).reshape(-1))
    except AudioValidationError:
        raise
    except Exception as exc:
        raise AudioValidationError(f"Could not decode valid audio stream: {exc}") from exc

    if not chunks:
        raise AudioValidationError("Decoded audio stream contains zero samples.")

    samples = np.concatenate(chunks).astype(np.float32)
    samples = np.nan_to_num(samples, nan=0.0, posinf=1.0, neginf=-1.0)
    duration = float(len(samples) / TARGET_SAMPLE_RATE)

    if duration < MIN_DURATION_SECONDS:
        raise AudioValidationError(
            f"Audio is too short ({duration:.2f}s). Minimum required duration is {MIN_DURATION_SECONDS:.2f}s."
        )
    if duration > MAX_DURATION_SECONDS:
        raise AudioValidationError(
            f"Audio duration ({duration:.1f}s) exceeds the {int(MAX_DURATION_SECONDS)}s safety limit."
        )

    meta["duration_seconds"] = round(duration, 2)
    return samples, meta


def _compute_waveform_peaks(samples: np.ndarray, bins: int = WAVEFORM_BINS) -> list[float]:
    """Downsample mono waveform into normalized [0, 1] peak envelope bars for visualization."""
    if len(samples) == 0:
        return [0.0] * bins
    abs_s = np.abs(samples)
    edges = np.linspace(0, len(abs_s), bins + 1, dtype=int)
    peaks = [float(np.max(abs_s[edges[i]:edges[i + 1]])) if edges[i + 1] > edges[i] else 0.0 for i in range(bins)]
    max_peak = max(peaks) or 1.0
    return [round(p / max_peak, 4) for p in peaks]


def _softmax(logits: np.ndarray, temperature: float = 1.0) -> np.ndarray:
    scaled = logits / temperature
    ex = np.exp(scaled - np.max(scaled))
    return ex / np.sum(ex)


def _infer_windows(samples: np.ndarray, runtime: dict[str, Any]) -> tuple[float, float, float, list[float]]:
    """Run Tamarillo INT8 ONNX (or PyTorch fallback) across bounded windows with exact feature normalization."""
    chunk_len = int(CHUNK_SECONDS * TARGET_SAMPLE_RATE)
    if len(samples) <= int(10.0 * TARGET_SAMPLE_RATE):
        windows = [samples]
    else:
        windows = [samples[i:i + chunk_len] for i in range(0, len(samples), chunk_len)]
        if len(windows) > 1 and len(windows[-1]) < int(0.5 * TARGET_SAMPLE_RATE):
            windows.pop()

    cal = runtime["calibration"]
    temperature = float(cal.get("temperature", DEFAULT_TEMPERATURE))
    fake_idx = runtime["fake_idx"]
    real_idx = runtime["real_idx"]

    raw_fake_probs: list[float] = []
    raw_real_probs: list[float] = []
    cal_fake_probs: list[float] = []

    for win in windows:
        # Matches Wav2Vec2FeatureExtractor(do_normalize=True, sampling_rate=16000)
        norm_win = (win - float(np.mean(win))) / math.sqrt(float(np.var(win)) + 1e-7)
        if runtime["kind"] == "onnx":
            logits = runtime["session"].run(
                None, {runtime["input_name"]: norm_win[None, :].astype(np.float32)}
            )[0][0]
        else:
            inputs = runtime["extractor"](win, sampling_rate=TARGET_SAMPLE_RATE, return_tensors="pt", padding=True)
            inputs = {k: v.to(runtime["device"]) for k, v in inputs.items()}
            with torch.no_grad():
                logits = runtime["model"](**inputs).logits[0].detach().cpu().numpy()

        raw_p = _softmax(logits, 1.0)
        cal_p = _softmax(logits, temperature)
        raw_fake_probs.append(float(raw_p[fake_idx]))
        raw_real_probs.append(float(raw_p[real_idx]))
        cal_fake_probs.append(float(cal_p[fake_idx]))

    return (
        float(sum(raw_fake_probs) / len(raw_fake_probs)),
        float(sum(raw_real_probs) / len(raw_real_probs)),
        float(sum(cal_fake_probs) / len(cal_fake_probs)),
        [round(p, 4) for p in cal_fake_probs],
    )


def _calibrate_risk_score(cal_fake_prob: float, thr_5pct: float, thr_1pct: float) -> tuple[int, str]:
    """Map validation-calibrated fake probability to 0-100 anchored on calibration.json FPR cutoffs."""
    p = min(1.0, max(0.0, cal_fake_prob))
    if p < thr_5pct:
        score = max(0, min(30, round((p / max(thr_5pct, 1e-6)) * 30)))
        return score, "LOW"
    if p < thr_1pct:
        span = max(thr_1pct - thr_5pct, 1e-6)
        score = max(31, min(60, 31 + round(((p - thr_5pct) / span) * 29)))
        return score, "MEDIUM"
    span = max(1.0 - thr_1pct, 1e-6)
    score = max(61, min(100, 61 + round(((p - thr_1pct) / span) * 39)))
    return score, "HIGH"


def analyze_voice_audio(
    raw_bytes: bytes,
    filename: str,
    declared_content_type: str = "application/octet-stream",
    correlated_email_investigation_id: str | None = None,
) -> VoiceAnalysisReport:
    """Validate, preprocess, infer with Tamarillo/voice-deepfake-guard-tiny-en, and calibrate risk."""
    started = time.perf_counter()
    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    samples, meta = _decode_and_resample_audio(raw_bytes, filename)

    rms = float(math.sqrt(float(np.mean(np.square(samples)))))
    peak_amp = float(np.max(np.abs(samples)))
    waveform = _compute_waveform_peaks(samples)

    runtime = get_voice_runtime()
    cal = runtime["calibration"]
    temperature = float(cal.get("temperature", DEFAULT_TEMPERATURE))
    thr_5pct = float(cal.get("thr_val_5pct_fpr", DEFAULT_THR_5PCT_FPR))
    thr_1pct = float(cal.get("thr_val_1pct_fpr", DEFAULT_THR_1PCT_FPR))
    val_auc = float(cal.get("val_auc", 0.9840))
    val_eer = float(cal.get("val_eer", 0.0687))

    fake_prob, real_prob, cal_fake_prob, chunk_cal_probs = _infer_windows(samples, runtime)
    risk_score, risk_category = _calibrate_risk_score(cal_fake_prob, thr_5pct, thr_1pct)

    # Matches Tamarillo model card calibrated verdict: FAKE if calibrated P(fake) >= thr_val_5pct_fpr (0.2915)
    classification = "FAKE-LIKE" if cal_fake_prob >= thr_5pct else "REAL-LIKE"
    model_confidence = max(fake_prob, real_prob)

    evidence: list[VoiceEvidenceItem] = []
    ev_num = 1

    if risk_category == "HIGH":
        evidence.append(
            VoiceEvidenceItem(
                id=f"VEVID-{ev_num:02d}",
                severity="high",
                title="Calibrated Synthetic Speech Score Exceeds 1%-FPR Cutoff",
                detail=(
                    f"{VOICE_MODEL_ID} ({runtime['backend_label']}) produced calibrated P(fake)={cal_fake_prob:.1%} "
                    f"(raw fake={fake_prob:.1%}), exceeding the validation 1%-FPR threshold ({thr_1pct:.2%})."
                ),
                epistemic_type="ml_signal",
                metric=f"cal_fake={cal_fake_prob:.1%}",
            )
        )
    elif risk_category == "MEDIUM":
        evidence.append(
            VoiceEvidenceItem(
                id=f"VEVID-{ev_num:02d}",
                severity="medium",
                title="Calibrated Synthetic Speech Score Exceeds 5%-FPR Cutoff",
                detail=(
                    f"{VOICE_MODEL_ID} ({runtime['backend_label']}) produced calibrated P(fake)={cal_fake_prob:.1%} "
                    f"(raw fake={fake_prob:.1%}), sitting between the 5%-FPR ({thr_5pct:.2%}) and 1%-FPR ({thr_1pct:.2%}) validation cutoffs."
                ),
                epistemic_type="ml_signal",
                metric=f"cal_fake={cal_fake_prob:.1%}",
            )
        )
    else:
        evidence.append(
            VoiceEvidenceItem(
                id=f"VEVID-{ev_num:02d}",
                severity="low",
                title="Calibrated Score Below 5%-FPR Deepfake Cutoff",
                detail=(
                    f"{VOICE_MODEL_ID} ({runtime['backend_label']}) produced calibrated P(fake)={cal_fake_prob:.1%} "
                    f"(raw real={real_prob:.1%}), remaining below the validation 5%-FPR cutoff ({thr_5pct:.2%})."
                ),
                epistemic_type="ml_signal",
                metric=f"raw_real={real_prob:.1%}",
            )
        )
    ev_num += 1

    if len(chunk_cal_probs) > 1:
        spread = max(chunk_cal_probs) - min(chunk_cal_probs)
        if spread >= 0.25 or (max(chunk_cal_probs) >= thr_1pct and risk_category != "HIGH"):
            evidence.append(
                VoiceEvidenceItem(
                    id=f"VEVID-{ev_num:02d}",
                    severity="medium",
                    title="Cross-Window Model Score Divergence",
                    detail=(
                        f"Calibrated P(fake) varied across {len(chunk_cal_probs)} eight-second model windows "
                        f"(min {min(chunk_cal_probs):.1%}, max {max(chunk_cal_probs):.1%}), which may indicate partial splicing or changing channel conditions."
                    ),
                    epistemic_type="ml_signal",
                    metric=f"spread={spread:.1%}",
                )
            )
            ev_num += 1

    caveats = 0
    if meta["original_sample_rate"] and meta["original_sample_rate"] < TARGET_SAMPLE_RATE:
        caveats += 1
        evidence.append(
            VoiceEvidenceItem(
                id=f"VEVID-{ev_num:02d}",
                severity="medium",
                title="Narrowband Source Sample Rate (<16 kHz)",
                detail=(
                    f"Container audio stream is {meta['original_sample_rate']} Hz and was upsampled to 16 kHz. "
                    "Tamarillo v2 reports higher EER on narrowband telephony codecs (23.45% EER on ASVspoof2021 LA) than wideband speech."
                ),
                epistemic_type="deterministic_fact",
                metric=f"{meta['original_sample_rate']} Hz",
            )
        )
        ev_num += 1

    if meta["duration_seconds"] < 1.0:
        caveats += 1
        evidence.append(
            VoiceEvidenceItem(
                id=f"VEVID-{ev_num:02d}",
                severity="low",
                title="Short Audio Clip (<1.0s)",
                detail=(
                    "Clip duration is under 1.0s; the model card notes reduced accuracy on ultra-short utterances."
                ),
                epistemic_type="deterministic_fact",
                metric=f"{meta['duration_seconds']:.2f}s",
            )
        )
        ev_num += 1

    if caveats >= 2 or rms < 0.005:
        analysis_conf = "Low"
        conf_reason = "Reduced reliability: narrowband/short input or very low signal amplitude."
    elif caveats == 1 or risk_category == "MEDIUM":
        analysis_conf = "Medium"
        conf_reason = "Moderate reliability: borderline calibrated probability or source-stream caveat present."
    else:
        analysis_conf = "High"
        conf_reason = "High signal reliability: >=1.0s wideband-compatible speech with decisive calibrated margin."

    if risk_category == "HIGH":
        explanation = (
            f"Scored {risk_score}/100 (HIGH RISK, {classification}) because calibrated P(fake)={cal_fake_prob:.1%} "
            f"(raw P(fake)={fake_prob:.1%}) crossed the validation 1%-FPR threshold ({thr_1pct:.2%}). "
            "Verify the caller independently via a known trusted number before taking action."
        )
    elif risk_category == "MEDIUM":
        explanation = (
            f"Scored {risk_score}/100 (MEDIUM RISK, {classification}) with calibrated P(fake)={cal_fake_prob:.1%} "
            f"(raw P(fake)={fake_prob:.1%}), exceeding the 5%-FPR screening cutoff ({thr_5pct:.2%}) but below the 1%-FPR cutoff ({thr_1pct:.2%}). "
            "Confirm speaker identity out-of-band."
        )
    else:
        explanation = (
            f"Scored {risk_score}/100 (LOW RISK, {classification}) with calibrated P(fake)={cal_fake_prob:.1%} "
            f"(raw P(real)={real_prob:.1%}), remaining below the 5%-FPR screening cutoff ({thr_5pct:.2%}). "
            "Consistent with bonafide English speech on this model, though unseen TTS generators or human impersonators remain possible."
        )

    limitations = [
        "Benchmarked primarily on English speech (plus zero-touch Mandarin); accuracy on other languages is unverified.",
        "Tamarillo v2 tiny-en reports 19.83% EER on clean commercial TTS and 23.45% EER on narrowband telephony codecs (ASVspoof2021 LA); false negatives and false positives can occur.",
        "Whole-window scoring can miss brief word-level splices, <1.0s clips, or heavy background music.",
        "Evaluates synthetic-speech patterns only — it cannot verify speaker identity or detect human impersonation.",
    ]

    elapsed_ms = max(1, round((time.perf_counter() - started) * 1000))
    return VoiceAnalysisReport(
        investigation_id=f"VOICE-{uuid.uuid4().hex[:10].upper()}",
        analyzed_at=datetime.now(timezone.utc).isoformat(),
        filename=Path(filename or "audio.wav").name[:160],
        file_size_bytes=len(raw_bytes),
        sha256=sha256,
        declared_content_type=declared_content_type or "application/octet-stream",
        detected_format=meta["detected_format"],
        codec=meta["codec"],
        duration_seconds=meta["duration_seconds"],
        original_sample_rate=meta["original_sample_rate"],
        original_channels=meta["original_channels"],
        processed_sample_rate=TARGET_SAMPLE_RATE,
        risk_score=risk_score,
        risk_category=risk_category,
        classification=classification,
        model_confidence=round(model_confidence, 4),
        real_probability=round(real_prob, 4),
        fake_probability=round(fake_prob, 4),
        calibrated_fake_probability=round(cal_fake_prob, 4),
        analysis_confidence=analysis_conf,  # type: ignore[arg-type]
        confidence_reason=conf_reason,
        explanation=explanation,
        calibration_method=(
            f"Tamarillo calibration.json: temp-scaled softmax (T={temperature:.4f}; val AUC={val_auc:.4f}, EER={val_eer:.2%}) "
            f"mapped piecewise across validation cutoffs tau_5%FPR={thr_5pct:.4f} (score 30) and tau_1%FPR={thr_1pct:.4f} (score 61)."
        ),
        model_id=VOICE_MODEL_ID,
        model_version=VOICE_MODEL_VERSION,
        inference_backend=runtime["backend_label"],
        device=runtime["device"],
        processing_time_ms=elapsed_ms,
        chunk_count=len(chunk_cal_probs),
        chunk_fake_probabilities=chunk_cal_probs,
        waveform_peaks=waveform,
        signal_metrics={
            "rms_level": round(rms, 4),
            "peak_amplitude": round(peak_amp, 4),
        },
        evidence=evidence,
        limitations=limitations,
        correlated_email_investigation_id=correlated_email_investigation_id,
    )
