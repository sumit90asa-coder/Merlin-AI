# Merlin-AI

AI-powered **email phishing forensics** and **voice deepfake detection** platform with a streamlined dark/light dashboard, 1-page plain-English PDF reports, optional VirusTotal enrichment, and a Manifest V3 Chrome extension for Gmail.

---

## Features

### 1. Email Scanner (`.eml` Upload & Mail Text Box)
- **Header & Routing Inspection**: Parses `From`, `Reply-To`, `Return-Path`, `Message-ID`, `Authentication-Results` (`SPF`, `DKIM`, `DMARC`, `ARC`), display-name spoofing, and chronological `Received` hops.
- **URL & Attachment Forensics**: Detects punycode/IDN homographs, lookalike brand domains, redirect wrappers, anchor-text vs. `href` mismatches, double file extensions, magic-byte mismatches, and SHA-256 hashes.
- **AI Content Analysis**: Combines [`cybersectony/phishing-email-detection-distilbert_v2.4.1`](https://huggingface.co/cybersectony/phishing-email-detection-distilbert_v2.4.1) with a PyTorch structural network and psychological persuasion cue highlighting.
- **Zero-Click Safe Preview**: Renders message bodies in sanitized plain text with scripts, remote images, and clickable links disabled.
- **Live VirusTotal Lookup**: Optional VirusTotal v3 domain and attachment hash reputation checks (configured server-side via `backend/.env`).
- **Simple Summary & 1-Page PDF**: Shows clear verdicts (`Looks Safe`, `Be Careful`, `High Risk`), a Risk vs. Safe pie chart, plain-English issues, a **More Info** drill-down, and a 1-page PDF report download.

### 2. Audio Check (Voice Deepfake Detection)
- **Dedicated Audio Workspace**: Supports `.wav`, `.mp3`, `.m4a`, `.aac`, `.ogg`, `.flac`, `.webm`, and `.opus` (up to 25 MB / 180s), decoded in-memory via PyAV (`av`).
- **Local Model Inference**: Runs [`Tamarillo/voice-deepfake-guard-tiny-en`](https://huggingface.co/Tamarillo/voice-deepfake-guard-tiny-en) (INT8 ONNX Runtime on CPU or PyTorch on CUDA) to estimate Fake vs. Real probabilities.
- **Visual Output**: Displays `Likely Fake` / `Be Careful` / `Likely Real`, Fake vs. Real pie chart, 16 kHz waveform envelope inside **More Info**, and PDF export.

### 3. Chrome Extension (`extension/`)
- **Merlin-AI Email Guard (Manifest V3)**: Scans the currently open Gmail email (`mail.google.com`) or any selected text against `http://127.0.0.1:8001/api/analyze/raw` and renders the Risk/Safe pie chart and compact check tiles in a dark popup.

### 4. Accounts & Themes
- **Dark & Light Mode**: Persistent theme toggle across the landing page, auth view, and console.
- **Auth Gate**: Supports Supabase Auth when configured, with local browser account fallback using salted SHA-256 password hashing.

---

## Project Structure

```text
backend/
  main.py                  # FastAPI API + static SPA serving
  schemas.py               # Pydantic request/response models
  engine/
    email_forensics.py     # MIME, SPF/DKIM/DMARC & routing parser
    url_domain_intel.py    # Lookalike domains, redirects, anchor mismatches
    attachment_intel.py    # Magic-byte & archive inspection
    pytorch_model.py       # DistilBERT + structural PyTorch classifier
    graph_counterfactual.py# Bounded risk scoring & plain-English summary
    voice_deepfake.py      # Tamarillo INT8 ONNX audio deepfake detector
  services/
    virustotal.py          # Async VirusTotal v3 domain/hash client
    pdf_report.py          # 1-page Email & Voice PDF report generator
    supabase_client.py     # Optional Supabase persistence + in-memory fallback
  tests/
    test_roottrace.py      # End-to-end pipeline unit tests
frontend/
  src/                     # React + TypeScript + Vite + Tailwind CSS v4
extension/
  manifest.json            # Chrome Manifest V3 popup extension for Gmail
  popup.html
  popup.js
```

---

## Setup & Running Locally

### Prerequisites
- Python 3.11+ (tested on Python 3.14)
- Node.js 20+ and npm

### 1. Backend
```powershell
python -m venv .venv
.\.venv\Scripts\pip install -r backend/requirements.txt
.\.venv\Scripts\pip install transformers
```

*(Optional)* Create `backend/.env` for VirusTotal and/or Supabase (never commit this file):
```env
VT_API_KEY=your_virustotal_api_key
SUPABASE_URL=your_supabase_url
SUPABASE_SERVICE_ROLE_KEY=your_supabase_service_key
```

### 2. Frontend Build (Single-Port Mode)
Build `frontend/dist` with relative `/api` routes so FastAPI can serve both the UI and API from one port:
```powershell
$env:VITE_API_BASE_URL = "/"
Push-Location frontend
npm install
npm run build
Pop-Location
```

### 3. Start the App
```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8001
```
Open `http://127.0.0.1:8001/` in your browser.

For hot-reload frontend development alongside the API:
```powershell
$env:VITE_API_BASE_URL = "http://127.0.0.1:8001"
Set-Location frontend
.\node_modules\.bin\vite.cmd --host 127.0.0.1 --port 5174
```

### 4. Load the Chrome Extension for Gmail
1. Open `chrome://extensions` in Chrome or Edge.
2. Enable **Developer mode**.
3. Click **Load unpacked** and select the `extension/` folder.
4. Open an email in Gmail (`mail.google.com`) and click **Merlin-AI Email Guard**.

---

## Testing

Run the backend test suite:
```powershell
.\.venv\Scripts\python.exe -m unittest discover -s backend\tests -v
```

Build-check the frontend:
```powershell
Push-Location frontend; npm run build; Pop-Location
```

---

## Safety Notes
- **Zero-click static analysis**: Links extracted from emails are never opened or fetched by the scanner.
- **Routing metadata**: Mail server IP addresses and geolocation indicate routing metadata only, not proof of sender identity.
