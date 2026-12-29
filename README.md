# UPI Fraud Checker

Detects suspicious and tampered UPI payment screenshots (Google Pay, PhonePe, Paytm, BHIM, Amazon Pay, CRED) using **multi-engine OCR**, **image forensics (Error Level Analysis & noise consistency)**, **domain-specific NPCI/UPI rules**, and a **pure-NumPy Isolation Forest anomaly detector**.

## Key Features

- **Multi-Engine OCR (`app/ocr.py`)**
  - Uses **Tesseract** (`pytesseract`) if installed.
  - Automatically falls back to **Windows built-in WinRT OCR (`Windows.Media.Ocr`)** on Windows 10/11 with **zero extra installs**, returning line bounding boxes for visual overlays.
  - Includes a **manual text override** and **paste-text mode** for quick verification anywhere.
- **Image Forensics Engine (`app/forensics.py`)**
  - **Error Level Analysis (ELA)** difference map & color heatmap (`PNG` preview returned to UI).
  - **Grid-based ELA hotspot detection** to pinpoint edited amounts, UTRs, or status badges.
  - **High-pass Laplacian noise residual map** to spot pasted text overlays with mismatched sharpness/grain.
  - **Cover-up rectangle detection** (flat painted boxes hiding original values).
  - **EXIF & PNG metadata inspection** for editing tools (`Photoshop`, `Canva`, `PicsArt`, `GIMP`, `Figma`, etc.) and timestamp mismatches.
- **UPI Text Parser & Rule Engine (`app/parser.py`, `app/rules.py`)**
  - Extracts app template, amount (`₹`/`Rs.`/`INR`), 12-digit UTR/reference ID, UPI ID/VPA, recipient, status, timestamp, and bank hint.
  - Flags: missing/malformed/sequential/repeating UTRs, **duplicate/reused UTRs** (via SQLite ledger), collect/payment requests disguised as completed payments, conflicting status words, fake-app typos (`Succesful`, `Transation`, `Ammount`), phishing keywords, and lookalike PSP handles (e.g. `@okax1s`).
- **ML Anomaly Detection (`app/anomaly.py`)**
  - Pure-NumPy **Isolation Forest** (120 trees) trained on a baseline distribution of legitimate UPI payment screenshot features.
  - Emits per-feature **robust MAD Z-score** explanations showing exactly which metrics caused the outlier flag.
- **Interactive Web Dashboard (`app/static/`)**
  - Drag-and-drop upload, animated risk gauge (0–100), detection layer breakdown bars, **Original / ELA Heatmap / Noise Map / OCR Overlay** viewer, scan history drawer, JSON report export, and **5 built-in demo screenshots**.

## Quick Start

```powershell
cd C:\Users\nandi\.gemini\antigravity\scratch\upi-fraud-checker
python scripts/generate_samples.py   # optional: samples are already generated
python -m uvicorn app.main:app --reload --port 8000
```

Then open **http://127.0.0.1:8000** in your browser.

### Dependencies

Already works with standard Python packages (`fastapi`, `uvicorn`, `numpy`, `pillow`, `python-dateutil`, `pydantic`). No `python-multipart`, OpenCV, or Torch required!

```powershell
pip install -r requirements.txt
```

## Project Structure

```
upi-fraud-checker/
├── app/
│   ├── main.py          # FastAPI server & static UI hosting
│   ├── ocr.py           # Tesseract + Windows WinRT OCR bridge
│   ├── parser.py        # UPI receipt entity extractor
│   ├── forensics.py     # ELA heatmap, noise map, metadata, patch detection
│   ├── rules.py         # NPCI UTR, VPA typosquat, status & typo rules
│   ├── anomaly.py       # Pure-NumPy Isolation Forest + MAD Z-score detector
│   ├── db.py            # SQLite scan history & duplicate UTR ledger
│   ├── scorer.py        # Unified multi-layer scoring pipeline
│   └── static/          # Single-page dashboard (index.html, styles.css, app.js)
├── scripts/
│   └── generate_samples.py
├── samples/             # 5 realistic synthetic test screenshots
├── tests/
│   └── test_pipeline.py
├── requirements.txt
└── README.md
```

## Running Tests

```powershell
python tests/test_pipeline.py
```

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET`  | `/api/health` | OCR engine status & scan statistics |
| `GET`  | `/api/samples` | List built-in demo screenshots |
| `POST` | `/api/samples/{id}/analyze` | Run full analysis on a built-in sample |
| `POST` | `/api/analyze` | Analyze base64-encoded screenshot JSON |
| `POST` | `/api/analyze-text` | Analyze pasted OCR/receipt text |
| `GET`  | `/api/history` | List past scans from SQLite |
| `DELETE` | `/api/history` | Clear scan history & duplicate UTR ledger |

> **Safety reminder:** Screenshot screening helps catch obvious edits and scams, but merchants and buyers should always confirm final settlement directly inside their own UPI/bank app.
