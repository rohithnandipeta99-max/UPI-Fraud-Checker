"""FastAPI server for UPI Fraud Checker.

Serves both the REST API and the interactive single-page web dashboard.
Uses base64 JSON uploads (no python-multipart dependency required).
"""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.db import clear_scans, get_scan, get_stats, init_db, list_scans
from app.ocr import detect_available_engines
from app.scorer import analyze_screenshot, analyze_text_only


BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = Path(__file__).resolve().parent / "static"
SAMPLES_DIR = BASE_DIR / "samples"

MAX_IMAGE_BYTES = 12 * 1024 * 1024  # 12 MB

SAMPLE_CATALOG = [
    {
        "id": "legit_gpay",
        "file": "sample_legit_gpay.png",
        "label": "Legit GPay Receipt",
        "expected": "safe",
        "description": "Clean PNG payment confirmation with valid 12-digit UTR and handle.",
    },
    {
        "id": "edited_amount",
        "file": "sample_fraud_edited_amount.jpg",
        "label": "Tampered Amount (ELA)",
        "expected": "high",
        "description": "JPEG receipt with spliced amount region & Photoshop metadata tag.",
    },
    {
        "id": "fake_utr_typos",
        "file": "sample_fraud_fake_utr_typos.png",
        "label": "Fake UTR + Typos",
        "expected": "high",
        "description": "Sequential UTR, spoofed typos ('Succesful', 'Transation'), lookalike @okax1s.",
    },
    {
        "id": "collect_scam",
        "file": "sample_fraud_collect_scam.png",
        "label": "Collect Request Scam",
        "expected": "high",
        "description": "Payment request disguised as a completed transfer with phishing VPA.",
    },
    {
        "id": "duplicate_utr",
        "file": "sample_fraud_duplicate_utr.png",
        "label": "Reused UTR Screenshot",
        "expected": "high",
        "description": "Reuses the exact UTR from the legit GPay receipt (run Legit first to trigger!).",
    },
]

app = FastAPI(
    title="UPI Fraud Checker",
    description="Flags suspicious UPI payment screenshots using OCR, image forensics (ELA), domain rules, and Isolation Forest anomaly detection.",
    version="1.0.0",
)


@app.on_event("startup")
def _startup() -> None:
    init_db()


class AnalyzeImageRequest(BaseModel):
    filename: str = Field(default="screenshot.png")
    image_base64: str = Field(..., description="Base64-encoded image bytes (raw or data URL).")
    ocr_override: Optional[str] = Field(default=None)
    record_history: bool = Field(default=True)


class AnalyzeTextRequest(BaseModel):
    text: str = Field(..., min_length=3, max_length=15000)
    label: str = Field(default="manual-text-check")
    record_history: bool = Field(default=True)


def _decode_b64_image(data: str) -> bytes:
    payload = data.strip()
    if "," in payload and payload.startswith("data:"):
        payload = payload.split(",", 1)[1]
    try:
        raw = base64.b64decode(payload, validate=True)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid base64 image payload: {exc}")
    if not raw:
        raise HTTPException(status_code=400, detail="Empty image payload.")
    if len(raw) > MAX_IMAGE_BYTES:
        raise HTTPException(status_code=413, detail="Image exceeds 12 MB limit.")
    return raw


@app.get("/api/health")
def health() -> dict:
    return {
        "status": "ok",
        "ocr_engines": detect_available_engines(),
        "stats": get_stats(),
    }


@app.get("/api/samples")
def get_samples() -> list:
    available = []
    for item in SAMPLE_CATALOG:
        p = SAMPLES_DIR / item["file"]
        available.append({**item, "available": p.exists()})
    return available


@app.post("/api/samples/{sample_id}/analyze")
def analyze_sample(sample_id: str) -> dict:
    match = next((s for s in SAMPLE_CATALOG if s["id"] == sample_id), None)
    if not match:
        raise HTTPException(status_code=404, detail="Sample not found.")
    path = SAMPLES_DIR / match["file"]
    if not path.exists():
        raise HTTPException(
            status_code=404,
            detail="Sample image missing. Run `python scripts/generate_samples.py` first.",
        )
    try:
        return analyze_screenshot(
            image_bytes=path.read_bytes(),
            filename=match["file"],
            record_history=True,
            source_type="sample",
        )
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Analysis failed: {exc}")


@app.post("/api/analyze")
def api_analyze_image(req: AnalyzeImageRequest) -> dict:
    raw = _decode_b64_image(req.image_base64)
    try:
        return analyze_screenshot(
            image_bytes=raw,
            filename=req.filename,
            ocr_override=req.ocr_override,
            record_history=req.record_history,
            source_type="upload",
        )
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Could not analyze screenshot: {exc}")


@app.post("/api/analyze-text")
def api_analyze_text(req: AnalyzeTextRequest) -> dict:
    try:
        return analyze_text_only(
            raw_text=req.text,
            label=req.label,
            record_history=req.record_history,
        )
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Text analysis failed: {exc}")


@app.get("/api/history")
def api_history(limit: int = 30) -> dict:
    return {
        "stats": get_stats(),
        "items": list_scans(limit=max(1, min(limit, 200))),
    }


@app.get("/api/history/{scan_id}")
def api_history_item(scan_id: int) -> dict:
    item = get_scan(scan_id)
    if not item:
        raise HTTPException(status_code=404, detail="Scan record not found.")
    return item


@app.delete("/api/history")
def api_clear_history() -> dict:
    deleted = clear_scans()
    return {"deleted": deleted, "stats": get_stats()}


@app.get("/")
def serve_index() -> FileResponse:
    index_path = STATIC_DIR / "index.html"
    if not index_path.exists():
        return JSONResponse({"error": "Frontend assets missing"}, status_code=500)
    return FileResponse(index_path)


if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
if SAMPLES_DIR.exists():
    app.mount("/samples", StaticFiles(directory=str(SAMPLES_DIR)), name="samples")
