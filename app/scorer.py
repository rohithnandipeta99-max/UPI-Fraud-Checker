"""Unified UPI fraud analysis pipeline.

Combines:
1. OCR text extraction (with optional manual text override)
2. Structured UPI receipt parsing
3. Image forensics (ELA heatmap, noise map, metadata, cover-up patches)
4. Domain-specific fraud rules & SQLite duplicate UTR check
5. Pure-NumPy Isolation Forest multivariate anomaly detection
"""

from __future__ import annotations

import base64
import hashlib
import io
import os
import tempfile
from pathlib import Path
from typing import Any, Dict, Optional

from PIL import Image, ImageOps

from app.anomaly import detect_anomaly
from app.db import find_previous_utr, save_scan
from app.forensics import analyze_image
from app.ocr import OCRResult, extract_text
from app.parser import parse_upi_text
from app.rules import evaluate_rules


def _verdict_from_score(score: float) -> tuple[str, str, str]:
    """Return (verdict_label, risk_level, recommendation)."""
    if score >= 65:
        return (
            "LIKELY FRAUD / HIGH RISK",
            "high",
            "Do NOT release goods or money. Independently verify credit in your own bank app or NPCI statement before acting.",
        )
    if score >= 35:
        return (
            "SUSPICIOUS / REVIEW CAREFULLY",
            "medium",
            "Multiple anomalies detected. Cross-check the exact 12-digit UTR and amount inside your bank statement before confirming.",
        )
    if score >= 18:
        return (
            "LOW RISK / MINOR NOTES",
            "low",
            "Receipt appears mostly consistent, with minor observations. Still confirm funds in your bank app for high-value trades.",
        )
    return (
        "LOOKS GENUINE",
        "safe",
        "No significant OCR, metadata, forensic, or anomaly flags found. Always rely on your own bank credit notification for final settlement.",
    )


def _image_preview_b64(image_path: str, max_side: int = 720) -> str:
    with Image.open(image_path) as raw:
        img = ImageOps.exif_transpose(raw).convert("RGB")
        if max(img.size) > max_side:
            ratio = max_side / max(img.size)
            img = img.resize(
                (int(img.size[0] * ratio), int(img.size[1] * ratio)),
                Image.Resampling.LANCZOS,
            )
        buf = io.BytesIO()
        img.save(buf, format="PNG", optimize=True)
        return base64.b64encode(buf.getvalue()).decode("ascii")


def analyze_screenshot(
    image_bytes: bytes,
    filename: str = "screenshot.png",
    ocr_override: Optional[str] = None,
    record_history: bool = True,
    source_type: str = "upload",
    check_duplicates: bool = True,
) -> Dict[str, Any]:
    """Run the full multi-layer fraud detection pipeline on raw screenshot bytes."""
    sha256 = hashlib.sha256(image_bytes).hexdigest()
    suffix = Path(filename).suffix.lower() or ".png"
    if suffix not in (".png", ".jpg", ".jpeg", ".webp", ".bmp"):
        suffix = ".png"

    fd, tmp_path = tempfile.mkstemp(suffix=suffix, prefix="upi_scan_")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(image_bytes)

        # Validate image can be opened cleanly
        with Image.open(tmp_path) as check_img:
            check_img.verify()

        # 1. Image forensics
        forensics = analyze_image(tmp_path)

        # 2. OCR extraction (with automatic high-contrast retry if amount isn't found)
        if ocr_override and ocr_override.strip():
            ocr_res = OCRResult(
                engine="manual-override",
                full_text=ocr_override.strip(),
                lines=[],
                image_size=forensics.dimensions,
            )
            parsed = parse_upi_text(ocr_res.full_text)
        else:
            ocr_res = extract_text(tmp_path, enhance_mode="auto")
            parsed = parse_upi_text(ocr_res.full_text, lines=ocr_res.lines)

            if parsed.amount is None and ocr_res.engine != "unavailable":
                retry_ocr = extract_text(tmp_path, enhance_mode="high_contrast")
                if retry_ocr.full_text:
                    retry_parsed = parse_upi_text(retry_ocr.full_text, lines=retry_ocr.lines)
                    if retry_parsed.amount is not None:
                        # Adopt recovered amount while keeping whichever OCR pass parsed more fields
                        if retry_parsed.fields_found_count >= parsed.fields_found_count:
                            ocr_res = retry_ocr
                            parsed = retry_parsed
                        else:
                            parsed.amount = retry_parsed.amount
                            parsed.amount_raw = retry_parsed.amount_raw
                            parsed.amount_source = f"{retry_parsed.amount_source} (retry)"
                            parsed.fields_found_count = sum(
                                1 for v in [
                                    parsed.amount is not None,
                                    parsed.utr,
                                    parsed.upi_ids,
                                    parsed.recipient_name,
                                    parsed.timestamp_raw,
                                    parsed.status != "Unknown",
                                ] if v
                            )

        # 4. Duplicate UTR lookup
        dup_match = find_previous_utr(parsed.utr, sha256) if check_duplicates else None

        # 5. Domain rules
        rules_out = evaluate_rules(
            raw_text=ocr_res.full_text,
            parsed=parsed,
            existing_utr_match=dup_match,
            meta_ts=forensics.metadata_timestamp,
        )

        # 6. Isolation Forest anomaly detection
        anomaly_res = detect_anomaly(
            forensics_features=forensics.features,
            rule_features=rules_out["features"],
            text_only=False,
        )

        # 7. Weighted risk score + critical-signal floor
        #    (e.g., an explicit collect request or Photoshop EXIF should never score "safe")
        forensics_score = forensics.forensics_score
        rule_score = rules_out["rule_score"]
        anomaly_score = anomaly_res.anomaly_score

        combined_flags = list(forensics.findings) + list(rules_out["flags"])
        sev_order = {"critical": 0, "warning": 1, "info": 2}
        combined_flags.sort(key=lambda f: (sev_order.get(f["severity"], 9), -float(f.get("points", 0))))

        # Add anomaly flag if Isolation Forest flags multivariate outlier
        if anomaly_res.is_anomaly:
            top_desc = ", ".join(
                f"{c['label']} ({c['direction']}, z={c['z_score']})"
                for c in anomaly_res.top_contributors[:3]
            ) or "multivariate deviation across image and receipt features"
            combined_flags.append({
                "severity": "warning" if anomaly_score < 70 else "critical",
                "category": "ML Anomaly Detection",
                "title": f"Isolation Forest flagged statistical outlier (score {anomaly_score:.0f}/100)",
                "detail": f"Unusual combination of screenshot & transaction features: {top_desc}.",
                "points": round(anomaly_score * 0.25, 1),
            })
            combined_flags.sort(key=lambda f: (sev_order.get(f["severity"], 9), -float(f.get("points", 0))))

        weighted = (
            rule_score * 0.48
            + forensics_score * 0.32
            + anomaly_score * 0.20
        )
        critical_count = sum(1 for f in combined_flags if f["severity"] == "critical")
        floor = 0.0
        if critical_count >= 2:
            floor = 72.0
        elif critical_count == 1:
            floor = 52.0
        if forensics_score >= 55:
            floor = max(floor, 68.0)
        if dup_match:
            floor = max(floor, 74.0)
        final_score = round(min(100.0, max(weighted, floor, rule_score * 0.85, forensics_score * 0.92)), 1)

        verdict, risk_level, recommendation = _verdict_from_score(final_score)

        # Build clean OCR integrity sub-score
        ocr_integrity = round(
            min(100.0, (parsed.fields_found_count / 6.0) * 100.0), 1
        )

        report: Dict[str, Any] = {
            "filename": filename,
            "sha256": sha256,
            "source_type": source_type,
            "risk_score": final_score,
            "verdict": verdict,
            "risk_level": risk_level,
            "recommendation": recommendation,
            "sub_scores": {
                "rules": rule_score,
                "forensics": forensics_score,
                "anomaly": anomaly_score,
                "ocr_completeness": ocr_integrity,
            },
            "parsed": parsed.to_dict(),
            "ocr": ocr_res.to_dict(),
            "forensics": {
                "forensics_score": forensics.forensics_score,
                "ela_mean": forensics.ela_mean,
                "ela_std": forensics.ela_std,
                "ela_max": forensics.ela_max,
                "ela_p95": forensics.ela_p95,
                "ela_hotspot_ratio": forensics.ela_hotspot_ratio,
                "noise_cv": forensics.noise_cv,
                "noise_outlier_blocks": forensics.noise_outlier_blocks,
                "solid_patch_count": forensics.solid_patch_count,
                "aspect_ratio": forensics.aspect_ratio,
                "image_format": forensics.image_format,
                "dimensions": forensics.dimensions,
                "metadata_software": forensics.metadata_software,
                "metadata_timestamp": forensics.metadata_timestamp,
                "metadata_flags": forensics.metadata_flags,
                "hotspot_boxes": forensics.hotspot_boxes,
            },
            "anomaly": anomaly_res.to_dict(),
            "duplicate_match": dup_match,
            "flags": combined_flags,
            "visuals": {
                "original_b64": _image_preview_b64(tmp_path),
                "ela_heatmap_b64": forensics.ela_heatmap_b64,
                "noise_map_b64": forensics.noise_map_b64,
            },
        }

        if record_history:
            report["scan_id"] = save_scan(report, filename, source_type, sha256)

        return report
    finally:
        try:
            os.remove(tmp_path)
        except OSError:
            pass


def analyze_text_only(
    raw_text: str,
    label: str = "manual-text-check",
    record_history: bool = True,
    check_duplicates: bool = True,
) -> Dict[str, Any]:
    """Analyze pasted OCR/receipt text without an image file."""
    text = (raw_text or "").strip()
    parsed = parse_upi_text(text)
    dup_match = find_previous_utr(parsed.utr) if check_duplicates else None
    rules_out = evaluate_rules(raw_text=text, parsed=parsed, existing_utr_match=dup_match)
    anomaly_res = detect_anomaly(
        forensics_features=None,
        rule_features=rules_out["features"],
        text_only=True,
    )

    rule_score = rules_out["rule_score"]
    anomaly_score = anomaly_res.anomaly_score
    weighted = rule_score * 0.72 + anomaly_score * 0.28
    critical_count = sum(1 for f in rules_out["flags"] if f["severity"] == "critical")
    floor = 70.0 if critical_count >= 2 else (50.0 if critical_count == 1 else 0.0)
    final_score = round(min(100.0, max(weighted, floor, rule_score * 0.9)), 1)
    verdict, risk_level, recommendation = _verdict_from_score(final_score)

    flags = list(rules_out["flags"])
    if anomaly_res.is_anomaly:
        top_desc = ", ".join(
            f"{c['label']} ({c['direction']}, z={c['z_score']})"
            for c in anomaly_res.top_contributors[:3]
        ) or "statistical deviation in payment fields"
        flags.append({
            "severity": "warning",
            "category": "ML Anomaly Detection",
            "title": f"Isolation Forest flagged text outlier (score {anomaly_score:.0f}/100)",
            "detail": f"Unusual payment feature pattern: {top_desc}.",
            "points": round(anomaly_score * 0.25, 1),
        })

    report: Dict[str, Any] = {
        "filename": label,
        "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "source_type": "text",
        "risk_score": final_score,
        "verdict": verdict,
        "risk_level": risk_level,
        "recommendation": recommendation,
        "sub_scores": {
            "rules": rule_score,
            "forensics": 0.0,
            "anomaly": anomaly_score,
            "ocr_completeness": round(min(100.0, (parsed.fields_found_count / 6.0) * 100.0), 1),
        },
        "parsed": parsed.to_dict(),
        "ocr": {
            "engine": "text-input",
            "full_text": text,
            "lines": [],
            "avg_confidence": 1.0,
            "image_size": [],
            "warning": None,
        },
        "forensics": None,
        "anomaly": anomaly_res.to_dict(),
        "duplicate_match": dup_match,
        "flags": flags,
        "visuals": None,
    }

    if record_history:
        report["scan_id"] = save_scan(report, label, "text", report["sha256"])

    return report
