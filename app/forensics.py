"""Image forensics engine for detecting tampered UPI payment screenshots.

Uses Pillow + NumPy (no OpenCV dependency) to compute:
- Error Level Analysis (ELA) difference map & base64 heatmap
- Grid-based localized ELA anomaly score (catches spliced amounts/UTRs/status text)
- High-pass noise residual variance inconsistency across image blocks
- Solid-color patch / cover-up box detection
- EXIF / PNG metadata inspection for editing software signatures
- Geometry & aspect ratio checks (mobile screenshot vs. cropped/resized edits)
"""

from __future__ import annotations

import base64
import io
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

import numpy as np
from PIL import Image, ImageChops, ImageEnhance, ImageOps, ExifTags


EDITING_SOFTWARE_SIGNATURES = [
    "photoshop",
    "adobe",
    "gimp",
    "canva",
    "picsart",
    "snapseed",
    "figma",
    "photopea",
    "pixellab",
    "pixelmator",
    "affinity",
    "lightroom",
    "paint.net",
    "illustrator",
    "coreldraw",
    "inkscape",
    "sketch",
    "fake",
    "spoof",
    "prank",
    "phonto",
    "polish",
    "inshot",
    "capcut",
    "meitu",
    "hypic",
]


@dataclass
class ForensicsResult:
    forensics_score: float  # 0 (clean) to 100 (heavily tampered)
    ela_mean: float
    ela_std: float
    ela_max: float
    ela_hotspot_ratio: float
    ela_p95: float
    noise_cv: float  # coefficient of variation of block noise variance
    noise_outlier_blocks: int
    solid_patch_count: int
    aspect_ratio: float
    image_format: str
    dimensions: List[int]
    metadata_software: Optional[str]
    metadata_timestamp: Optional[str]
    metadata_flags: List[str] = field(default_factory=list)
    findings: List[Dict[str, Any]] = field(default_factory=list)
    ela_heatmap_b64: Optional[str] = None
    noise_map_b64: Optional[str] = None
    hotspot_boxes: List[List[int]] = field(default_factory=list)  # [x, y, w, h]
    features: Dict[str, float] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def _pil_to_png_b64(img: Image.Image) -> str:
    buf = io.BytesIO()
    img.save(buf, format="PNG", optimize=True)
    return base64.b64encode(buf.getvalue()).decode("ascii")


def _apply_heat_colormap(gray: np.ndarray) -> Image.Image:
    """Map normalized [0, 1] array to a dark-blue -> cyan -> yellow -> red heatmap."""
    g = np.clip(gray, 0.0, 1.0)
    r = np.clip(1.6 * g - 0.3, 0.0, 1.0) * 0.95 + np.where(g > 0.75, 0.05, 0.0)
    gr = np.clip(np.where(g < 0.5, g * 2.0, 2.0 - 2.0 * g), 0.0, 1.0)
    b = np.clip(1.2 - 2.1 * g, 0.0, 1.0)
    # Give near-zero pixels a deep navy tint so UI reads clearly
    rgb = np.stack(
        [
            np.clip(r * 255.0 + (1.0 - g) * 8.0, 0, 255),
            np.clip(gr * 235.0 + (1.0 - g) * 14.0, 0, 255),
            np.clip(b * 230.0 + (1.0 - g) * 32.0, 0, 255),
        ],
        axis=-1,
    ).astype(np.uint8)
    return Image.fromarray(rgb, mode="RGB")


def _extract_metadata(img: Image.Image) -> tuple[Optional[str], Optional[str], list[str], dict[str, str]]:
    """Inspect EXIF and PNG text chunks for editing tool fingerprints."""
    software: Optional[str] = None
    timestamp: Optional[str] = None
    flags: list[str] = []
    meta_dump: dict[str, str] = {}

    # 1. PNG info / tEXt / iTXt chunks
    for k, v in (img.info or {}).items():
        if isinstance(v, (str, bytes)):
            val = v.decode("utf-8", errors="ignore") if isinstance(v, bytes) else v
            if len(val) < 400:
                meta_dump[str(k)] = val
            lk = str(k).lower()
            if lk in ("software", "creator", "comment", "author", "description", "source", "producer"):
                if not software and lk in ("software", "creator", "producer"):
                    software = val.strip()
                lv = val.lower()
                for sig in EDITING_SOFTWARE_SIGNATURES:
                    if sig in lv:
                        flags.append(f"Image metadata ({k}) references editing tool: '{val.strip()[:80]}'")
                        break

    # 2. EXIF tags (JPEG/WebP/PNG-EXIF)
    try:
        exif = img.getexif()
        if exif:
            for tag_id, value in exif.items():
                tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                s_val = str(value).strip()
                if len(s_val) < 200:
                    meta_dump[tag_name] = s_val
                if tag_name == "Software" and s_val:
                    software = s_val
                    lv = s_val.lower()
                    for sig in EDITING_SOFTWARE_SIGNATURES:
                        if sig in lv:
                            flags.append(f"EXIF Software tag matches editor signature: '{s_val}'")
                            break
                if tag_name in ("DateTime", "DateTimeOriginal", "DateTimeDigitized") and s_val and not timestamp:
                    timestamp = s_val
    except Exception:
        pass

    return software, timestamp, list(dict.fromkeys(flags)), meta_dump


def _compute_ela(rgb: Image.Image, quality: int = 90) -> tuple[np.ndarray, dict[str, float]]:
    """Compute Error Level Analysis difference array and stats."""
    buf = io.BytesIO()
    rgb.save(buf, format="JPEG", quality=quality)
    buf.seek(0)
    with Image.open(buf) as recompressed:
        recompressed_rgb = recompressed.convert("RGB")
        diff = ImageChops.difference(rgb, recompressed_rgb)

    arr = np.asarray(diff, dtype=np.float32)
    # Channel-max per pixel highlights chroma and luma compression discrepancies
    per_pixel = arr.max(axis=2)
    mean_val = float(per_pixel.mean())
    std_val = float(per_pixel.std())
    max_val = float(per_pixel.max())
    p95 = float(np.percentile(per_pixel, 95))
    p99 = float(np.percentile(per_pixel, 99))

    stats = {
        "mean": mean_val,
        "std": std_val,
        "max": max_val,
        "p95": p95,
        "p99": p99,
    }
    return per_pixel, stats


def _compute_ela_blocks(
    ela_map: np.ndarray,
    img_format: str = "JPEG",
    grid_rows: int = 12,
    grid_cols: int = 6,
) -> tuple[float, list[list[int]]]:
    """Identify localized blocks whose ELA error diverges sharply from the image median."""
    h, w = ela_map.shape
    bh = max(h // grid_rows, 1)
    bw = max(w // grid_cols, 1)

    block_scores = []
    block_coords = []
    for r in range(grid_rows):
        y1 = r * bh
        y2 = h if r == grid_rows - 1 else (r + 1) * bh
        for c in range(grid_cols):
            x1 = c * bw
            x2 = w if c == grid_cols - 1 else (c + 1) * bw
            patch = ela_map[y1:y2, x1:x2]
            if patch.size == 0:
                continue
            score = float(patch.mean() * 0.6 + np.percentile(patch, 95) * 0.4)
            block_scores.append(score)
            block_coords.append([x1, y1, x2 - x1, y2 - y1])

    scores_arr = np.array(block_scores, dtype=np.float32)
    median = float(np.median(scores_arr))
    mad = float(np.median(np.abs(scores_arr - median)))
    denom = max(mad * 1.4826, 1.5)
    z_scores = (scores_arr - median) / denom

    # Lossless PNGs naturally produce mild ELA on crisp text edges over flat white space;
    # require a much stronger error jump on PNGs than on lossy JPEGs.
    if img_format in ("JPEG", "JPG", "WEBP"):
        min_z, min_gap = 3.5, 4.0
    else:
        min_z, min_gap = 4.6, 10.5

    hotspot_indices = np.where((z_scores > min_z) & (scores_arr - median > min_gap))[0]
    hotspot_ratio = float(len(hotspot_indices) / max(len(scores_arr), 1))
    hotspots = [block_coords[i] for i in hotspot_indices.tolist()]

    # Sort strongest first, keep top 10
    hotspots = sorted(
        hotspots,
        key=lambda box: float(
            ela_map[box[1] : box[1] + box[3], box[0] : box[0] + box[2]].mean()
        ),
        reverse=True,
    )[:10]

    return hotspot_ratio, hotspots


def _compute_noise_map(gray: np.ndarray, block: int = 32) -> tuple[np.ndarray, float, int]:
    """Compute high-pass Laplacian residual noise inconsistency across blocks."""
    # 3x3 Laplacian kernel via slicing (fast pure NumPy)
    padded = np.pad(gray, 1, mode="edge")
    lap = (
        padded[:-2, 1:-1]
        + padded[2:, 1:-1]
        + padded[1:-1, :-2]
        + padded[1:-1, 2:]
        - 4.0 * padded[1:-1, 1:-1]
    )
    abs_lap = np.abs(lap)

    h, w = abs_lap.shape
    rows = max(h // block, 1)
    cols = max(w // block, 1)
    variances: list[float] = []
    for r in range(rows):
        for c in range(cols):
            patch = abs_lap[r * block : (r + 1) * block, c * block : (c + 1) * block]
            # Ignore completely flat/uniform UI background blocks
            if patch.std() > 1.2:
                variances.append(float(np.median(patch) * 1.4826))

    if len(variances) < 4:
        return abs_lap, 0.0, 0

    arr = np.array(variances, dtype=np.float32)
    med = float(np.median(arr))
    mad = float(np.median(np.abs(arr - med)))
    # Clamp denominator so ultra-clean vector PNGs don't blow up CV near 0
    cv = float(np.clip(arr.std() / max(arr.mean(), 1.5), 0.0, 5.0))
    z = np.abs(arr - med) / max(mad * 1.4826, 0.8)
    outlier_blocks = int(np.sum(z > 4.2))
    return abs_lap, cv, outlier_blocks


def _detect_solid_cover_patches(rgb_arr: np.ndarray) -> int:
    """Detect small pasted rectangular cover-up patches inside a near-matching uniform background.

    Requires all four surrounding strips to match each other closely and differ ONLY
    subtly (2.0–12.0 RGB L2) from the flat patch — avoiding normal UI cards & borders.
    """
    h, w, _ = rgb_arr.shape
    win = max(min(h, w) // 20, 32)
    step = max(win // 2, 18)
    margin = 8
    suspicious = 0
    for y in range(int(h * 0.12), int(h * 0.86) - win - margin, step):
        for x in range(int(w * 0.08), int(w * 0.92) - win - margin, step):
            inner = rgb_arr[y : y + win, x : x + win].astype(np.float32)
            # Ignore regions with text/icons or subtle gradients
            if inner.std(axis=(0, 1)).mean() > 0.4:
                continue
            top_s = rgb_arr[y - margin : y - 2, x : x + win].astype(np.float32)
            bot_s = rgb_arr[y + win + 2 : y + win + margin, x : x + win].astype(np.float32)
            lft_s = rgb_arr[y : y + win, x - margin : x - 2].astype(np.float32)
            rgt_s = rgb_arr[y : y + win, x + win + 2 : x + win + margin].astype(np.float32)
            # Require uniform strips outside the box (not crossing a card border line)
            if max(top_s.std(), bot_s.std(), lft_s.std(), rgt_s.std()) > 1.8:
                continue
            sides = np.stack(
                [
                    top_s.mean(axis=(0, 1)),
                    bot_s.mean(axis=(0, 1)),
                    lft_s.mean(axis=(0, 1)),
                    rgt_s.mean(axis=(0, 1)),
                ],
                axis=0,
            )
            if sides.std(axis=0).max() > 1.2:
                continue
            color_dist = float(np.linalg.norm(inner.mean(axis=(0, 1)) - sides.mean(axis=0)))
            if 1.8 < color_dist < 10.5:
                suspicious += 1
    return suspicious


def analyze_image(image_path: str) -> ForensicsResult:
    """Run full forensic analysis on a payment screenshot."""
    with Image.open(image_path) as raw_img:
        img_format = (raw_img.format or "UNKNOWN").upper()
        software, meta_ts, meta_flags, _meta_dump = _extract_metadata(raw_img)
        img = ImageOps.exif_transpose(raw_img).convert("RGB")
        orig_w, orig_h = img.size

    rgb_arr = np.asarray(img, dtype=np.uint8)
    gray = np.asarray(img.convert("L"), dtype=np.float32)
    aspect_ratio = round(orig_h / max(orig_w, 1), 3)

    # 1. Error Level Analysis (ELA)
    ela_map, ela_stats = _compute_ela(img, quality=90)
    hotspot_ratio, hotspots = _compute_ela_blocks(ela_map, img_format=img_format)

    # Build visual ELA heatmap (scaled smoothly for readability)
    scale_denom = max(ela_stats["p99"] * 1.15, 18.0)
    ela_norm = np.clip(ela_map / scale_denom, 0.0, 1.0) ** 0.72
    ela_heatmap = _apply_heat_colormap(ela_norm)
    # Resize preview down for crisp fast JSON payload while preserving aspect ratio
    preview_max = 720
    if max(orig_w, orig_h) > preview_max:
        ratio = preview_max / max(orig_w, orig_h)
        ela_preview = ela_heatmap.resize(
            (int(orig_w * ratio), int(orig_h * ratio)), Image.Resampling.BILINEAR
        )
    else:
        ela_preview = ela_heatmap

    # 2. High-pass Noise Consistency Map
    abs_lap, noise_cv, noise_outliers = _compute_noise_map(gray)
    lap_denom = max(float(np.percentile(abs_lap, 98)), 10.0)
    noise_norm = np.clip(abs_lap / lap_denom, 0.0, 1.0) ** 0.75
    noise_img = _apply_heat_colormap(noise_norm)
    if max(orig_w, orig_h) > preview_max:
        ratio = preview_max / max(orig_w, orig_h)
        noise_preview = noise_img.resize(
            (int(orig_w * ratio), int(orig_h * ratio)), Image.Resampling.BILINEAR
        )
    else:
        noise_preview = noise_img

    # 3. Solid cover-up patch scan
    solid_patches = _detect_solid_cover_patches(rgb_arr)

    # 4. Aggregate findings & forensic risk score (0–100)
    findings: list[dict[str, Any]] = []
    score = 0.0

    for mf in meta_flags:
        findings.append(
            {
                "severity": "critical",
                "category": "Metadata",
                "title": "Editing software signature detected",
                "detail": mf,
                "points": 34,
            }
        )
        score += 34.0

    # ELA localized hotspots (strong signal of spliced text/digits)
    if hotspot_ratio >= 0.08 or len(hotspots) >= 4:
        pts = min(32.0, 16.0 + hotspot_ratio * 110.0)
        findings.append(
            {
                "severity": "critical",
                "category": "Image Forensics",
                "title": "Localized compression anomaly (ELA hotspots)",
                "detail": (
                    f"{len(hotspots)} region(s) ({hotspot_ratio * 100:.1f}% of grid) show "
                    f"significantly different JPEG error levels than surrounding pixels "
                    f"(mean ELA {ela_stats['mean']:.1f}, 95th pct {ela_stats['p95']:.1f}). "
                    "This is typical of edited amounts, UTRs, or pasted status badges."
                ),
                "points": round(pts, 1),
            }
        )
        score += pts
    elif len(hotspots) >= 2:
        pts = 14.0
        findings.append(
            {
                "severity": "warning",
                "category": "Image Forensics",
                "title": "Minor localized ELA discrepancy",
                "detail": (
                    f"{len(hotspots)} block(s) show elevated compression error variance "
                    f"(max {ela_stats['max']:.1f}, std {ela_stats['std']:.1f})."
                ),
                "points": pts,
            }
        )
        score += pts

    # Overall ELA tail spike (heavy double-compression / editing artifacts)
    if ela_stats["p99"] > 36.0 and ela_stats["mean"] < 14.0:
        findings.append(
            {
                "severity": "warning",
                "category": "Image Forensics",
                "title": "Sharp high-error tail in ELA distribution",
                "detail": (
                    f"Top 1% of pixels exceed ELA {ela_stats['p99']:.1f} while overall mean is "
                    f"{ela_stats['mean']:.1f}, indicating pasted high-contrast overlays."
                ),
                "points": 14,
            }
        )
        score += 14.0

    # Noise variance inconsistency
    if noise_cv > 1.35 and noise_outliers >= 6:
        pts = min(22.0, 10.0 + (noise_cv - 1.1) * 14.0)
        findings.append(
            {
                "severity": "warning",
                "category": "Image Forensics",
                "title": "Inconsistent image noise floor",
                "detail": (
                    f"{noise_outliers} regions show outlier high-frequency noise levels "
                    f"(CV = {noise_cv:.2f}). Edited text overlays often differ in sharpness "
                    "or grain from the original screenshot."
                ),
                "points": round(pts, 1),
            }
        )
        score += pts

    # Cover-up patches
    if solid_patches >= 3:
        pts = min(20.0, 8.0 + solid_patches * 2.0)
        findings.append(
            {
                "severity": "warning",
                "category": "Image Forensics",
                "title": "Possible cover-up rectangles detected",
                "detail": (
                    f"Found {solid_patches} flat rectangular patch(es) with subtle color mismatch "
                    "against their border, which can occur when masking original payment text."
                ),
                "points": round(pts, 1),
            }
        )
        score += pts

    # Unusual aspect ratio (typical phone screenshots are ~1.6–2.3 tall/wide)
    if aspect_ratio < 1.15 or aspect_ratio > 2.65:
        findings.append(
            {
                "severity": "info",
                "category": "Geometry",
                "title": "Unusual screenshot aspect ratio",
                "detail": (
                    f"Dimensions are {orig_w}×{orig_h} (H/W = {aspect_ratio:.2f}). "
                    "Genuine mobile UPI screenshots are normally portrait (1.60–2.35). "
                    "May be heavily cropped to hide status/nav bars or warning banners."
                ),
                "points": 8,
            }
        )
        score += 8.0

    # Very low resolution warning
    if orig_w < 360 or orig_h < 500:
        findings.append(
            {
                "severity": "info",
                "category": "Geometry",
                "title": "Very low image resolution",
                "detail": (
                    f"Image is only {orig_w}×{orig_h}px. Downscaling is frequently used to "
                    "mask font artifacts and editing seams."
                ),
                "points": 8,
            }
        )
        score += 8.0

    # JPEG screenshot note (most phone screenshots are PNG; WhatsApp/re-saved fakes are JPEG)
    if img_format in ("JPEG", "JPG") and not findings:
        findings.append(
            {
                "severity": "info",
                "category": "Metadata",
                "title": "Lossy JPEG format",
                "detail": (
                    "Image is saved as JPEG rather than native lossless PNG. "
                    "Compression can occur legitimately via messaging apps, or after editing."
                ),
                "points": 2,
            }
        )
        score += 2.0

    score = round(min(100.0, score), 1)

    features = {
        "ela_mean": ela_stats["mean"],
        "ela_std": ela_stats["std"],
        "ela_p95": ela_stats["p95"],
        "ela_p99": ela_stats["p99"],
        "ela_hotspot_ratio": hotspot_ratio,
        "noise_cv": noise_cv,
        "noise_outliers": float(noise_outliers),
        "solid_patches": float(solid_patches),
        "aspect_ratio": aspect_ratio,
        "has_editor_meta": 1.0 if meta_flags else 0.0,
    }

    return ForensicsResult(
        forensics_score=score,
        ela_mean=round(ela_stats["mean"], 2),
        ela_std=round(ela_stats["std"], 2),
        ela_max=round(ela_stats["max"], 2),
        ela_hotspot_ratio=round(hotspot_ratio, 4),
        ela_p95=round(ela_stats["p95"], 2),
        noise_cv=round(noise_cv, 3),
        noise_outlier_blocks=noise_outliers,
        solid_patch_count=solid_patches,
        aspect_ratio=aspect_ratio,
        image_format=img_format,
        dimensions=[orig_w, orig_h],
        metadata_software=software,
        metadata_timestamp=meta_ts,
        metadata_flags=meta_flags,
        findings=findings,
        ela_heatmap_b64=_pil_to_png_b64(ela_preview),
        noise_map_b64=_pil_to_png_b64(noise_preview),
        hotspot_boxes=hotspots,
        features=features,
    )
