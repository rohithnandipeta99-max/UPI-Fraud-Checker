"""Multi-engine OCR module for UPI payment screenshots.

Provider priority:
1. pytesseract (if installed and Tesseract binary is accessible)
2. Windows built-in WinRT OCR (Windows.Media.Ocr) via PowerShell bridge
   — requires zero extra packages on Windows 10/11 and returns line bounding boxes.
3. Unavailable fallback (returns structured warning so user can paste OCR text).
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import List, Optional

from PIL import Image, ImageOps


@dataclass
class OCRLine:
    text: str
    bbox: List[int]  # [x, y, width, height]
    confidence: Optional[float] = None


@dataclass
class OCRResult:
    engine: str
    full_text: str
    lines: List[OCRLine] = field(default_factory=list)
    avg_confidence: Optional[float] = None
    image_size: List[int] = field(default_factory=list)  # [width, height]
    warning: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "engine": self.engine,
            "full_text": self.full_text,
            "lines": [asdict(line) for line in self.lines],
            "avg_confidence": self.avg_confidence,
            "image_size": self.image_size,
            "warning": self.warning,
        }


def _preprocess_for_ocr(image_path: Path, enhance_mode: str = "auto") -> tuple[Path, bool, float, tuple[int, int]]:
    """Normalize orientation, upscale small screenshots, and optionally invert/boost contrast.

    enhance_mode:
    - "auto": upscale small images; auto-invert dark-mode screenshots (mean luma < 95)
    - "high_contrast": grayscale + autocontrast + upscale 2x (great for faint amounts)
    - "raw": minimal conversion
    """
    with Image.open(image_path) as img:
        img = ImageOps.exif_transpose(img)
        orig_w, orig_h = img.size
        rgb = img.convert("RGB")

        gray = ImageOps.grayscale(rgb)
        mean_luma = sum(gray.histogram()[i] * i for i in range(256)) / max(orig_w * orig_h, 1)
        inverted = False
        if enhance_mode == "auto" and mean_luma < 95:
            # Dark-mode PhonePe / GPay / Paytm receipts read far better when inverted
            rgb = ImageOps.invert(rgb)
            rgb = ImageOps.autocontrast(rgb, cutoff=1)
            inverted = True
        elif enhance_mode == "high_contrast":
            # Also try cropping/boosting contrast for faint stylized currency digits
            work = ImageOps.invert(gray) if mean_luma < 115 else gray
            work = ImageOps.autocontrast(work, cutoff=2)
            rgb = work.convert("RGB")
            inverted = True

        scale = 1.0
        target_min_w = 1400.0 if enhance_mode == "high_contrast" else 1200.0
        if orig_w < target_min_w:
            scale = min(2.2, target_min_w / max(orig_w, 1))
        if scale > 1.05 or inverted or img.mode not in ("RGB", "L"):
            if scale > 1.05:
                new_size = (int(round(orig_w * scale)), int(round(orig_h * scale)))
                rgb = rgb.resize(new_size, Image.Resampling.LANCZOS)
            fd, tmp_name = tempfile.mkstemp(suffix=".png", prefix="upi_ocr_")
            os.close(fd)
            rgb.save(tmp_name, format="PNG")
            return Path(tmp_name), True, scale, (orig_w, orig_h)
        return image_path, False, 1.0, (orig_w, orig_h)


def _tesseract_available() -> bool:
    if shutil.which("tesseract") is None:
        return False
    try:
        import pytesseract  # noqa: F401
        return True
    except ImportError:
        return False


def _run_tesseract(image_path: Path, scale: float, orig_size: tuple[int, int]) -> OCRResult:
    import pytesseract

    with Image.open(image_path) as img:
        data = pytesseract.image_to_data(
            img,
            output_type=pytesseract.Output.DICT,
            config="--oem 3 --psm 6",
        )

    grouped: dict[tuple[int, int, int], dict] = {}
    confidences: list[float] = []

    n = len(data["text"])
    for i in range(n):
        word = (data["text"][i] or "").strip()
        try:
            conf = float(data["conf"][i])
        except (ValueError, TypeError):
            conf = -1.0
        if not word:
            continue
        if conf >= 0:
            confidences.append(conf / 100.0)
        key = (data["block_num"][i], data["par_num"][i], data["line_num"][i])
        x, y, w, h = data["left"][i], data["top"][i], data["width"][i], data["height"][i]
        if key not in grouped:
            grouped[key] = {
                "words": [word],
                "confs": [conf / 100.0] if conf >= 0 else [],
                "x1": x,
                "y1": y,
                "x2": x + w,
                "y2": y + h,
            }
        else:
            g = grouped[key]
            g["words"].append(word)
            if conf >= 0:
                g["confs"].append(conf / 100.0)
            g["x1"] = min(g["x1"], x)
            g["y1"] = min(g["y1"], y)
            g["x2"] = max(g["x2"], x + w)
            g["y2"] = max(g["y2"], y + h)

    lines: list[OCRLine] = []
    for g in grouped.values():
        x = int(round(g["x1"] / scale))
        y = int(round(g["y1"] / scale))
        w = int(round((g["x2"] - g["x1"]) / scale))
        h = int(round((g["y2"] - g["y1"]) / scale))
        avg_c = round(sum(g["confs"]) / len(g["confs"]), 3) if g["confs"] else None
        lines.append(OCRLine(text=" ".join(g["words"]), bbox=[x, y, w, h], confidence=avg_c))

    lines.sort(key=lambda ln: (ln.bbox[1], ln.bbox[0]))
    full_text = "\n".join(ln.text for ln in lines)
    avg_conf = round(sum(confidences) / len(confidences), 3) if confidences else None

    return OCRResult(
        engine="tesseract",
        full_text=full_text,
        lines=lines,
        avg_confidence=avg_conf,
        image_size=[orig_size[0], orig_size[1]],
    )


_WIN_OCR_SCRIPT = r"""
param([string]$ImagePath)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Runtime.WindowsRuntime

$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
})[0]

function Await($WinRtTask, $ResultType) {
    $asTask = $asTaskGeneric.MakeGenericMethod($ResultType)
    $netTask = $asTask.Invoke($null, @($WinRtTask))
    $netTask.Wait(-1) | Out-Null
    $netTask.Result
}

[Windows.Storage.Streams.InMemoryRandomAccessStream, Windows.Storage.Streams, ContentType = WindowsRuntime] | Out-Null
[Windows.Storage.Streams.DataWriter, Windows.Storage.Streams, ContentType = WindowsRuntime] | Out-Null
[Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics.Imaging, ContentType = WindowsRuntime] | Out-Null
[Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType = WindowsRuntime] | Out-Null
[Windows.Globalization.Language, Windows.Globalization, ContentType = WindowsRuntime] | Out-Null

$resolved = (Resolve-Path -LiteralPath $ImagePath).Path
$bytes = [System.IO.File]::ReadAllBytes($resolved)
$stream = New-Object Windows.Storage.Streams.InMemoryRandomAccessStream
$writer = New-Object Windows.Storage.Streams.DataWriter($stream.GetOutputStreamAt(0))
$writer.WriteBytes($bytes)
$null = Await ($writer.StoreAsync()) ([uint32])
$writer.DetachStream() | Out-Null
$writer.Dispose()
$stream.Seek(0)

$decoder = Await ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
$bitmap = Await ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])

$lang = New-Object Windows.Globalization.Language("en-US")
$engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage($lang)
if (-not $engine) {
    $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
}
if (-not $engine) {
    throw "No Windows OCR language pack available."
}

$ocrResult = Await ($engine.RecognizeAsync($bitmap)) ([Windows.Media.Ocr.OcrResult])
$stream.Dispose()

$outLines = @()
foreach ($line in $ocrResult.Lines) {
    $minX = [double]::PositiveInfinity
    $minY = [double]::PositiveInfinity
    $maxX = 0.0
    $maxY = 0.0
    foreach ($word in $line.Words) {
        $r = $word.BoundingRect
        if ($r.X -lt $minX) { $minX = $r.X }
        if ($r.Y -lt $minY) { $minY = $r.Y }
        if (($r.X + $r.Width) -gt $maxX) { $maxX = $r.X + $r.Width }
        if (($r.Y + $r.Height) -gt $maxY) { $maxY = $r.Y + $r.Height }
    }
    if ($minX -eq [double]::PositiveInfinity) {
        $minX = 0; $minY = 0; $maxX = 0; $maxY = 0
    }
    $outLines += @{
        text = $line.Text
        bbox = @([int][math]::Round($minX), [int][math]::Round($minY), [int][math]::Round($maxX - $minX), [int][math]::Round($maxY - $minY))
    }
}

$payload = @{
    text = $ocrResult.Text
    lines = $outLines
}
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$payload | ConvertTo-Json -Depth 4 -Compress
"""


def _run_windows_ocr(image_path: Path, scale: float, orig_size: tuple[int, int]) -> OCRResult:
    fd, script_path = tempfile.mkstemp(suffix=".ps1", prefix="win_ocr_")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(_WIN_OCR_SCRIPT)

        proc = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                script_path,
                "-ImagePath",
                str(image_path),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        if proc.returncode != 0:
            raise RuntimeError((proc.stderr or proc.stdout or "Windows OCR failed").strip())

        raw_output = proc.stdout.strip()
        if not raw_output:
            return OCRResult(
                engine="windows-ocr",
                full_text="",
                lines=[],
                avg_confidence=0.0,
                image_size=[orig_size[0], orig_size[1]],
                warning="No text was detected in the screenshot.",
            )

        data = json.loads(raw_output)
        raw_lines = data.get("lines") or []
        # PowerShell ConvertTo-Json collapses single-element arrays into a dict
        if isinstance(raw_lines, dict):
            raw_lines = [raw_lines]

        lines: list[OCRLine] = []
        for item in raw_lines:
            bbox = item.get("bbox") or [0, 0, 0, 0]
            scaled_bbox = [int(round(v / scale)) for v in bbox]
            text = (item.get("text") or "").strip()
            if text:
                lines.append(OCRLine(text=text, bbox=scaled_bbox, confidence=None))

        lines.sort(key=lambda ln: (ln.bbox[1], ln.bbox[0]))
        full_text = "\n".join(ln.text for ln in lines)

        return OCRResult(
            engine="windows-ocr",
            full_text=full_text,
            lines=lines,
            # WinRT OCR does not emit word-level probability scores; estimate readiness later
            avg_confidence=None,
            image_size=[orig_size[0], orig_size[1]],
        )
    finally:
        try:
            os.remove(script_path)
        except OSError:
            pass


def extract_text(image_path: str | Path, enhance_mode: str = "auto") -> OCRResult:
    """Extract text and line bounding boxes from a UPI payment screenshot."""
    path = Path(image_path)
    if not path.exists():
        raise FileNotFoundError(f"Image not found: {path}")

    prep_path, is_temp, scale, orig_size = _preprocess_for_ocr(path, enhance_mode=enhance_mode)
    try:
        # 1. Prefer Tesseract if installed
        if _tesseract_available():
            try:
                return _run_tesseract(prep_path, scale, orig_size)
            except Exception as exc:
                tesseract_err = str(exc)
        else:
            tesseract_err = None

        # 2. Native Windows OCR fallback (zero extra dependencies on Windows 10/11)
        if platform.system() == "Windows":
            try:
                res = _run_windows_ocr(prep_path, scale, orig_size)
                if tesseract_err:
                    res.warning = f"Tesseract failed ({tesseract_err}); used Windows OCR."
                return res
            except Exception as exc:
                return OCRResult(
                    engine="unavailable",
                    full_text="",
                    image_size=[orig_size[0], orig_size[1]],
                    warning=(
                        f"Windows OCR failed: {exc}. "
                        "Install Tesseract or paste the screenshot text manually."
                    ),
                )

        return OCRResult(
            engine="unavailable",
            full_text="",
            image_size=[orig_size[0], orig_size[1]],
            warning=(
                "No OCR engine available. Install pytesseract + tesseract-ocr, "
                "or paste the screenshot text manually."
            ),
        )
    finally:
        if is_temp:
            try:
                os.remove(prep_path)
            except OSError:
                pass


def detect_available_engines() -> dict:
    """Report which OCR engines are usable in the current environment."""
    return {
        "tesseract": _tesseract_available(),
        "windows_ocr": platform.system() == "Windows",
        "active": "tesseract"
        if _tesseract_available()
        else ("windows-ocr" if platform.system() == "Windows" else "unavailable"),
    }
