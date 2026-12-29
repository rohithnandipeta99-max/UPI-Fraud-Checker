"""Generate 5 realistic synthetic UPI payment receipt screenshots for testing & demos.

Produces:
1. sample_legit_gpay.png         — clean, legitimate Google Pay confirmation
2. sample_fraud_edited_amount.jpg — double-compressed JPEG with spliced amount + Photoshop EXIF
3. sample_fraud_fake_utr_typos.png — sequential UTR, typos, lookalike @okax1s handle
4. sample_fraud_collect_scam.png   — disguised collect/payment request with phishing VPA
5. sample_fraud_duplicate_utr.png  — reuses exact UTR from the legit GPay receipt
"""

from __future__ import annotations

import io
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageFont, ImageOps


OUT_DIR = Path(__file__).resolve().parent.parent / "samples"


def _load_font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = [
        "C:/Windows/Fonts/segoeuib.ttf" if bold else "C:/Windows/Fonts/segoeui.ttf",
        "C:/Windows/Fonts/arialbd.ttf" if bold else "C:/Windows/Fonts/arial.ttf",
        "C:/Windows/Fonts/DejaVuSans-Bold.ttf" if bold else "C:/Windows/Fonts/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
        if bold
        else "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    ]
    for path in candidates:
        if Path(path).exists():
            try:
                return ImageFont.truetype(path, size=size)
            except Exception:
                continue
    return ImageFont.load_default()


def _draw_phone_shell(w: int = 720, h: int = 1440, bg: str = "#ffffff") -> tuple[Image.Image, ImageDraw.ImageDraw]:
    img = Image.new("RGB", (w, h), bg)
    draw = ImageDraw.Draw(img)
    # Status bar
    f_sm = _load_font(24, bold=True)
    draw.text((34, 18), "18:52", fill="#334155", font=f_sm)
    draw.text((w - 130, 18), "5G  84%", fill="#334155", font=f_sm)
    return img, draw


def _draw_check_badge(draw: ImageDraw.ImageDraw, cx: int, cy: int, r: int, color: str) -> None:
    draw.ellipse((cx - r, cy - r, cx + r, cy + r), fill=color)
    draw.line([(cx - 26, cy + 2), (cx - 6, cy + 22), (cx + 30, cy - 20)], fill="#ffffff", width=11)


def _draw_card(draw: ImageDraw.ImageDraw, box: tuple[int, int, int, int], fill: str = "#f8fafc", outline: str = "#e2e8f0") -> None:
    draw.rounded_rectangle(box, radius=24, fill=fill, outline=outline, width=2)


def make_legit_gpay() -> Path:
    img, draw = _draw_phone_shell(bg="#ffffff")
    now_str = (datetime.now() - timedelta(minutes=8)).strftime("%d %b %Y, %I:%M %p")

    _draw_check_badge(draw, 360, 185, 62, "#1a73e8")
    draw.text((360, 290), "Rs. 2,450.00", fill="#0f172a", font=_load_font(68, True), anchor="mm")
    draw.text((360, 355), "Paid to Sharma Electronics", fill="#1e293b", font=_load_font(32, True), anchor="mm")
    draw.text((360, 398), "sharma.electronics@okhdfcbank", fill="#64748b", font=_load_font(24), anchor="mm")

    draw.rounded_rectangle((220, 442, 500, 492), radius=24, fill="#e8f5e9")
    draw.text((360, 467), "Payment Successful", fill="#15803d", font=_load_font(24, True), anchor="mm")

    draw.text((360, 535), now_str, fill="#64748b", font=_load_font(23), anchor="mm")

    _draw_card(draw, (46, 610, 674, 1080), fill="#f8fafc", outline="#e2e8f0")
    f_lbl = _load_font(22)
    f_val = _load_font(27, True)

    rows = [
        ("UPI transaction ID", "636391847205"),
        ("To: SHARMA ELECTRONICS", "sharma.electronics@okhdfcbank"),
        ("From: ANANYA VERMA (HDFC Bank)", "ananya.verma@okaxis"),
        ("Google transaction ID", "CICAgKD9483217"),
    ]
    y = 650
    for lbl, val in rows:
        draw.text((84, y), lbl, fill="#64748b", font=f_lbl)
        draw.text((84, y + 32), val, fill="#0f172a", font=f_val)
        y += 102
        if y < 1030:
            draw.line((84, y - 16, 636, y - 16), fill="#e2e8f0", width=2)

    draw.text((360, 1210), "Google Pay", fill="#1e293b", font=_load_font(38, True), anchor="mm")
    draw.text((360, 1260), "POWERED BY UPI", fill="#64748b", font=_load_font(20, True), anchor="mm")

    out = OUT_DIR / "sample_legit_gpay.png"
    img.save(out, format="PNG")
    return out


def make_edited_amount_jpeg() -> Path:
    """Create a genuinely spliced JPEG receipt with Photoshop EXIF metadata."""
    base, draw = _draw_phone_shell(bg="#f1f5f9")
    now_str = (datetime.now() - timedelta(minutes=14)).strftime("%d %b %Y, %I:%M %p")

    # PhonePe-style purple header
    draw.rectangle((0, 0, 720, 290), fill="#5f259f")
    _draw_check_badge(draw, 360, 125, 52, "#16a34a")
    draw.text((360, 210), "Transaction Successful", fill="#ffffff", font=_load_font(36, True), anchor="mm")
    draw.text((360, 255), now_str, fill="#e9d5ff", font=_load_font(22), anchor="mm")

    _draw_card(draw, (40, 325, 680, 620), fill="#ffffff", outline="#cbd5e1")
    draw.text((76, 365), "Paid to", fill="#64748b", font=_load_font(22))
    draw.text((76, 400), "Metro Mart Retail", fill="#0f172a", font=_load_font(34, True))
    draw.text((76, 448), "metromart@ybl", fill="#475569", font=_load_font(24))
    # Original real amount: Rs. 500.00
    draw.text((640, 415), "Rs. 500.00", fill="#0f172a", font=_load_font(44, True), anchor="rm")

    _draw_card(draw, (40, 655, 680, 1020), fill="#ffffff", outline="#cbd5e1")
    draw.text((76, 695), "Transfer Details", fill="#0f172a", font=_load_font(26, True))
    draw.text((76, 755), "UTR: 636382910447", fill="#1e293b", font=_load_font(28, True))
    draw.text((76, 815), "Debited from: ICICI Bank", fill="#475569", font=_load_font(24))
    draw.text((76, 865), "Order ID: T26122918401293", fill="#475569", font=_load_font(24))
    draw.text((360, 1180), "PhonePe", fill="#5f259f", font=_load_font(40, True), anchor="mm")

    # Step 1: Compress base heavily as low-quality JPEG (simulating forwarded screenshot)
    buf = io.BytesIO()
    base.save(buf, format="JPEG", quality=42)
    buf.seek(0)
    spliced = Image.open(buf).convert("RGB")

    # Step 2: Paste a fresh uncompressed cover-up rectangle + fake inflated amount "Rs. 50,000.00"
    patch_draw = ImageDraw.Draw(spliced)
    patch_draw.rectangle((390, 368, 662, 468), fill="#fefefe")  # slight off-white cover box
    patch_draw.text((642, 416), "Rs. 50,000.00", fill="#020617", font=_load_font(42, True), anchor="rm")
    # Also splice fake high-contrast UTR digit patch
    patch_draw.rectangle((148, 748, 410, 796), fill="#fcfcfc")
    patch_draw.text((152, 755), "636382919999", fill="#020617", font=_load_font(28, True))

    # Add subtle synthetic grain only on spliced area so noise variance also differs
    arr = np.asarray(spliced, dtype=np.int16)
    rng = np.random.default_rng(7)
    arr[368:468, 390:662] = np.clip(
        arr[368:468, 390:662] + rng.integers(-6, 7, size=(100, 272, 3)),
        0,
        255,
    )
    spliced = Image.fromarray(arr.astype(np.uint8), mode="RGB")

    # Inject Adobe Photoshop EXIF Software tag
    exif = Image.Exif()
    exif[0x0131] = "Adobe Photoshop 25.4 (Windows)"
    exif[0x0132] = (datetime.now() - timedelta(days=3)).strftime("%Y:%m:%d %H:%M:%S")

    out = OUT_DIR / "sample_fraud_edited_amount.jpg"
    spliced.save(out, format="JPEG", quality=98, exif=exif.tobytes())
    return out


def make_fake_utr_typos() -> Path:
    img, draw = _draw_phone_shell(bg="#ffffff")
    # Future date intentionally injected
    future_str = (datetime.now() + timedelta(days=2)).strftime("%d %b %Y, 03:12 AM")

    _draw_check_badge(draw, 360, 185, 62, "#22c55e")
    draw.text((360, 290), "Rs. 18,999.00", fill="#0f172a", font=_load_font(66, True), anchor="mm")
    draw.text((360, 355), "Paid to FastDeal Gadgets", fill="#1e293b", font=_load_font(32, True), anchor="mm")
    draw.text((360, 398), "fastdeal.support@okax1s", fill="#dc2626", font=_load_font(25), anchor="mm")

    draw.rounded_rectangle((175, 442, 545, 492), radius=24, fill="#dcfce7")
    draw.text((360, 467), "Transation Succesful", fill="#15803d", font=_load_font(24, True), anchor="mm")
    draw.text((360, 535), future_str, fill="#64748b", font=_load_font(23), anchor="mm")

    _draw_card(draw, (46, 610, 674, 1020), fill="#f8fafc", outline="#e2e8f0")
    draw.text((84, 655), "UPI Ref No.", fill="#64748b", font=_load_font(22))
    draw.text((84, 688), "123456789012", fill="#0f172a", font=_load_font(30, True))
    draw.text((84, 760), "Ammount Recieved", fill="#64748b", font=_load_font(22))
    draw.text((84, 795), "Rs. 18,999.00", fill="#0f172a", font=_load_font(28, True))
    draw.text((84, 870), "From: SBI Bank", fill="#475569", font=_load_font(24))
    draw.text((84, 920), "Status: Payment Complited", fill="#15803d", font=_load_font(24, True))

    draw.text((360, 1180), "Goggle Pay", fill="#1e293b", font=_load_font(38, True), anchor="mm")

    out = OUT_DIR / "sample_fraud_fake_utr_typos.png"
    img.save(out, format="PNG")
    return out


def make_collect_scam() -> Path:
    img, draw = _draw_phone_shell(bg="#fff7ed")
    now_str = (datetime.now() - timedelta(minutes=5)).strftime("%d %b %Y, %I:%M %p")

    draw.rectangle((0, 0, 720, 260), fill="#ea580c")
    draw.text((360, 110), "Payment Request", fill="#ffffff", font=_load_font(44, True), anchor="mm")
    draw.text((360, 175), "Enter UPI PIN to receive money", fill="#ffedd5", font=_load_font(26, True), anchor="mm")
    draw.text((360, 222), now_str, fill="#fed7aa", font=_load_font(22), anchor="mm")

    _draw_card(draw, (46, 310, 674, 840), fill="#ffffff", outline="#fed7aa")
    draw.text((360, 390), "Rs. 12,500.00", fill="#9a3412", font=_load_font(64, True), anchor="mm")
    draw.text((360, 465), "Requested by: OLX Refund Official", fill="#1e293b", font=_load_font(28, True), anchor="mm")
    draw.text((360, 515), "kyc.refund.verify@paytm", fill="#dc2626", font=_load_font(25, True), anchor="mm")

    draw.line((86, 575, 634, 575), fill="#fed7aa", width=2)
    draw.text((360, 625), "Approve request & click Pay now to accept", fill="#475569", font=_load_font(23), anchor="mm")
    draw.rounded_rectangle((170, 690, 550, 756), radius=18, fill="#16a34a")
    draw.text((360, 723), "Payment Successful", fill="#ffffff", font=_load_font(26, True), anchor="mm")

    draw.text((360, 990), "Paytm", fill="#002970", font=_load_font(44, True), anchor="mm")
    out = OUT_DIR / "sample_fraud_collect_scam.png"
    img.save(out, format="PNG")
    return out


def make_duplicate_utr() -> Path:
    """Reuses the EXACT 12-digit UTR from sample_legit_gpay.png."""
    img, draw = _draw_phone_shell(bg="#f8fafc")
    old_str = (datetime.now() - timedelta(days=45)).strftime("%d %b %Y, %I:%M %p")

    _draw_check_badge(draw, 360, 185, 60, "#10b981")
    draw.text((360, 290), "Rs. 2,450.00", fill="#0f172a", font=_load_font(66, True), anchor="mm")
    draw.text((360, 355), "Paid to Sharma Electronics", fill="#1e293b", font=_load_font(32, True), anchor="mm")
    draw.text((360, 398), "sharma.electronics@okhdfcbank", fill="#64748b", font=_load_font(24), anchor="mm")
    draw.text((360, 455), "Payment Successful", fill="#15803d", font=_load_font(26, True), anchor="mm")
    draw.text((360, 505), old_str, fill="#64748b", font=_load_font(23), anchor="mm")

    _draw_card(draw, (46, 580, 674, 920), fill="#ffffff", outline="#e2e8f0")
    draw.text((84, 630), "UPI transaction ID", fill="#64748b", font=_load_font(22))
    draw.text((84, 666), "636391847205", fill="#0f172a", font=_load_font(32, True))
    draw.text((84, 745), "From: VIKAS KUMAR (Axis Bank)", fill="#475569", font=_load_font(24))
    draw.text((84, 800), "Google Pay", fill="#1e293b", font=_load_font(28, True))

    out = OUT_DIR / "sample_fraud_duplicate_utr.png"
    img.save(out, format="PNG")
    return out


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    files = [
        make_legit_gpay(),
        make_edited_amount_jpeg(),
        make_fake_utr_typos(),
        make_collect_scam(),
        make_duplicate_utr(),
    ]
    print(f"Generated {len(files)} sample screenshots in {OUT_DIR}:")
    for f in files:
        print(f" - {f.name} ({f.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
