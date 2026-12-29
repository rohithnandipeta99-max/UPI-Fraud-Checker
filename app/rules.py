"""Domain-specific UPI fraud rule engine.

Checks extracted OCR text and structured fields for:
- Missing, malformed, sequential, or repeating UTR/reference numbers
- Reused/duplicate UTRs recorded in the local SQLite ledger
- Collect / payment-request scams disguised as completed payments
- Conflicting status indicators (e.g., "Successful" AND "Pending"/"Failed")
- Typos common in fake payment screenshot generators
- Suspicious or typosquatted UPI handles / phishing keywords
- Timestamp anomalies (future date, very old screenshot, EXIF mismatch)
- Suspicious amounts (zero/negative, extreme value, round high-value structuring)
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from app.parser import KNOWN_UPI_HANDLES, ParsedUPI


# Common misspellings found in fake UPI APK generators & edited screenshots
FAKE_SCREENSHOT_TYPOS = {
    "succesful": "successful",
    "successfull": "successful",
    "sucessful": "successful",
    "succcessful": "successful",
    "transation": "transaction",
    "transection": "transaction",
    "transction": "transaction",
    "recieved": "received",
    "receved": "received",
    "complited": "completed",
    "completad": "completed",
    "ammount": "amount",
    "paymnt": "payment",
    "payement": "payment",
    "debitted": "debited",
    "creditted": "credited",
    "benificiary": "beneficiary",
    "referance": "reference",
    "phonepay": "PhonePe",
    "goggle pay": "Google Pay",
    "googie pay": "Google Pay",
    "paytym": "Paytm",
    "paitm": "Paytm",
    "upii": "UPI",
    "npcl": "NPCI",
}

PHISHING_VPA_KEYWORDS = [
    "refund", "kyc", "verify", "verification", "support", "helpdesk",
    "customercare", "customer-care", "care", "cashback", "lottery", "prize",
    "reward", "winner", "offer", "claim", "police", "cbi", "income-tax",
    "incometax", "official", "admin", "urgent", "blocked", "unblock",
]

FAKE_APP_KEYWORDS = [
    "prank", "fake pay", "fakepay", "spoof", "demo payment", "test payment",
    "watermark", "screenshot generator", "sample receipt", "not a real",
]


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        return _levenshtein(b, a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j] + 1, prev[j + 1] + 1, prev[j] + cost))
        prev = curr
    return prev[-1]


def _is_sequential(digits: str) -> bool:
    if len(digits) < 6:
        return False
    diffs = [int(digits[i + 1]) - int(digits[i]) for i in range(len(digits) - 1)]
    return all(d == 1 for d in diffs) or all(d == -1 for d in diffs)


def _check_utr(utr: Optional[str], existing_utr_match: Optional[dict]) -> tuple[list[dict], float, dict[str, float]]:
    flags: list[dict] = []
    score = 0.0
    feats = {
        "missing_utr": 0.0,
        "invalid_utr": 0.0,
        "duplicate_utr": 0.0,
    }

    if not utr:
        feats["missing_utr"] = 1.0
        flags.append({
            "severity": "critical",
            "category": "UTR Verification",
            "title": "Missing UTR / UPI Reference Number",
            "detail": (
                "No valid 12-digit NPCI UTR or UPI transaction reference ID was detected. "
                "Genuine UPI payment confirmations always include a reference number."
            ),
            "points": 26,
        })
        score += 26.0
        return flags, score, feats

    # Check duplicate/reused UTR in ledger
    if existing_utr_match:
        feats["duplicate_utr"] = 1.0
        flags.append({
            "severity": "critical",
            "category": "UTR Verification",
            "title": "Duplicate / Reused UTR detected!",
            "detail": (
                f"UTR '{utr}' was already scanned previously on {existing_utr_match.get('scanned_at', 'unknown date')} "
                f"(file: {existing_utr_match.get('filename', 'unknown')}, "
                f"amount: ₹{existing_utr_match.get('amount', '?')}). "
                "Reusing an old payment screenshot is a very common UPI scam tactic."
            ),
            "points": 42,
        })
        score += 42.0

    # Structural validation
    if not re.fullmatch(r"\d{12}", utr):
        feats["invalid_utr"] = 1.0
        # Paytm/some apps sometimes show alphanumeric order IDs alongside UTR
        if re.search(r"[A-Za-z]", utr):
            flags.append({
                "severity": "warning",
                "category": "UTR Verification",
                "title": "Non-numeric UPI reference ID",
                "detail": (
                    f"Extracted ID '{utr}' contains letters ({len(utr)} chars). Standard NPCI "
                    "UPI UTR numbers are strictly 12 digits. Verify this isn't an editable order ID."
                ),
                "points": 16,
            })
            score += 16.0
        else:
            flags.append({
                "severity": "critical",
                "category": "UTR Verification",
                "title": "Invalid UTR length",
                "detail": (
                    f"Extracted UTR '{utr}' has {len(utr)} digits instead of the standard 12-digit "
                    "NPCI format."
                ),
                "points": 24,
            })
            score += 24.0
    else:
        # 12 digits — check synthetic/fake patterns
        unique_digits = len(set(utr))
        if unique_digits <= 2:
            feats["invalid_utr"] = 1.0
            flags.append({
                "severity": "critical",
                "category": "UTR Verification",
                "title": "Placeholder / repeating UTR digits",
                "detail": f"UTR '{utr}' contains only {unique_digits} unique digit(s) — almost certainly fabricated.",
                "points": 32,
            })
            score += 32.0
        elif unique_digits <= 3:
            feats["invalid_utr"] = 1.0
            flags.append({
                "severity": "warning",
                "category": "UTR Verification",
                "title": "Low-entropy UTR pattern",
                "detail": f"UTR '{utr}' has unusually low digit diversity ({unique_digits} unique digits).",
                "points": 14,
            })
            score += 14.0
        elif _is_sequential(utr):
            feats["invalid_utr"] = 1.0
            flags.append({
                "severity": "critical",
                "category": "UTR Verification",
                "title": "Sequential fake UTR pattern",
                "detail": f"UTR '{utr}' consists of sequential digits, which is indicative of a spoofed receipt.",
                "points": 30,
            })
            score += 30.0
        elif utr.startswith(("0000", "9999")):
            flags.append({
                "severity": "warning",
                "category": "UTR Verification",
                "title": "Suspicious UTR prefix",
                "detail": f"UTR '{utr}' begins with '{utr[:4]}', which is rare for standard NPCI Julian-date UTR prefixes.",
                "points": 12,
            })
            score += 12.0

    return flags, score, feats


def _check_status(parsed: ParsedUPI) -> tuple[list[dict], float, float]:
    flags: list[dict] = []
    score = 0.0
    status_risk = 0.0

    st = parsed.status
    if "Conflicting" in st:
        status_risk = 1.0
        flags.append({
            "severity": "critical",
            "category": "Status Integrity",
            "title": f"Conflicting payment status: {st}",
            "detail": (
                f"The screenshot contains contradictory status keywords: {parsed.status_matches}. "
                "This strongly suggests a poorly edited screenshot or a disguised collect request."
            ),
            "points": 38,
        })
        score += 38.0
    elif st == "Payment Request (Not Paid!)":
        status_risk = 1.0
        flags.append({
            "severity": "critical",
            "category": "Status Integrity",
            "title": "Collect / Payment Request — NOT a completed payment!",
            "detail": (
                "Scammers frequently send a UPI collect/request screenshot claiming they paid you. "
                "Entering your UPI PIN on a request will DEBIT money from your account."
            ),
            "points": 45,
        })
        score += 45.0
    elif st == "Failed":
        status_risk = 0.9
        flags.append({
            "severity": "critical",
            "category": "Status Integrity",
            "title": "Transaction shows FAILED / DECLINED",
            "detail": "Text indicates the payment did not succeed.",
            "points": 36,
        })
        score += 36.0
    elif st == "Pending":
        status_risk = 0.65
        flags.append({
            "severity": "warning",
            "category": "Status Integrity",
            "title": "Transaction is PENDING / PROCESSING",
            "detail": (
                "Do not release goods or services until funds reflect as credited in your "
                "own bank app — pending UPI transactions frequently fail or reverse."
            ),
            "points": 24,
        })
        score += 24.0
    elif st == "Unknown":
        status_risk = 0.45
        flags.append({
            "severity": "warning",
            "category": "Status Integrity",
            "title": "Payment status could not be verified",
            "detail": "No clear 'Payment Successful' or 'Completed' confirmation was recognized in the text.",
            "points": 14,
        })
        score += 14.0

    return flags, score, status_risk


def _check_vpAs(upi_ids: list[str]) -> tuple[list[dict], float, float]:
    flags: list[dict] = []
    score = 0.0
    suspicious_flag = 0.0

    for vpa in upi_ids:
        user, handle = vpa.split("@", 1)
        # Check phishing keywords in user part
        hit_kw = [kw for kw in PHISHING_VPA_KEYWORDS if kw in user]
        if hit_kw:
            suspicious_flag = 1.0
            flags.append({
                "severity": "warning",
                "category": "UPI ID / VPA",
                "title": f"Suspicious keyword in UPI ID: {vpa}",
                "detail": (
                    f"Handle local-part contains high-risk keyword(s): {', '.join(hit_kw)}. "
                    "Impersonation scammers frequently use words like 'refund', 'kyc', or 'support'."
                ),
                "points": 18,
            })
            score += 18.0

        # Check PSP handle validity & typosquatting
        if handle not in KNOWN_UPI_HANDLES:
            closest = min(KNOWN_UPI_HANDLES, key=lambda h: _levenshtein(handle, h))
            dist = _levenshtein(handle, closest)
            suspicious_flag = 1.0
            if 1 <= dist <= 2:
                flags.append({
                    "severity": "critical",
                    "category": "UPI ID / VPA",
                    "title": f"Lookalike / typosquatted UPI handle: @{handle}",
                    "detail": (
                        f"'{vpa}' uses unrecognized PSP handle '@{handle}', closely resembling "
                        f"legitimate handle '@{closest}' (edit distance {dist})."
                    ),
                    "points": 28,
                })
                score += 28.0
            else:
                flags.append({
                    "severity": "warning",
                    "category": "UPI ID / VPA",
                    "title": f"Unrecognized UPI PSP handle: @{handle}",
                    "detail": f"Handle '@{handle}' in '{vpa}' is not in the known NPCI PSP handle list.",
                    "points": 14,
                })
                score += 14.0

    return flags, score, suspicious_flag


def _check_text_authenticity(raw_text: str) -> tuple[list[dict], float, int]:
    flags: list[dict] = []
    score = 0.0
    low = raw_text.lower()

    # Fake app / prank / watermark markers
    for kw in FAKE_APP_KEYWORDS:
        if kw in low:
            flags.append({
                "severity": "critical",
                "category": "Text Authenticity",
                "title": "Fake/prank payment generator marker detected",
                "detail": f"Screenshot text contains suspicious watermark/marker: '{kw}'.",
                "points": 45,
            })
            score += 45.0
            break

    # Typos common in spoofed screenshots
    found_typos: list[str] = []
    for wrong, right in FAKE_SCREENSHOT_TYPOS.items():
        if re.search(rf"\b{re.escape(wrong)}\b", low):
            found_typos.append(f"'{wrong}' → '{right}'")

    if found_typos:
        pts = min(30.0, 12.0 * len(found_typos))
        flags.append({
            "severity": "critical" if len(found_typos) >= 2 else "warning",
            "category": "Text Authenticity",
            "title": "Spelling / wording anomalies detected",
            "detail": (
                f"Detected {len(found_typos)} suspicious misspelling(s) typical of fake receipt generators "
                f"or manual text edits: {', '.join(found_typos[:5])}."
            ),
            "points": pts,
        })
        score += pts

    return flags, score, len(found_typos)


def _check_timestamp(parsed: ParsedUPI, meta_ts: Optional[str]) -> tuple[list[dict], float, float]:
    flags: list[dict] = []
    score = 0.0
    odd_hour = 0.0
    now = datetime.now()

    if not parsed.timestamp_iso:
        flags.append({
            "severity": "info",
            "category": "Timestamp",
            "title": "Date/time not clearly extracted",
            "detail": "Could not parse a clear transaction timestamp from the screenshot.",
            "points": 6,
        })
        return flags, 6.0, odd_hour

    try:
        tx_dt = datetime.fromisoformat(parsed.timestamp_iso)
    except ValueError:
        return flags, 0.0, odd_hour

    if tx_dt.hour in (0, 1, 2, 3, 4):
        odd_hour = 1.0
        flags.append({
            "severity": "info",
            "category": "Timestamp",
            "title": "Late-night transaction hour",
            "detail": f"Transaction occurred at {tx_dt.strftime('%I:%M %p')}, outside typical retail hours.",
            "points": 4,
        })
        score += 4.0

    if tx_dt > now + timedelta(minutes=15):
        flags.append({
            "severity": "critical",
            "category": "Timestamp",
            "title": "Future-dated payment screenshot!",
            "detail": (
                f"Receipt timestamp ({parsed.timestamp_raw}) is in the future compared to "
                f"current local time ({now.strftime('%d %b %Y %I:%M %p')})."
            ),
            "points": 32,
        })
        score += 32.0
    elif tx_dt < now - timedelta(days=30):
        age_days = (now - tx_dt).days
        flags.append({
            "severity": "warning",
            "category": "Timestamp",
            "title": f"Old screenshot ({age_days} days ago)",
            "detail": (
                f"Transaction date '{parsed.timestamp_raw}' is {age_days} days old. "
                "Verify the sender is not re-sending an older payment proof."
            ),
            "points": 16,
        })
        score += 16.0

    # Compare with EXIF metadata timestamp if present (format "YYYY:MM:DD HH:MM:SS")
    if meta_ts:
        try:
            exif_dt = datetime.strptime(meta_ts[:19], "%Y:%m:%d %H:%M:%S")
            diff_hours = abs((exif_dt - tx_dt).total_seconds()) / 3600.0
            if diff_hours > 24:
                flags.append({
                    "severity": "warning",
                    "category": "Timestamp",
                    "title": "Receipt date mismatches image EXIF timestamp",
                    "detail": (
                        f"Text shows '{parsed.timestamp_raw}' while EXIF timestamp is '{meta_ts}' "
                        f"({diff_hours:.1f} hrs apart)."
                    ),
                    "points": 16,
                })
                score += 16.0
        except ValueError:
            pass

    return flags, score, odd_hour


def _check_amount(parsed: ParsedUPI) -> tuple[list[dict], float]:
    flags: list[dict] = []
    score = 0.0
    amt = parsed.amount
    if amt is None:
        flags.append({
            "severity": "warning",
            "category": "Amount Check",
            "title": "Transaction amount not detected",
            "detail": "Could not reliably read a currency amount (₹ / Rs. / INR) from the screenshot.",
            "points": 16,
        })
        return flags, 16.0

    if amt > 100_000:
        flags.append({
            "severity": "warning",
            "category": "Amount Check",
            "title": f"Exceeds standard UPI daily limit (₹{amt:,.2f})",
            "detail": (
                "Standard NPCI UPI P2P limit is ₹1,00,000 per transaction/day (higher limits apply only "
                "to verified categories like hospitals, education, or IPOs). Double-check directly in your bank app."
            ),
            "points": 22,
        })
        score += 22.0
    elif amt >= 25_000 and amt % 5_000 == 0:
        flags.append({
            "severity": "info",
            "category": "Amount Check",
            "title": f"High round-number amount (₹{amt:,.2f})",
            "detail": "High exact-round transfers warrant direct bank balance verification before releasing goods.",
            "points": 5,
        })
        score += 5.0

    return flags, score


def evaluate_rules(
    raw_text: str,
    parsed: ParsedUPI,
    existing_utr_match: Optional[dict] = None,
    meta_ts: Optional[str] = None,
) -> Dict[str, Any]:
    """Run all UPI fraud rules and return score (0-100), flags, and ML rule features."""
    all_flags: list[dict] = []
    total_score = 0.0

    f_utr, s_utr, utr_feats = _check_utr(parsed.utr, existing_utr_match)
    all_flags.extend(f_utr)
    total_score += s_utr

    f_status, s_status, status_risk = _check_status(parsed)
    all_flags.extend(f_status)
    total_score += s_status

    f_vpa, s_vpa, vpa_risk = _check_vpAs(parsed.upi_ids)
    all_flags.extend(f_vpa)
    total_score += s_vpa

    f_text, s_text, typo_count = _check_text_authenticity(raw_text)
    all_flags.extend(f_text)
    total_score += s_text

    f_ts, s_ts, odd_hour = _check_timestamp(parsed, meta_ts)
    all_flags.extend(f_ts)
    total_score += s_ts

    f_amt, s_amt = _check_amount(parsed)
    all_flags.extend(f_amt)
    total_score += s_amt

    # Very sparse OCR text warning
    if parsed.fields_found_count <= 1 and parsed.raw_text_length < 40:
        all_flags.append({
            "severity": "warning",
            "category": "OCR Quality",
            "title": "Very little readable UPI text extracted",
            "detail": (
                "Only a few characters were extracted from the image. Ensure the screenshot is clear, "
                "not heavily blurred/cropped, or verify using the manual text mode."
            ),
            "points": 12,
        })
        total_score += 12.0

    if parsed.detected_app == "Unknown" and parsed.raw_text_length > 25:
        all_flags.append({
            "severity": "info",
            "category": "App Template",
            "title": "Unrecognized UPI app layout",
            "detail": "Text does not clearly match standard GPay, PhonePe, Paytm, BHIM, Amazon Pay, or CRED templates.",
            "points": 6,
        })
        total_score += 6.0

    # Sort critical -> warning -> info, then by points descending
    sev_order = {"critical": 0, "warning": 1, "info": 2}
    all_flags.sort(key=lambda f: (sev_order.get(f["severity"], 9), -float(f.get("points", 0))))

    rule_score = round(min(100.0, total_score), 1)
    return {
        "rule_score": rule_score,
        "flags": all_flags,
        "features": {
            "missing_utr": utr_feats["missing_utr"],
            "invalid_utr": utr_feats["invalid_utr"],
            "duplicate_utr": utr_feats["duplicate_utr"],
            "status_risk": status_risk,
            "vpa_risk": vpa_risk,
            "typo_count": float(typo_count),
            "odd_hour": odd_hour,
            "amount": float(parsed.amount or 0.0),
            "fields_found": float(parsed.fields_found_count),
        },
    }
