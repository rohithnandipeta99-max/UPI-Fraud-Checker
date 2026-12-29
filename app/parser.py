"""Structured UPI payment receipt parser for OCR text.

Extracts key payment entities across major Indian UPI apps:
Google Pay (GPay), PhonePe, Paytm, BHIM, Amazon Pay, CRED, and generic UPI receipts.

Supports robust amount detection even when OCR drops or misreads the '₹' glyph,
using multi-tier regex matching, contextual anchor scoring, and OCR line height
(bounding-box) hints.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, List, Optional, Sequence

from dateutil import parser as date_parser


KNOWN_UPI_HANDLES = {
    "okaxis", "okhdfcbank", "okicici", "oksbi", "okpay",
    "ybl", "ibl", "axl", "paytm", "ptyes", "ptaxis", "pthdfc", "ptsbi",
    "upi", "apl", "rapl", "yapl", "icici", "sbi", "hdfcbank", "axisbank",
    "kotak", "barodampay", "mahb", "indianbank", "indus", "federal",
    "fbl", "idbi", "idfcfirst", "jupiteraxis", "naviaxis", "sliceaxis",
    "slc", "superyes", "ikwik", "freecharge", "airtel", "airtelpaymentsbank",
    "jio", "postbank", "cnrb", "unionbank", "pnb", "canarabank", "hsbc",
    "citi", "sc", "dbs", "rbl", "yesbank", "yesbankltd", "aubank", "bandhan",
    "boi", "bom", "cbin", "csbpay", "dcb", "equitas", "esaf", "kbl", "kvb",
    "sib", "tjsb", "ucba", "ujjivan", "waaxis", "wahdfcbank", "waicici", "wasbi",
    "fam", "fampay", "timecosmos", "pz", "tapicici", "bajajpay", "pingpay",
}

STATUS_POSITIVE = [
    r"\bpayment\s+successful\b",
    r"\btransaction\s+successful\b",
    r"\bpaid\s+successfully\b",
    r"\bcompleted\b",
    r"\bsuccessful\b",
    r"\bsucceeded\b",
    r"\bpaid\s+to\b",
    r"\bcredited\b",
    r"\bmoney\s+sent\b",
    r"\bsent\s+successfully\b",
    r"\btransfer\s+successful\b",
    r"\bpayment\s+done\b",
]

STATUS_NEGATIVE = [
    r"\bfailed\b",
    r"\bdeclined\b",
    r"\brejected\b",
    r"\bcancelled\b",
    r"\bcanceled\b",
    r"\bexpired\b",
    r"\bunsuccessful\b",
    r"\bnot\s+completed\b",
]

STATUS_PENDING = [
    r"\bpending\b",
    r"\bprocessing\b",
    r"\bin\s+progress\b",
    r"\bawaiting\b",
    r"\bdebited\s+soon\b",
    r"\bconfirming\b",
]

STATUS_REQUEST = [
    r"\bcollect\s+request\b",
    r"\bpayment\s+request\b",
    r"\brequested\s+(?:money|payment|you)\b",
    r"\bpay\s+now\s+to\s+accept\b",
    r"\benter\s+(?:upi\s+)?pin\s+to\s+receive\b",
    r"\bapprove\s+request\b",
    r"\brequesting\s+₹|\brequesting\s+rs\b",
    r"\bhas\s+requested\b",
    r"\bpay\s+₹|\baccept\s+and\s+pay\b",
]

APP_SIGNATURES = {
    "Google Pay": [
        r"\bgoogle\s+pay\b", r"\bgpay\b", r"\bupi\s+transaction\s+id\b",
        r"\bpowered\s+by\s+upi\b", r"@ok(?:axis|hdfcbank|icici|sbi)\b",
    ],
    "PhonePe": [
        r"\bphonepe\b", r"\btransaction\s+successful\b", r"\bpaid\s+to\b.*\bdebited\s+from\b",
        r"\btransfer\s+details\b", r"\bphonepe\s+transaction\s+id\b", r"@(?:ybl|ibl|axl)\b",
    ],
    "Paytm": [
        r"\bpaytm\b", r"\bpaid\s+successfully\b", r"\bupi\s+ref\s*(?:no\.?|id)?\b",
        r"\bfrom:\s*.*\bto:\s*", r"@(?:paytm|ptyes|ptaxis|pthdfc|ptsbi)\b",
    ],
    "BHIM": [
        r"\bbhim\b", r"\bnpci\b", r"@upi\b", r"\btransaction\s+id\s*:\s*\d+",
    ],
    "Amazon Pay": [
        r"\bamazon\s+pay\b", r"@(?:apl|rapl|yapl)\b",
    ],
    "CRED": [
        r"\bcred\b", r"\bcred\s+pay\b",
    ],
}

# Explicit currency patterns (including common OCR misreads of '₹')
AMOUNT_EXPLICIT_PATTERNS = [
    re.compile(r"(?:₹|Rs\.?|INR|Re\.?|R\s?s\.?)\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)", re.IGNORECASE),
    re.compile(r"(?:^|[\s:])[?F€£¥\*~]\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)(?=\s|$)", re.MULTILINE),
    re.compile(r"(?:^|[\s:])[Zz]\s*([0-9]{1,3}(?:,[0-9]{2,3})+(?:\.[0-9]{1,2})?|[0-9]+\.[0-9]{2})(?=\s|$)", re.MULTILINE),
]

AMOUNT_LABELED_PATTERN = re.compile(
    r"(?:amount|paid\s+amount|total\s+amount|total|debited|payment\s+of|sent)"
    r"\s*[:\-]?\s*(?:₹|Rs\.?|INR)?\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)",
    re.IGNORECASE,
)

# Standalone Indian/international comma-formatted amount (e.g. 1,500 / 12,500.00 / 1,00,000)
STANDALONE_COMMA_PATTERN = re.compile(
    r"(?:^|[\s:₹])([1-9][0-9]{0,2}(?:,[0-9]{2,3})+(?:\.[0-9]{1,2})?)(?=\s|$)",
    re.MULTILINE,
)

# Anchor phrases that typically sit right next to a UPI payment amount
AMOUNT_ANCHOR_RE = re.compile(
    r"(payment\s+successful|transaction\s+successful|paid\s+successfully|"
    r"transaction\s+failed|payment\s+failed|money\s+sent|paid\s+to|payment\s+to|"
    r"sent\s+to|amount|total|debited\s+from|debited|credited|received\s+from|"
    r"payment\s+request|collect\s+request|transation\s+succesful|complited)",
    re.IGNORECASE,
)

NOISE_LINE_RE = re.compile(
    r"(kb/s|mb/s|gb/s|kbps|mbps|@|%|5g|4g|lte|volte|wifi|battery|\+91|"
    r"x{3,}|utr|ref\.?\s*no|transaction\s+id|order\s+id|date\s*&\s*time|"
    r"\bam\b|\bpm\b|\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)\b|"
    r"power(?:ed)?\s+by|share\s+receipt|check\s+balance|view\s+history)",
    re.IGNORECASE,
)

UTR_LABELED_PATTERNS = [
    re.compile(
        r"(?:upi\s*(?:ref(?:erence)?\.?\s*(?:no\.?|number|id)?|transaction\s*id|txn\s*id)|"
        r"utr(?:\s*(?:no\.?|number|id))?|ref(?:erence)?\s*(?:no\.?|id)|transaction\s*id|txn\s*id)"
        r"\s*[:\-#]?\s*([A-Za-z0-9][A-Za-z0-9\-]{5,24})",
        re.IGNORECASE,
    ),
]

VPA_PATTERN = re.compile(r"\b([a-zA-Z0-9._\-+]{2,64}@[a-zA-Z0-9.\-]{2,32})\b")

DATE_PATTERNS = [
    # PhonePe style: "09:52 AM on 12 Nov 2026"
    re.compile(
        r"\b(\d{1,2}:\d{2}(?::\d{2})?\s*(?:AM|PM)\s+on\s+\d{1,2}\s+"
        r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)[a-z]*\.?,?\s+\d{2,4})\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(\d{1,2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)[a-z]*\.?,?\s+\d{2,4}"
        r"(?:[,\s]+(?:at\s+)?\d{1,2}:\d{2}(?::\d{2})?\s*(?:AM|PM)?)?)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b((?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)[a-z]*\.?\s+\d{1,2},?\s+\d{2,4}"
        r"(?:[,\s]+(?:at\s+)?\d{1,2}:\d{2}(?::\d{2})?\s*(?:AM|PM)?)?)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(\d{1,2}[/\-]\d{1,2}[/\-]\d{2,4}(?:[,\s]+\d{1,2}:\d{2}(?::\d{2})?\s*(?:AM|PM)?)?)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(\d{4}[/\-]\d{1,2}[/\-]\d{1,2}(?:[,\sT]+\d{1,2}:\d{2}(?::\d{2})?)?)\b",
        re.IGNORECASE,
    ),
]

RECIPIENT_PATTERNS = [
    re.compile(
        r"(?:paid\s+to|payment\s+to|sent\s+to|transfer\s+to|recipient|beneficiary|to)"
        r"\s*[:\-]?\s*([A-Za-z][A-Za-z0-9\s.&'\-]{2,45})",
        re.IGNORECASE,
    ),
]


@dataclass
class ParsedUPI:
    detected_app: str = "Unknown"
    amount: Optional[float] = None
    amount_raw: Optional[str] = None
    amount_source: Optional[str] = None
    utr: Optional[str] = None
    utr_candidates: List[str] = field(default_factory=list)
    upi_ids: List[str] = field(default_factory=list)
    primary_upi_id: Optional[str] = None
    recipient_name: Optional[str] = None
    status: str = "Unknown"
    status_matches: dict = field(default_factory=dict)
    timestamp_raw: Optional[str] = None
    timestamp_iso: Optional[str] = None
    bank_hint: Optional[str] = None
    fields_found_count: int = 0
    raw_text_length: int = 0

    def to_dict(self) -> dict:
        return asdict(self)


def _clean_number(raw: str) -> Optional[float]:
    cleaned = raw.replace(",", "").strip()
    if not cleaned:
        return None
    try:
        val = float(cleaned)
        if 0 < val <= 10_000_000:
            return round(val, 2)
    except ValueError:
        pass
    return None


def _is_unlikely_amount(val: float, line: str, raw_num: str) -> bool:
    """Filter out status-bar readings, phone fragments, years, times, and IDs."""
    digits_only = re.sub(r"\D", "", raw_num)
    if len(digits_only) > 8:
        return True
    if val in range(2016, 2036) and "." not in raw_num and "," not in raw_num:
        return True
    if re.search(r"kb/s|mb/s|gb/s|%|:", line, re.IGNORECASE) and not re.search(r"₹|rs\.?|inr", line, re.IGNORECASE):
        return True
    if re.search(r"x{3,}|\+91", line, re.IGNORECASE):
        return True
    return False


def _detect_app(text: str) -> str:
    scores: dict[str, int] = {}
    for app, patterns in APP_SIGNATURES.items():
        hits = sum(1 for p in patterns if re.search(p, text, re.IGNORECASE))
        if hits:
            scores[app] = hits
    if not scores:
        return "Unknown"
    return max(scores, key=scores.get)


def _extract_amount(
    text: str,
    ocr_lines: Optional[Sequence[Any]] = None,
) -> tuple[Optional[float], Optional[str], Optional[str]]:
    """Extract payment amount using multi-tier heuristics + OCR line height."""
    # (score_rank, value, raw_snippet, source_label) — lower rank is better
    candidates: list[tuple[int, float, str, str]] = []
    text_lines = [ln.strip() for ln in text.splitlines() if ln.strip()]

    # Tier 1: Explicit currency symbol or OCR-misread ₹ symbol
    for idx, pat in enumerate(AMOUNT_EXPLICIT_PATTERNS):
        for match in pat.finditer(text):
            raw_num = match.group(1)
            val = _clean_number(raw_num)
            if val is None:
                continue
            snippet = match.group(0).strip()
            line_ctx = text[max(0, match.start() - 12) : min(len(text), match.end() + 12)]
            if idx == 0:
                if len(re.sub(r"\D", "", raw_num)) <= 8:
                    candidates.append((10, val, snippet, "currency-symbol"))
            else:
                if not _is_unlikely_amount(val, line_ctx, raw_num):
                    candidates.append((20, val, snippet, "currency-symbol"))

    # Tier 2: Labeled amount (same line or immediately following line)
    for match in AMOUNT_LABELED_PATTERN.finditer(text):
        raw_num = match.group(1)
        val = _clean_number(raw_num)
        if val is None or _is_unlikely_amount(val, match.group(0), raw_num):
            continue
        candidates.append((25, val, match.group(0).strip(), "labeled"))

    for i, ln in enumerate(text_lines):
        if re.fullmatch(r"(?:amount|total|total\s+amount|paid\s+amount)\s*[:\-]?", ln, re.IGNORECASE):
            if i + 1 < len(text_lines):
                nxt = text_lines[i + 1]
                m = re.match(r"^(?:₹|Rs\.?|INR)?\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)\s*$", nxt, re.IGNORECASE)
                if m:
                    val = _clean_number(m.group(1))
                    if val is not None and not _is_unlikely_amount(val, nxt, m.group(1)):
                        candidates.append((26, val, nxt, "labeled"))

    # Tier 3: OCR bounding-box height boost (hero payment amount is almost always the tallest number)
    if ocr_lines:
        heights = []
        for item in ocr_lines:
            bbox = getattr(item, "bbox", None) if not isinstance(item, dict) else item.get("bbox")
            if bbox and len(bbox) == 4 and bbox[3] > 0:
                heights.append(bbox[3])
        median_h = sorted(heights)[len(heights) // 2] if heights else 24

        for item in ocr_lines:
            txt = (getattr(item, "text", None) if not isinstance(item, dict) else item.get("text")) or ""
            bbox = (getattr(item, "bbox", None) if not isinstance(item, dict) else item.get("bbox")) or [0, 0, 0, 0]
            txt_s = txt.strip()
            line_h = bbox[3] if len(bbox) == 4 else 0
            if line_h >= max(median_h * 1.35, 30):
                m = re.fullmatch(r"(?:₹|Rs\.?|INR|[?F€£¥Z])?\s*([1-9][0-9,]*(?:\.[0-9]{1,2})?)", txt_s, re.IGNORECASE)
                if m:
                    raw_num = m.group(1)
                    val = _clean_number(raw_num)
                    if val is not None and not _is_unlikely_amount(val, txt_s, raw_num):
                        candidates.append((28, val, txt_s, "large-font-number"))

    # Tier 4: Standalone comma-formatted Indian currency (e.g. "1,500", "24,500.00", "1,00,000")
    for m in STANDALONE_COMMA_PATTERN.finditer(text):
        raw_num = m.group(1)
        val = _clean_number(raw_num)
        if val is None:
            continue
        ls = text.rfind("\n", 0, m.start()) + 1
        le = text.find("\n", m.end())
        line = text[ls : len(text) if le == -1 else le]
        if not NOISE_LINE_RE.search(line) and not _is_unlikely_amount(val, line, raw_num):
            candidates.append((35, val, raw_num, "comma-number"))

    # Tier 5: Standalone decimal number (e.g. "500.00", "199.50") not tied to KB/s or timestamps
    for ln in text_lines:
        if NOISE_LINE_RE.search(ln):
            continue
        if re.fullmatch(r"[1-9][0-9]{0,6}\.[0-9]{2}", ln):
            val = _clean_number(ln)
            if val is not None and val >= 1.0:
                candidates.append((42, val, ln, "decimal-number"))

    # Tier 6: Contextual bare integer near status/payment anchors (e.g., "Payment Successful\n500")
    for i, ln in enumerate(text_lines):
        if NOISE_LINE_RE.search(ln):
            continue
        m_int = re.fullmatch(r"([1-9][0-9]{0,5})", ln)
        if not m_int:
            continue
        raw_num = m_int.group(1)
        val = _clean_number(raw_num)
        if val is None or _is_unlikely_amount(val, ln, raw_num):
            continue
        if i <= 2 and val <= 100:
            continue
        neighbors = " ".join(text_lines[max(0, i - 2) : min(len(text_lines), i + 3)])
        if AMOUNT_ANCHOR_RE.search(neighbors):
            candidates.append((55, val, raw_num, "context-number"))

    if not candidates:
        return None, None, None

    candidates.sort(key=lambda c: c[0])
    _rank, best_val, best_raw, best_src = candidates[0]
    return best_val, best_raw, best_src


def _extract_utr(text: str) -> tuple[Optional[str], list[str]]:
    candidates: list[str] = []
    for pat in UTR_LABELED_PATTERNS:
        for m in pat.finditer(text):
            token = m.group(1).strip().strip(".,;:")
            if len(token) >= 6 and any(ch.isdigit() for ch in token):
                if token not in candidates:
                    candidates.append(token)

    for m in re.finditer(r"(?<!\d)(\d{12})(?!\d)", text):
        num = m.group(1)
        if num not in candidates:
            candidates.append(num)

    for m in re.finditer(r"(?<!\d)(\d{4}\s+\d{4}\s+\d{4})(?!\d)", text):
        num = re.sub(r"\s+", "", m.group(1))
        if num not in candidates:
            candidates.append(num)

    primary = None
    for c in candidates:
        if re.fullmatch(r"\d{12}", c):
            primary = c
            break
    if not primary and candidates:
        primary = candidates[0]
    return primary, candidates


def _extract_upis(text: str) -> list[str]:
    found: list[str] = []
    for m in VPA_PATTERN.finditer(text):
        vpa = m.group(1).lower().strip(".")
        domain = vpa.split("@", 1)[1]
        if domain in ("gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "icloud.com"):
            continue
        if vpa not in found:
            found.append(vpa)
    return found


def _extract_status(text: str) -> tuple[str, dict[str, list[str]]]:
    pos = [p for p in STATUS_POSITIVE if re.search(p, text, re.IGNORECASE)]
    neg = [p for p in STATUS_NEGATIVE if re.search(p, text, re.IGNORECASE)]
    pend = [p for p in STATUS_PENDING if re.search(p, text, re.IGNORECASE)]
    req = [p for p in STATUS_REQUEST if re.search(p, text, re.IGNORECASE)]

    matches = {
        "positive": [re.search(p, text, re.IGNORECASE).group(0) for p in pos],
        "negative": [re.search(p, text, re.IGNORECASE).group(0) for p in neg],
        "pending": [re.search(p, text, re.IGNORECASE).group(0) for p in pend],
        "request": [re.search(p, text, re.IGNORECASE).group(0) for p in req],
    }

    if req and pos:
        return "Conflicting (Request + Paid)", matches
    if pos and neg:
        return "Conflicting (Success + Failed)", matches
    if pos and pend:
        return "Conflicting (Success + Pending)", matches
    if req:
        return "Payment Request (Not Paid!)", matches
    if neg:
        return "Failed", matches
    if pend:
        return "Pending", matches
    if pos:
        return "Successful", matches
    return "Unknown", matches


def _extract_timestamp(text: str) -> tuple[Optional[str], Optional[str]]:
    for pat in DATE_PATTERNS:
        for m in pat.finditer(text):
            raw = m.group(1).strip()
            cleaned = re.sub(r"\s+on\s+", " ", raw, flags=re.IGNORECASE)
            try:
                dt = date_parser.parse(cleaned, dayfirst=True, fuzzy=True)
                if 2016 <= dt.year <= datetime.now().year + 5:
                    return raw, dt.isoformat()
            except Exception:
                continue
    return None, None


def _extract_recipient(text: str) -> Optional[str]:
    for pat in RECIPIENT_PATTERNS:
        m = pat.search(text)
        if m:
            name = m.group(1).splitlines()[0].strip(" :-.,")
            name = re.split(
                r"\b(?:on|at|via|from|banking|upi|rs|inr|₹|successful)\b",
                name,
                flags=re.IGNORECASE,
            )[0].strip()
            if 2 <= len(name) <= 45:
                return name
    return None


def _extract_bank(text: str) -> Optional[str]:
    banks = [
        "State Bank of India", "SBI", "HDFC Bank", "HDFC", "ICICI Bank", "ICICI",
        "Axis Bank", "Kotak Mahindra", "Kotak", "Punjab National Bank", "PNB",
        "Bank of Baroda", "Canara Bank", "Union Bank", "IndusInd", "Yes Bank",
        "IDFC First", "Federal Bank", "Indian Bank", "Paytm Payments Bank",
        "Airtel Payments Bank", "Bank of India", "Central Bank",
    ]
    for b in banks:
        if re.search(rf"\b{re.escape(b)}\b", text, re.IGNORECASE):
            return b
    return None


def parse_upi_text(text: str, lines: Optional[Sequence[Any]] = None) -> ParsedUPI:
    """Parse raw OCR text (and optional OCR bounding-box lines) into structured UPI fields."""
    text = (text or "").strip()
    if not text:
        return ParsedUPI(raw_text_length=0)

    detected_app = _detect_app(text)
    amount, amount_raw, amount_source = _extract_amount(text, ocr_lines=lines)
    utr, utr_candidates = _extract_utr(text)
    upi_ids = _extract_upis(text)
    status, status_matches = _extract_status(text)
    ts_raw, ts_iso = _extract_timestamp(text)
    recipient = _extract_recipient(text)
    bank = _extract_bank(text)

    found_count = sum(
        1 for val in [amount is not None, utr, upi_ids, recipient, ts_raw, status != "Unknown"]
        if val
    )

    return ParsedUPI(
        detected_app=detected_app,
        amount=amount,
        amount_raw=amount_raw,
        amount_source=amount_source,
        utr=utr,
        utr_candidates=utr_candidates,
        upi_ids=upi_ids,
        primary_upi_id=upi_ids[0] if upi_ids else None,
        recipient_name=recipient,
        status=status,
        status_matches=status_matches,
        timestamp_raw=ts_raw,
        timestamp_iso=ts_iso,
        bank_hint=bank,
        fields_found_count=found_count,
        raw_text_length=len(text),
    )
