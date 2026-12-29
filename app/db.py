"""SQLite ledger for scan history and duplicate UTR / reused-screenshot detection."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional


DB_PATH = Path(__file__).resolve().parent.parent / "data" / "scans.db"


def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with _connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scanned_at TEXT NOT NULL,
                filename TEXT NOT NULL,
                source_type TEXT NOT NULL,
                sha256 TEXT,
                risk_score REAL NOT NULL,
                verdict TEXT NOT NULL,
                detected_app TEXT,
                amount REAL,
                utr TEXT,
                upi_id TEXT,
                status TEXT,
                anomaly_score REAL,
                forensics_score REAL,
                rule_score REAL,
                flags_count INTEGER NOT NULL DEFAULT 0,
                report_json TEXT NOT NULL
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_utr ON scans(utr)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_sha ON scans(sha256)")
        conn.commit()


def find_previous_utr(utr: Optional[str], current_sha256: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Find an earlier scan with the same UTR.

    Only returns a match if the UTR already exists in the ledger (ignoring empty UTRs).
    """
    if not utr or len(utr.strip()) < 8:
        return None
    init_db()
    with _connect() as conn:
        row = conn.execute(
            """
            SELECT id, scanned_at, filename, amount, upi_id, sha256, risk_score, verdict
            FROM scans
            WHERE utr = ?
            ORDER BY id ASC
            LIMIT 1
            """,
            (utr.strip(),),
        ).fetchone()
    if not row:
        return None
    data = dict(row)
    data["same_file_hash"] = bool(current_sha256 and data.get("sha256") == current_sha256)
    return data


def save_scan(report: Dict[str, Any], filename: str, source_type: str, sha256: Optional[str]) -> int:
    init_db()
    parsed = report.get("parsed") or {}
    sub = report.get("sub_scores") or {}
    with _connect() as conn:
        cur = conn.execute(
            """
            INSERT INTO scans (
                scanned_at, filename, source_type, sha256, risk_score, verdict,
                detected_app, amount, utr, upi_id, status,
                anomaly_score, forensics_score, rule_score, flags_count, report_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                filename,
                source_type,
                sha256,
                float(report.get("risk_score", 0.0)),
                str(report.get("verdict", "UNKNOWN")),
                parsed.get("detected_app"),
                parsed.get("amount"),
                parsed.get("utr"),
                parsed.get("primary_upi_id"),
                parsed.get("status"),
                float(sub.get("anomaly", 0.0)),
                float(sub.get("forensics", 0.0)),
                float(sub.get("rules", 0.0)),
                len(report.get("flags") or []),
                json.dumps({k: v for k, v in report.items() if k != "visuals"}),
            ),
        )
        conn.commit()
        return int(cur.lastrowid)


def list_scans(limit: int = 30) -> List[Dict[str, Any]]:
    init_db()
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT id, scanned_at, filename, source_type, risk_score, verdict,
                   detected_app, amount, utr, upi_id, status,
                   anomaly_score, forensics_score, rule_score, flags_count
            FROM scans
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def get_scan(scan_id: int) -> Optional[Dict[str, Any]]:
    init_db()
    with _connect() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if not row:
        return None
    item = dict(row)
    try:
        item["report"] = json.loads(item.pop("report_json"))
    except Exception:
        item["report"] = {}
    return item


def get_stats() -> Dict[str, Any]:
    init_db()
    with _connect() as conn:
        total = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        high = conn.execute("SELECT COUNT(*) FROM scans WHERE risk_score >= 65").fetchone()[0]
        suspicious = conn.execute(
            "SELECT COUNT(*) FROM scans WHERE risk_score >= 35 AND risk_score < 65"
        ).fetchone()[0]
        safe = conn.execute("SELECT COUNT(*) FROM scans WHERE risk_score < 35").fetchone()[0]
        avg_score = conn.execute("SELECT COALESCE(AVG(risk_score), 0) FROM scans").fetchone()[0]
    return {
        "total_scans": total,
        "high_risk": high,
        "suspicious": suspicious,
        "safe": safe,
        "avg_risk_score": round(float(avg_score), 1),
    }


def clear_scans() -> int:
    init_db()
    with _connect() as conn:
        cur = conn.execute("DELETE FROM scans")
        conn.commit()
        return cur.rowcount
