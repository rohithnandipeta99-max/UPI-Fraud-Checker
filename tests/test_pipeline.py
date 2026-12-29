"""End-to-end tests for UPI Fraud Checker (parser, rules, forensics, iForest, API)."""

from __future__ import annotations

import base64
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.anomaly import detect_anomaly
from app.db import clear_scans
from app.forensics import analyze_image
from app.parser import parse_upi_text
from app.rules import evaluate_rules
from app.scorer import analyze_screenshot, analyze_text_only


def test_parser_and_rules_legit() -> None:
    text = """
    Google Pay
    Payment Successful
    ₹2,450.00
    Paid to Sharma Electronics
    sharma.electronics@okhdfcbank
    UPI transaction ID: 636391847205
    29 Dec 2026, 6:40 PM
    """
    parsed = parse_upi_text(text)
    assert parsed.detected_app == "Google Pay"
    assert parsed.amount == 2450.0
    assert parsed.utr == "636391847205"
    assert parsed.primary_upi_id == "sharma.electronics@okhdfcbank"
    assert parsed.status == "Successful"

    rules = evaluate_rules(text, parsed)
    assert rules["rule_score"] < 15, f"Expected low score, got {rules['rule_score']}: {rules['flags']}"
    anom = detect_anomaly(None, rules["features"], text_only=True)
    assert anom.anomaly_score < 45, f"Expected normal anomaly score, got {anom.anomaly_score}"
    print(f"[PASS] Legit text test (rules={rules['rule_score']}, anomaly={anom.anomaly_score})")


def test_collect_request_scam() -> None:
    text = """
    Paytm
    Payment Request
    Enter UPI PIN to receive money
    Rs. 12,500.00
    kyc.refund.verify@okax1s
    Payment Successful
    UPI Ref No: 123456789012
    """
    report = analyze_text_only(text, label="unit-collect", record_history=False, check_duplicates=False)
    assert report["risk_score"] >= 70, f"Expected high risk, got {report['risk_score']}"
    assert report["risk_level"] == "high"
    print(f"[PASS] Collect scam test (risk={report['risk_score']}, verdict={report['verdict']})")


def test_samples_end_to_end() -> None:
    clear_scans()
    samples = ROOT / "samples"
    legit_path = samples / "sample_legit_gpay.png"
    edited_path = samples / "sample_fraud_edited_amount.jpg"
    typos_path = samples / "sample_fraud_fake_utr_typos.png"
    collect_path = samples / "sample_fraud_collect_scam.png"
    dup_path = samples / "sample_fraud_duplicate_utr.png"

    assert legit_path.exists(), "Run scripts/generate_samples.py first."

    r_legit = analyze_screenshot(legit_path.read_bytes(), legit_path.name, record_history=True)
    print(
        f"  legit_gpay      -> score={r_legit['risk_score']:5.1f}  "
        f"rules={r_legit['sub_scores']['rules']:4.1f}  "
        f"forensics={r_legit['sub_scores']['forensics']:4.1f}  "
        f"iforest={r_legit['sub_scores']['anomaly']:4.1f}  "
        f"utr={r_legit['parsed']['utr']}  amt={r_legit['parsed']['amount']}"
    )

    r_edited = analyze_screenshot(edited_path.read_bytes(), edited_path.name, record_history=True)
    print(
        f"  edited_amount   -> score={r_edited['risk_score']:5.1f}  "
        f"rules={r_edited['sub_scores']['rules']:4.1f}  "
        f"forensics={r_edited['sub_scores']['forensics']:4.1f}  "
        f"iforest={r_edited['sub_scores']['anomaly']:4.1f}  "
        f"meta={r_edited['forensics']['metadata_software']}  hotspots={len(r_edited['forensics']['hotspot_boxes'])}"
    )

    r_typos = analyze_screenshot(typos_path.read_bytes(), typos_path.name, record_history=True)
    print(
        f"  fake_utr_typos  -> score={r_typos['risk_score']:5.1f}  "
        f"rules={r_typos['sub_scores']['rules']:4.1f}  "
        f"forensics={r_typos['sub_scores']['forensics']:4.1f}  "
        f"iforest={r_typos['sub_scores']['anomaly']:4.1f}  "
        f"utr={r_typos['parsed']['utr']}"
    )

    r_collect = analyze_screenshot(collect_path.read_bytes(), collect_path.name, record_history=True)
    print(
        f"  collect_scam    -> score={r_collect['risk_score']:5.1f}  "
        f"rules={r_collect['sub_scores']['rules']:4.1f}  "
        f"forensics={r_collect['sub_scores']['forensics']:4.1f}  "
        f"iforest={r_collect['sub_scores']['anomaly']:4.1f}  "
        f"status={r_collect['parsed']['status']}"
    )

    r_dup = analyze_screenshot(dup_path.read_bytes(), dup_path.name, record_history=True)
    print(
        f"  duplicate_utr   -> score={r_dup['risk_score']:5.1f}  "
        f"rules={r_dup['sub_scores']['rules']:4.1f}  "
        f"forensics={r_dup['sub_scores']['forensics']:4.1f}  "
        f"iforest={r_dup['sub_scores']['anomaly']:4.1f}  "
        f"dup={bool(r_dup['duplicate_match'])}"
    )

    assert r_legit["risk_score"] < 35, f"Legit sample scored too high: {r_legit['risk_score']}"
    assert r_edited["risk_score"] >= 65, f"Edited sample should be high risk: {r_edited['risk_score']}"
    assert r_typos["risk_score"] >= 65, f"Typos sample should be high risk: {r_typos['risk_score']}"
    assert r_collect["risk_score"] >= 65, f"Collect sample should be high risk: {r_collect['risk_score']}"
    assert r_dup["risk_score"] >= 65, f"Duplicate UTR sample should be high risk: {r_dup['risk_score']}"

    # Cleanup history so user starts clean
    clear_scans()
    print("[PASS] All 5 synthetic screenshots verified end-to-end with real OCR + ELA + Isolation Forest!")


if __name__ == "__main__":
    test_parser_and_rules_legit()
    test_collect_request_scam()
    test_samples_end_to_end()
