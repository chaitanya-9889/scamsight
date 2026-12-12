"""Verification tests for ScamSight explainable URL and SMS/email ML predictors."""

from __future__ import annotations

import time
from typing import Any

import pytest

from ml.predictor import predict_text, predict_url


def _assert_valid_prediction(result: dict[str, Any], label: str) -> None:
    score = result["risk_score"]
    features = result["top_features"]

    assert isinstance(score, int)
    assert 0 <= score <= 100
    assert 3 <= len(features) <= 5

    print(f"\n[{label}] risk_score={score}")
    for feat in features:
        assert set(feat.keys()) == {"feature_name", "feature_value", "impact_score", "description"}
        assert isinstance(feat["feature_name"], str) and feat["feature_name"]
        assert isinstance(feat["feature_value"], str) and feat["feature_value"]
        assert isinstance(feat["impact_score"], float)
        assert isinstance(feat["description"], str) and feat["description"]
        print(
            f"  - {feat['feature_name']}={feat['feature_value']} "
            f"(impact={feat['impact_score']:+.4f}): {feat['description']}"
        )


def test_url_predictions_safe_and_phishing() -> None:
    """Verify HTTP and HTTPS phishing URLs score high while safe URLs score low in <1s."""
    # Warm up joblib model once, then verify end-to-end batch inference latency.
    _ = predict_url("https://www.google.com")

    start = time.perf_counter()
    safe_google = predict_url("https://www.google.com")
    safe_github = predict_url("https://github.com")
    schemeless = predict_url("example.com")
    http_phish = predict_url("http://sbi-kyc-verify.tk/login")
    https_phish = predict_url("https://secure-sbi-kyc-update-login.xyz/verify")
    elapsed = time.perf_counter() - start

    _assert_valid_prediction(safe_google, "SAFE URL (google)")
    _assert_valid_prediction(safe_github, "SAFE URL (github)")
    _assert_valid_prediction(schemeless, "SCHEMELESS URL (example.com)")
    _assert_valid_prediction(http_phish, "HTTP PHISHING URL")
    _assert_valid_prediction(https_phish, "HTTPS PHISHING URL")

    print(f"\nURL inference batch (5 URLs) completed in {elapsed:.4f}s")
    assert elapsed < 1.0
    assert safe_google["risk_score"] < 40
    assert safe_github["risk_score"] < 40
    assert http_phish["risk_score"] >= 70
    assert https_phish["risk_score"] >= 70


def test_text_predictions_safe_and_indian_upi_kyc_scam() -> None:
    """Verify safe SMS vs Indian UPI/KYC scam SMS scoring and explanations in <1s."""
    _ = predict_text("Hello, let us meet tomorrow.")

    start = time.perf_counter()
    safe_chat = predict_text("Hey, are we still meeting at 5 PM near MG Road?")
    safe_txn = predict_text("Your HDFC Bank debit card ending 4421 was used for Rs 450 at Swiggy.")
    upi_kyc_scam = predict_text(
        "URGENT: Your SBI Bank KYC will expire today. Update PAN & UPI PIN now at "
        "http://sbi-kyc-verify.tk or your account will be blocked."
    )
    elapsed = time.perf_counter() - start

    _assert_valid_prediction(safe_chat, "SAFE SMS (chat)")
    _assert_valid_prediction(safe_txn, "SAFE SMS (txn)")
    _assert_valid_prediction(upi_kyc_scam, "INDIAN UPI/KYC SCAM SMS")

    print(f"\nText inference batch (3 SMS) completed in {elapsed:.4f}s")
    assert elapsed < 1.0
    assert safe_chat["risk_score"] < 40
    assert safe_txn["risk_score"] < 40
    assert upi_kyc_scam["risk_score"] >= 70


def test_paired_indian_sms_regression_suite() -> None:
    """Verify 6 legitimate Indian SMS (<30) and 5 matched scam counterparts (>=75) in <1s."""
    _ = predict_text("Warmup message")

    safe_cases = [
        (
            "SAFE 1: SBI UPI Debit Alert",
            "Dear UPI user A/C X1234 debited by 183.00 on date 24Nov26 trf to RAHUL VERMA "
            "Refno 122017870921 If not u? call-1800111109 for other services-18001234-SBI",
        ),
        (
            "SAFE 2: SBI UPI Credit Alert",
            "Dear UPI User, your A/c XXXXXX1234-credited by Rs.100.00 on 03-12-26 transfer from "
            "ANITA SHARMA Ref No 074820197408 -SBI",
        ),
        (
            "SAFE 3: Jio + PhonePe Recharge Offer",
            "Recharge your Jio no. 98XXXXXX01 with Rs.3599 Plan & Enjoy Jio's Mega Anniversary "
            "offer - Extra Data (10GB x 12) + 1000 Live TV channels via JioTV, JioHotstar+ "
            "Hollywood & more, Unlimited 5G + 2.5GB/day + Unlimited Calls for 365 days. Use "
            "PhonePe app & get upto Rs.400 Rewards. T&CA. https://phon.pe/jioj",
        ),
        (
            "SAFE 4: IndiaPost Delivery Confirmation",
            "Delivery attempt for SP_INLAND_PARCEL No: EU000000000IN is Successful on "
            "12-11-2026 17:56:24 - IndiaPost",
        ),
        (
            "SAFE 5: SBI Yono UPI Activation Nudge",
            "Dear Customer, Switch to cashless freedom on Yono with UPI. Register now! Log in "
            "to Yono> Activate UPI ID -SBI",
        ),
        (
            "SAFE 6: Official Traffic E-Challan",
            "ECHALLN-MH: E-Challan No MH2600123456 issued for vehicle MH12AB1234 on 10-12-2026 "
            "for traffic violation. View details or pay at official portal echallan.parivahan.gov.in",
        ),
    ]

    scam_cases = [
        (
            "SCAM 1: Fake SBI KYC Impersonation",
            "Dear UPI user A/C X1234 alert: Your SBI KYC has expired today. Update PAN & UPI PIN "
            "immediately at http://sbi-kyc-verify.tk or your account will be blocked.",
        ),
        (
            "SCAM 2: Fake Jio Free-Recharge Phishing",
            "Congratulations! Jio Mega Anniversary Free Recharge Rs.3599 unlocked for 98XXXXXX01. "
            "Enter UPI PIN & pay Rs.10 fee to claim now: https://jio-free-offer.xyz/claim",
        ),
        (
            "SCAM 3: Fake IndiaPost Address-Update Link",
            "IndiaPost: Your parcel EU000000000IN is held due to incomplete address. Update address "
            "within 12 hours and pay Rs.25 redelivery fee at http://indiapost-redelivery.top",
        ),
        (
            "SCAM 4: Fake SBI Yono Deactivation Scam",
            "URGENT: Your SBI Yono access is deactivated due to pending KYC! Click "
            "https://sbi-yono-unblock.xyz/login and enter MPIN & OTP within 2 hours.",
        ),
        (
            "SCAM 5: Fake E-Challan Payment Link / APK / WhatsApp",
            "Traffic Notice from +919800001234: E-Challan MH2600123456 unpaid for MH12AB1234. "
            "Pay urgently within 2 hours at http://echallan-pay.xyz or install RTO_Challan.apk "
            "via WhatsApp to avoid license suspension.",
        ),
    ]

    start = time.perf_counter()
    safe_results = [(label, predict_text(text)) for label, text in safe_cases]
    scam_results = [(label, predict_text(text)) for label, text in scam_cases]
    elapsed = time.perf_counter() - start

    for label, res in safe_results:
        _assert_valid_prediction(res, label)
        assert res["risk_score"] < 30, f"{label} scored too high: {res['risk_score']}"

    for label, res in scam_results:
        _assert_valid_prediction(res, label)
        assert res["risk_score"] >= 75, f"{label} scored too low: {res['risk_score']}"

    print(f"\nPaired Indian SMS batch (11 messages) completed in {elapsed:.4f}s")
    assert elapsed < 1.0


def test_predictors_reject_empty_inputs() -> None:
    """Empty or whitespace-only inputs raise ValueError."""
    with pytest.raises(ValueError):
        predict_url("   ")
    with pytest.raises(ValueError):
        predict_text("")
