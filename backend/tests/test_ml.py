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


def test_predictors_reject_empty_inputs() -> None:
    """Empty or whitespace-only inputs raise ValueError."""
    with pytest.raises(ValueError):
        predict_url("   ")
    with pytest.raises(ValueError):
        predict_text("")
