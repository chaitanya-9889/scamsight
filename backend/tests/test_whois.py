"""Tests for resilient WHOIS normalization, 7-day Neon caching, and 3s timeout fallback."""

from __future__ import annotations

import threading
import time
import uuid
from concurrent.futures import TimeoutError as FuturesTimeoutError
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select

from app.database import SessionLocal
from app.main import app
from app.models import WhoisData
from app.services.whois_service import FALLBACK_STATUS, _fetch_whois_with_timeout, normalize_domain


def _cleanup_domain(domain: str) -> None:
    with SessionLocal() as db:
        db.execute(delete(WhoisData).where(WhoisData.domain == domain))
        db.commit()


def test_normalize_domain_variants() -> None:
    """Domain normalization strips protocol, www, port, path, and trailing dots."""
    assert normalize_domain("https://www.Example.COM:8443/login?next=/a") == "example.com"
    assert normalize_domain("http://sub.domain.org/path") == "sub.domain.org"
    assert normalize_domain("//www.google.com.") == "google.com"
    assert normalize_domain("  sbi-kyc.tk  ") == "sbi-kyc.tk"
    with pytest.raises(ValueError):
        normalize_domain("   ")


def test_whois_cache_hit_and_stale_refresh(monkeypatch: pytest.MonkeyPatch) -> None:
    """First lookup hits WHOIS; second reuses 7-day Neon cache; stale >7d refreshes."""
    test_domain = f"pytest-cache-{uuid.uuid4().hex[:10]}.example"
    calls = 0

    def fake_whois(domain: str) -> dict[str, object]:
        nonlocal calls
        calls += 1
        return {
            "domain_name": domain,
            "registrar": "Test Registrar Inc.",
            "creation_date": [datetime.now(timezone.utc) - timedelta(days=12)],
        }

    monkeypatch.setattr("app.services.whois_service.whois.whois", fake_whois)

    try:
        with TestClient(app) as client:
            first = client.get(f"/whois/https://www.{test_domain}/login")
            assert first.status_code == 200
            data1 = first.json()
            assert data1["domain"] == test_domain
            assert data1["registrar"] == "Test Registrar Inc."
            assert data1["status"] == "OK"
            assert data1["domain_age_days"] in (11, 12)
            assert data1["cached"] is False
            assert calls == 1

            second = client.get(f"/whois/{test_domain}")
            assert second.status_code == 200
            data2 = second.json()
            assert data2["cached"] is True
            assert calls == 1

            # Age fetched_at past 7 days so next request refreshes from WHOIS.
            with SessionLocal() as db:
                row = db.scalar(select(WhoisData).where(WhoisData.domain == test_domain))
                assert row is not None
                row.fetched_at = datetime.now(timezone.utc) - timedelta(days=8)
                db.commit()

            third = client.get(f"/whois/{test_domain}")
            assert third.status_code == 200
            assert third.json()["cached"] is False
            assert calls == 2
    finally:
        _cleanup_domain(test_domain)


def test_whois_timeout_fallback_never_500(monkeypatch: pytest.MonkeyPatch) -> None:
    """Hanging WHOIS lookup aborts at ~3s and returns graceful fallback status (200)."""
    test_domain = f"pytest-timeout-{uuid.uuid4().hex[:10]}.example"
    release_event = threading.Event()

    def hanging_whois(_: str) -> dict[str, object]:
        release_event.wait(timeout=15.0)
        return {"registrar": "Too Late"}

    monkeypatch.setattr("app.services.whois_service.whois.whois", hanging_whois)

    try:
        # Verify raw executor timeout aborts right around 3.0s without blocking for 15s.
        raw_start = time.perf_counter()
        with pytest.raises(FuturesTimeoutError):
            _fetch_whois_with_timeout(test_domain)
        raw_elapsed = time.perf_counter() - raw_start
        assert 2.8 <= raw_elapsed < 3.5

        with TestClient(app) as client:
            started = time.perf_counter()
            response = client.get(f"/whois/{test_domain}")
            elapsed = time.perf_counter() - started

        assert response.status_code == 200
        body = response.json()
        assert body["domain"] == test_domain
        assert body["status"] == FALLBACK_STATUS
        assert body["domain_age_days"] is None
        assert 2.8 <= elapsed < 10.0
    finally:
        release_event.set()
        _cleanup_domain(test_domain)


def test_whois_exception_and_redacted_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    """WHOIS errors or redacted creation dates store and return fallback status."""
    err_domain = f"pytest-err-{uuid.uuid4().hex[:10]}.example"
    redacted_domain = f"pytest-redacted-{uuid.uuid4().hex[:10]}.example"

    def broken_or_redacted(domain: str) -> dict[str, object]:
        if domain == err_domain:
            raise RuntimeError("WHOIS socket reset")
        return {"registrar": "Privacy Guardian", "creation_date": None}

    monkeypatch.setattr("app.services.whois_service.whois.whois", broken_or_redacted)

    try:
        with TestClient(app) as client:
            r1 = client.get(f"/whois/{err_domain}")
            assert r1.status_code == 200
            assert r1.json()["status"] == FALLBACK_STATUS
            assert r1.json()["domain_age_days"] is None

            r2 = client.get(f"/whois/{redacted_domain}")
            assert r2.status_code == 200
            assert r2.json()["status"] == FALLBACK_STATUS
            assert r2.json()["domain_age_days"] is None
    finally:
        _cleanup_domain(err_domain)
        _cleanup_domain(redacted_domain)
