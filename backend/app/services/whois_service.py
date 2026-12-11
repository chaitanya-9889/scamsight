"""Resilient WHOIS lookup service with 7-day PostgreSQL caching and 3-second timeout."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlsplit

import whois
from dateutil import parser as dateutil_parser
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..models import WhoisData
from ..schemas.whois import WhoisResponse

CACHE_TTL = timedelta(days=7)
WHOIS_TIMEOUT_SECONDS = 3.0
FALLBACK_STATUS = "WHOIS Unavailable / Privacy Protected"


def normalize_domain(value: str) -> str:
    """Normalize a URL or domain string to a lowercased host without scheme, path, port, or www."""
    raw = (value or "").strip()
    if not raw:
        raise ValueError("Domain or URL must not be empty.")

    parseable = raw
    if raw.startswith("//"):
        parseable = f"http:{raw}"
    elif "://" not in raw:
        parseable = f"http://{raw}"

    try:
        hostname = urlsplit(parseable).hostname or ""
    except ValueError:
        without_scheme = parseable.split("://", 1)[-1]
        authority = without_scheme.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        hostname = authority.rsplit("@", 1)[-1].split(":", 1)[0]

    domain = hostname.strip().lower().rstrip(".")
    if domain.startswith("www."):
        domain = domain[4:]

    if not domain or any(ch.isspace() for ch in domain):
        raise ValueError("Could not extract a valid domain name.")
    return domain


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _extract_first_str(raw: Any) -> str | None:
    if isinstance(raw, (list, tuple)):
        for item in raw:
            if isinstance(item, str) and item.strip():
                return item.strip()[:255]
        return None
    if isinstance(raw, str) and raw.strip():
        return raw.strip()[:255]
    return None


def _parse_creation_date(raw: Any) -> datetime | None:
    candidates = raw if isinstance(raw, (list, tuple)) else [raw]
    parsed_dates: list[datetime] = []
    for item in candidates:
        if isinstance(item, datetime):
            dt = _ensure_utc(item)
            if dt is not None:
                parsed_dates.append(dt)
        elif isinstance(item, str) and item.strip():
            try:
                dt = _ensure_utc(dateutil_parser.parse(item.strip()))
                if dt is not None:
                    parsed_dates.append(dt)
            except (ValueError, TypeError, OverflowError):
                continue
    return min(parsed_dates) if parsed_dates else None


def _fetch_whois_with_timeout(domain: str, timeout_seconds: float = WHOIS_TIMEOUT_SECONDS) -> dict[str, Any]:
    """Run python-whois in a non-blocking shutdown executor with a strict timeout."""
    executor = ThreadPoolExecutor(max_workers=1)
    future = executor.submit(whois.whois, domain)
    try:
        result = future.result(timeout=timeout_seconds)
        return dict(result) if result else {}
    finally:
        # wait=False ensures a hanging WHOIS socket never blocks past the 3s timeout.
        executor.shutdown(wait=False, cancel_futures=True)


def get_cached_whois(db: Session, url_or_domain: str) -> WhoisResponse | None:
    """Return cached WHOIS data from Neon if present, without triggering external lookups."""
    try:
        domain = normalize_domain(url_or_domain)
    except ValueError:
        return None

    cached = db.scalar(select(WhoisData).where(WhoisData.domain == domain))
    if cached is None:
        return None
    return WhoisResponse.model_validate(cached).model_copy(update={"cached": True})


def lookup_whois(db: Session, url_or_domain: str) -> WhoisResponse:
    """Resolve domain WHOIS via 7-day Neon cache, falling back safely on timeout/errors."""
    domain = normalize_domain(url_or_domain)
    now = datetime.now(timezone.utc)

    cached = db.scalar(select(WhoisData).where(WhoisData.domain == domain))
    if cached is not None:
        fetched_utc = _ensure_utc(cached.fetched_at)
        if fetched_utc is not None and (now - fetched_utc) < CACHE_TTL:
            return WhoisResponse.model_validate(cached).model_copy(update={"cached": True})

    registrar: str | None = None
    creation_dt: datetime | None = None
    domain_age_days: int | None = None
    status_text = FALLBACK_STATUS

    try:
        raw_whois = _fetch_whois_with_timeout(domain, WHOIS_TIMEOUT_SECONDS)
        registrar = _extract_first_str(raw_whois.get("registrar"))
        creation_dt = _parse_creation_date(raw_whois.get("creation_date"))
        if creation_dt is not None:
            domain_age_days = max(0, (now - creation_dt).days)
            status_text = "OK"
    except (FuturesTimeoutError, Exception):
        registrar = None
        creation_dt = None
        domain_age_days = None
        status_text = FALLBACK_STATUS

    if cached is None:
        record = WhoisData(
            domain=domain,
            registrar=registrar,
            creation_date=creation_dt,
            domain_age_days=domain_age_days,
            status=status_text,
            fetched_at=now,
        )
        db.add(record)
        try:
            db.commit()
            return WhoisResponse(
                domain=domain,
                registrar=registrar,
                creation_date=creation_dt,
                domain_age_days=domain_age_days,
                status=status_text,
                fetched_at=now,
                cached=False,
            )
        except IntegrityError:
            db.rollback()
            existing = db.scalar(select(WhoisData).where(WhoisData.domain == domain))
            if existing is not None:
                return WhoisResponse.model_validate(existing).model_copy(update={"cached": True})
    else:
        cached.registrar = registrar
        cached.creation_date = creation_dt
        cached.domain_age_days = domain_age_days
        cached.status = status_text
        cached.fetched_at = now
        db.commit()
        return WhoisResponse(
            domain=domain,
            registrar=registrar,
            creation_date=creation_dt,
            domain_age_days=domain_age_days,
            status=status_text,
            fetched_at=now,
            cached=False,
        )

    return WhoisResponse(
        domain=domain,
        registrar=registrar,
        creation_date=creation_dt,
        domain_age_days=domain_age_days,
        status=status_text,
        fetched_at=now,
        cached=False,
    )
