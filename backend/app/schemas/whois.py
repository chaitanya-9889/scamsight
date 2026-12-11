"""WHOIS lookup response schema."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict


class WhoisResponse(BaseModel):
    """Cached or freshly resolved domain WHOIS summary."""

    model_config = ConfigDict(from_attributes=True)

    domain: str
    registrar: str | None = None
    creation_date: datetime | None = None
    domain_age_days: int | None = None
    status: str
    fetched_at: datetime
    cached: bool = False
