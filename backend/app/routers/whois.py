"""WHOIS lookup API router."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from ..database import get_db
from ..schemas.whois import WhoisResponse
from ..services.whois_service import lookup_whois

router = APIRouter(prefix="/whois", tags=["WHOIS"])


@router.get("/{domain:path}", response_model=WhoisResponse)
def get_domain_whois(domain: str, db: Session = Depends(get_db)) -> WhoisResponse:
    """Look up cached or live WHOIS metadata for a domain (never returns 500 on timeout)."""
    try:
        return lookup_whois(db, domain)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
