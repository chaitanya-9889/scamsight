"""Strict 5-state report lifecycle transition enforcement and audit logging."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from ..models import Report, ReportChannel, ReportStatus, ReviewLog, User
from ..schemas.reports import ReportDetailResponse, ReportSummaryResponse
from ..schemas.whois import WhoisResponse
from .whois_service import get_cached_whois

# Transitions analysts can trigger via PATCH /reports/{id}/status.
ANALYST_TRANSITIONS: dict[ReportStatus, frozenset[ReportStatus]] = {
    ReportStatus.AUTO_SCORED: frozenset({ReportStatus.UNDER_REVIEW}),
    ReportStatus.UNDER_REVIEW: frozenset({ReportStatus.CONFIRMED, ReportStatus.FALSE_POSITIVE}),
    ReportStatus.SUBMITTED: frozenset(),
    ReportStatus.CONFIRMED: frozenset(),
    ReportStatus.FALSE_POSITIVE: frozenset(),
}


def transition_report_status(
    db: Session,
    report: Report,
    analyst: User,
    new_status: ReportStatus,
    notes: str | None = None,
) -> Report:
    """Validate and apply an analyst state transition while persisting a ReviewLog entry."""
    previous_status = report.status
    allowed_targets = ANALYST_TRANSITIONS.get(previous_status, frozenset())

    if new_status not in allowed_targets:
        if not allowed_targets:
            detail = (
                f"Cannot transition report from terminal or non-reviewable state "
                f"'{previous_status.value}'."
            )
        else:
            allowed_str = ", ".join(sorted(s.value for s in allowed_targets))
            detail = (
                f"Invalid status transition '{previous_status.value}' -> '{new_status.value}'. "
                f"Allowed next state(s): {allowed_str}."
            )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=detail)

    now = datetime.now(timezone.utc)
    report.status = new_status
    report.updated_at = now

    log_entry = ReviewLog(
        report_id=report.id,
        analyst_id=analyst.id,
        previous_status=previous_status,
        new_status=new_status,
        notes=notes,
        reviewed_at=now,
    )
    db.add(log_entry)
    db.commit()
    db.refresh(report)
    return report


def build_report_detail_response(
    db: Session,
    report: Report,
    whois_resp: WhoisResponse | None = None,
) -> ReportDetailResponse:
    """Serialize a Report with risk_features, review_logs, and cached WHOIS enrichment."""
    resolved_whois = whois_resp
    if resolved_whois is None and report.channel == ReportChannel.URL:
        resolved_whois = get_cached_whois(db, report.content)
    summary = ReportSummaryResponse.model_validate(report)
    return ReportDetailResponse(
        **summary.model_dump(),
        whois=resolved_whois,
        review_logs=report.review_logs,
    )
